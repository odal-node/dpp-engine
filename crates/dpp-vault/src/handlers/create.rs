//! `POST /api/v1/dpp` — create a new passport in `Draft` status.

use axum::{extract::State, http::StatusCode, response::IntoResponse};

use chrono::Utc;
use dpp_common::url_guard::validate_public_https_url;
use dpp_domain::{
    ProductGroupCatalog,
    passport::{LifeStatus, Passport, PassportId, PassportRef},
    product_group::{CarbonFootprint, ProductGroup, ProductGroupData, RepairabilityScore},
    schemas::VersionedSchemaRegistry,
    status::PassportStatus,
    validation::validate_product_group_data,
};
use std::sync::OnceLock;
use uuid::Uuid;

use crate::{middleware::scope::RequireWrite, state::AppState};

use super::error::{api_error, field_conflict_error, field_validation_error, internal_error};
use crate::extract::Json;

/// Request body for passport creation.
///
/// Re-exported rather than declared: the bulk importer builds the same body, and
/// the two used to be separate structs kept in step by a comment. See the type
/// for what that cost.
pub use dpp_types::CreatePassportRequest;

/// `POST /api/v1/dpp` — validate fields and create a new passport in `Draft` status.
///
/// Rejects blank required fields, unsafe Unicode characters (null bytes, bidi
/// overrides), out-of-range numeric values and invalid product group data before
/// touching the database.
///
/// A malformed GTIN never reaches here: every typed payload declares
/// `gtin: Gtin`, whose `Deserialize` validates the GS1 check digit, so the body
/// fails to parse. See the `gtin_boundary` tests.
pub async fn create_handler(
    State(state): State<AppState>,
    // The gate is an extractor, and it precedes `Json` deliberately: axum runs
    // body-less extractors first, so a wrong-scope caller is refused before the
    // body is buffered or parsed. See `middleware::scope`.
    RequireWrite(auth): RequireWrite,
    Json(body): Json<CreatePassportRequest>,
) -> impl IntoResponse {
    // Every check below is shared with `POST /api/v1/dpp/validate`, which runs
    // it without persisting. One implementation, so a dry-run verdict and the
    // real create can never disagree.
    if let Some(resp) = validate_create_request(&body) {
        return resp;
    }
    if let Some(resp) = unknown_predecessor(&state, &body).await {
        return resp;
    }
    if let Some(resp) = carrier_serial_conflict(&state, &body).await {
        return resp;
    }

    // Not a field of the passport. The passport carries the statement the service
    // builds from it and the operator's own details.
    let responsibility = body.responsibility.clone();
    let passport = match assemble_passport(body) {
        Ok(passport) => passport,
        Err(resp) => return resp,
    };

    match state
        .service
        .create_stating(passport, &auth, responsibility.as_ref())
        .await
    {
        Ok(p) => (
            StatusCode::CREATED,
            Json(crate::api::PassportResponse::from(&p)),
        )
            .into_response(),
        // What the service refuses on the assembled record rather than on the
        // request: a field able to hold personal data that has a value and no
        // statement, which names the field.
        Err(dpp_domain::DppError::Validation(errs)) => field_validation_error(&errs),
        Err(e) => internal_error(e),
    }
}

/// The draft `POST /api/v1/dpp` would store for `body`, or the response that
/// refuses it.
///
/// Apart from [`create_handler`] so the dry-run route can build the same record
/// and ask of it what the service asks, rather than guess at it from the
/// request: a rule judged on the assembled passport (the product group a body
/// implies, the acts recorded for it, the statements it carries) cannot be
/// previewed from the body alone without restating how the passport is put
/// together. A second copy of that would diverge the first time one of them
/// learned something.
///
/// Reads no store and writes none.
#[allow(clippy::result_large_err)]
pub fn assemble_passport(
    body: CreatePassportRequest,
) -> Result<Passport, axum::response::Response> {
    // ProductGroup is the dispatch key: explicit if supplied, else derived from the
    // typed product group data, else Other.
    let product_group = body
        .product_group
        .or_else(|| body.product_group_data.as_ref().map(|d| d.product_group()))
        .unwrap_or_else(|| ProductGroup::Other("other".to_owned()));

    // A new passport is written at the product group's current schema version, and only
    // that one. Never silently down-version to a hardcoded "1.0.0".
    //
    // `PassportService::create` already overwrites this from the catalog on
    // persist, so a caller-supplied value never reached the database — it was
    // computed here and discarded. Two reasons that is not good enough to leave
    // alone. It is dishonest: the request was accepted, so the caller has no way
    // to learn its declaration was ignored. And the service's one assignment is
    // now the only thing standing between a caller and the disclosure table its
    // passport is served under — the stored version selects that table, and an
    // older one classifies fewer fields while defaulting the rest to `Public`
    // (battery v1.0.0 annotates 11 against v2.6.0's 68). Refusing a mismatch
    // here means two independent things must go wrong, not one.
    //
    // The body is validated against the *current* schema regardless — see
    // `validate_against_schema` — so a differing declaration is not a variant the
    // server could honour anyway; it is a claim about the body that is already
    // false.
    let schema_version = catalog()
        .resolve_schema_version(product_group.catalog_key(), None)
        .unwrap_or_else(|| "1.0.0".into());

    // If co2e_per_unit not supplied at the top level, derive it from the
    // typed product group data so callers don't have to duplicate the value.
    let co2e_per_unit = body
        .co2e_per_unit
        .or_else(|| {
            body.product_group_data.as_ref().and_then(|sd| match sd {
                ProductGroupData::Battery(b) => b.co2e_per_unit_kg,
                ProductGroupData::Textile(t) => t.carbon_footprint_kg_co2e,
                _ => None,
            })
        })
        .map(CarbonFootprint::from_kg);

    // Refuse a malformed tariff code at the edge rather than at registration:
    // a draft that cannot be registered should say so when it is created, not
    // months later when it is published.
    let commodity_code = match body.commodity_code.as_deref().map(str::trim) {
        Some(raw) if !raw.is_empty() => match dpp_domain::CommodityCode::parse(raw) {
            Ok(code) => Some(code),
            Err(e) => {
                return Err(api_error(
                    StatusCode::UNPROCESSABLE_ENTITY,
                    "VALIDATION_ERROR",
                    &e.to_string(),
                ));
            }
        },
        _ => None,
    };

    let passport = Passport {
        id: PassportId(Uuid::now_v7()),
        product_name: body.product_name,
        // Recorded once, here, from the acts the catalog knows reach this
        // product group — and never recomputed afterwards. The law that governs
        // a product is the law at placing on the market, and the set is not
        // derivable from the product group alone, so a later refresh could only
        // narrow it.
        applicable_instruments: dpp_domain::InstrumentCatalog::new()
            .instrument_refs_for(product_group.catalog_key()),
        // Set by the applicable delegated act, and no adopted act fixes one for
        // any product group yet.
        granularity: None,
        product_group,
        manufacturer: body.manufacturer,
        materials: body.materials.unwrap_or_default(),
        co2e_per_unit,
        repairability_score: body
            .repairability_score
            .map(RepairabilityScore::from_scalar),
        // Populated by the service's `apply_compliance`/`apply_lint` after creation.
        compliance_result: None,
        lint_result: None,
        product_group_data: body.product_group_data,
        personal_data: body.personal_data,
        status: PassportStatus::Draft,
        qr_code_url: None,
        jws_signature: None,
        public_jws_signature: None,
        disclosure_signatures: Default::default(),
        created_at: Utc::now(),
        updated_at: Utc::now(),
        published_at: None,
        placed_on_market_date: body.placed_on_market_date,
        schema_version,
        batch_id: body.batch_id,
        retention_locked: false,
        version: 1,
        supersedes_id: body.supersedes_id,
        derived_from: body.derived_from,
        component_refs: body.component_refs,
        // A serial identifies one physical unit, which is only meaningful once
        // `granularity` says the passport covers one — and it is `None` above
        // because no adopted delegated act fixes a granularity yet. Wiring a
        // serial through the create body before then would let a caller stamp
        // one onto a passport whose own record does not claim to be per-unit.
        serial_number: None,
        // Declared by the caller, and only here: `lifeStatus` is in core's
        // `PROTECTED_PATCH_FIELDS`, so a patch cannot reach it and this is the
        // one request that can carry it.
        //
        // The comment this replaces said it was "set by the life-status
        // transitions" — there were none, and there was no create field either,
        // so every passport this node produced carried `None` permanently and
        // the core rule that checks the field's consistency had nothing to check.
        //
        // `None` stays a legitimate answer: it is what every non-battery product
        // group carries, and for a battery it reads as *not stated* rather than
        // *not applicable*. Publish does not refuse it — the lint says so instead,
        // because a default here would be a claim about a unit nobody made and a
        // published passport is corrected by a successor rather than an edit.
        life_status: body.life_status,
        // Stated by the service, which holds the operator's own details: the
        // request carries only the role and basis it wants stated
        // (`responsibility`), and the node's default applies when it carries none.
        // See `PassportService::create_stating`.
        responsible_operator: None,
        retention_until: None,
        product_id: None,
        commodity_code: commodity_code.map(Into::into),
        operator_identifier: None,
        facility: None,
        seal: None,
        // The serial the operator attributed, if any; otherwise the carrier
        // prints the default derived from the passport id. Settled here and
        // never again: it is protected from a patch, and an amendment carries
        // it forward (see `amend`).
        carrier_serial: body.carrier_serial,
    };

    Ok(passport)
}

/// `422` when `body` declares a `supersedesId` that names no stored passport, and
/// `None` when it names one or declares none.
///
/// Apart from [`validate_create_request`] because it reads the store, which that
/// function, a pure check of the body, does not. The dry-run route calls it too,
/// so a preview cannot pass what create refuses. Without it the insert is what
/// finds out, on its foreign key, and answers `500`.
pub async fn unknown_predecessor(
    state: &AppState,
    body: &CreatePassportRequest,
) -> Option<axum::response::Response> {
    let id = body.supersedes_id?;
    match state.service.find_by_id(id).await {
        Ok(_) => None,
        Err(dpp_domain::DppError::NotFound(_)) => Some(api_error(
            StatusCode::UNPROCESSABLE_ENTITY,
            "VALIDATION_ERROR",
            "supersedesId must reference an existing passport.",
        )),
        Err(e) => Some(internal_error(e)),
    }
}

/// `409` when the serial `body` attributes is already held by another passport
/// under its GTIN, and `None` when it is free or none is attributed.
///
/// Apart from [`validate_create_request`] because it reads the store, which that
/// function, a pure check of the body, does not. The dry-run route calls both, so
/// a preview cannot pass what create refuses.
///
/// A `409` and not a `422`: nothing is wrong with the serial. The record it would
/// create conflicts with one that exists, and the caller's remedy is a different
/// serial or a declared successor. The passport it replaces is named by
/// `supersedesId`, and that one never counts against it.
pub async fn carrier_serial_conflict(
    state: &AppState,
    body: &CreatePassportRequest,
) -> Option<axum::response::Response> {
    let serial = body.carrier_serial.as_deref()?;
    // `validate_create_request` has already refused a serial on a passport with
    // no GTIN, so what is read here is the GS1 identifier.
    let identifier = body
        .product_group_data
        .as_ref()
        .and_then(ProductGroupData::product_identifier)?;
    match state
        .service
        .carrier_serial_is_taken(identifier, serial, body.supersedes_id)
        .await
    {
        Ok(false) => None,
        Ok(true) => Some(field_conflict_error(&dpp_domain::ValidationErrors {
            errors: vec![dpp_domain::FieldError {
                field: "/carrierSerial".to_owned(),
                message: format!(
                    "{serial:?} is already attributed to another passport under this GTIN. A \
                     label that names two passports resolves to neither; choose another serial, \
                     or declare this passport as the successor of the one that holds it."
                ),
            }],
        })),
        Err(e) => Some(internal_error(e)),
    }
}

/// Versioned JSON-Schema registry (embedded schemas), built once.
fn schema_registry() -> &'static VersionedSchemaRegistry {
    static REGISTRY: OnceLock<VersionedSchemaRegistry> = OnceLock::new();
    REGISTRY.get_or_init(VersionedSchemaRegistry::new)
}

/// ProductGroup catalog — single source of truth for the current schema version, built once.
fn catalog() -> &'static ProductGroupCatalog {
    static CATALOG: OnceLock<ProductGroupCatalog> = OnceLock::new();
    CATALOG.get_or_init(ProductGroupCatalog::new)
}

/// Validate typed product group data against its versioned JSON schema. New passports
/// validate against the product group's current schema version (matching what the
/// service persists); product groups with no embedded schema are skipped. Returns the
/// human-readable error string on failure.
fn validate_against_schema(sd: &ProductGroupData) -> Result<(), String> {
    let product_group = sd.product_group();
    let key = product_group.catalog_key();
    let Some(version) = catalog().resolve_schema_version(key, None) else {
        return Ok(());
    };
    let mut json = serde_json::to_value(sd).map_err(|e| e.to_string())?;
    // `ProductGroupData` is internally tagged (`#[serde(tag = "product group")]`); the schemas
    // validate the inner object with `additionalProperties: false`, so strip the tag.
    if let Some(obj) = json.as_object_mut() {
        obj.remove("productGroup");
    }
    schema_registry()
        .validate_strict(key, &version, &json)
        .map_err(|errs| errs.to_display())
}

/// True if `s` contains characters that must never appear in DPP free text:
/// the null byte, other C0/C1 control characters (tab/newline/CR excepted), or
/// Unicode bidirectional override/isolate characters (a display-spoofing vector).
fn has_unsafe_text(s: &str) -> bool {
    s.chars().any(|c| {
        c == '\0'
            || (c.is_control() && c != '\t' && c != '\n' && c != '\r')
            || ('\u{202A}'..='\u{202E}').contains(&c) // LRE, RLE, PDF, LRO, RLO
            || ('\u{2066}'..='\u{2069}').contains(&c) // LRI, RLI, FSI, PDI
    })
}

/// A `parentPassportRef.publicJwsHash` must be a lowercase hex SHA-256 digest —
/// 64 hex chars, no uppercase — so it compares byte-for-byte against the
/// recomputed hash of the fetched parent at verify time.
fn is_lowercase_hex_sha256(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Shape-validate a cross-operator passport reference: `https` + the SSRF guard
/// on the URI, and a lowercase-hex SHA-256 pin. Returns a field-qualified
/// message on failure (`field` names the offending JSON field).
fn validate_passport_ref(r: &PassportRef, field: &str) -> Result<(), String> {
    validate_public_https_url(&r.uri).map_err(|e| format!("{field}.uri: {e}"))?;
    if !is_lowercase_hex_sha256(&r.public_jws_hash) {
        return Err(format!(
            "{field}.publicJwsHash must be a lowercase hex SHA-256 digest"
        ));
    }
    Ok(())
}

#[cfg(test)]
mod parent_ref_hash {
    use super::is_lowercase_hex_sha256;

    #[test]
    fn accepts_only_64_lowercase_hex() {
        assert!(is_lowercase_hex_sha256(
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        ));
        assert!(!is_lowercase_hex_sha256(&"A".repeat(64))); // uppercase
        assert!(!is_lowercase_hex_sha256(&"a".repeat(63))); // too short
        assert!(!is_lowercase_hex_sha256(&"a".repeat(65))); // too long
        assert!(!is_lowercase_hex_sha256(&"g".repeat(64))); // non-hex
    }
}

#[cfg(test)]
mod security_regression {
    //! Free-text DPP fields must reject these before they reach the DB:
    //! - **F8** (null bytes / C0-C1 control chars stored verbatim)
    //! - **F12** (Unicode bidi override/isolate → display-spoofing/phishing)
    use super::has_unsafe_text;

    #[test]
    fn rejects_null_byte() {
        assert!(has_unsafe_text("ACME\0Corp")); // F8
    }

    #[test]
    fn rejects_bidi_override_and_isolate() {
        assert!(has_unsafe_text("invoice\u{202E}gpj.exe")); // F12: RLO
        assert!(has_unsafe_text("a\u{2066}b")); // F12: LRI
    }

    #[test]
    fn rejects_other_control_chars() {
        assert!(has_unsafe_text("bell\u{0007}")); // BEL (C0)
    }

    #[test]
    fn allows_normal_text_and_whitespace() {
        assert!(!has_unsafe_text(
            "Eco Jacket — 70% cotton, 30% recycled polyester"
        ));
        assert!(!has_unsafe_text("line1\nline2\tcol\r")); // tab/newline/CR are allowed
        assert!(!has_unsafe_text("Café Müller 30°C")); // accented/degree chars are fine
    }
}

#[cfg(test)]
mod schema_validation {
    //! M-1: typed product group data is also validated against its versioned JSON schema
    //! on the write path, catching schema-only constraints the Rust types miss.
    use super::*;
    use dpp_domain::Gtin;
    use dpp_domain::product_group::{BatteryChemistry, BatteryData, BatteryType};

    fn valid_battery() -> ProductGroupData {
        ProductGroupData::Battery(Box::new(BatteryData {
            product_identifier: dpp_domain::ProductIdentifier::gs1(
                Gtin::parse("09506000134352").unwrap(),
            ),
            battery_chemistry: BatteryChemistry::Lfp,
            nominal_voltage_v: 3.2,
            nominal_capacity_ah: 100.0,
            expected_lifetime_cycles: Some(3000),
            co2e_per_unit_kg: Some(85.4),
            recycled_content_cobalt_pct: None,
            recycled_content_lithium_pct: Some(12.5),
            recycled_content_nickel_pct: None,
            state_of_health_pct: None,
            rated_capacity_kwh: Some(32.0),
            carbon_footprint_class: None,
            due_diligence_url: None,
            cathode_material: None,
            anode_material: None,
            electrolyte_material: None,
            critical_raw_materials: None,
            disassembly_instructions_url: None,
            soh_methodology: None,
            operating_temp_min_c: None,
            operating_temp_max_c: None,
            rated_energy_wh: None,
            recycled_content_lead_pct: None,
            battery_weight_kg: None,
            battery_type: BatteryType::Industrial,
            round_trip_efficiency_pct: None,
            internal_resistance_mohm: None,
            manufacturing_date: None,
            manufacturing_place: None,
            battery_model_id: None,
            battery_passport_number: None,
            placed_on_market_date: None,
            carbon_footprint_class_ruleset_id: None,
            carbon_footprint_class_ruleset_version: None,
            recycled_content_reporting_year: None,
            state_of_health: None,
            expected_lifetime: None,
            // Annex VI Part A / Annex XIII points 1-3, added in dpp-core 0.17.0.
            // All optional and none of them load-bearing for what these tests
            // assert, so all `None`.
            battery_status: None,
            capacity_threshold_for_exhaustion_pct: None,
            commercial_warranty_period_months: None,
            component_part_numbers: None,
            cycle_life_test_c_rate: None,
            dynamic_performance: None,
            eu_declaration_of_conformity: None,
            expected_lifetime_reference_test: None,
            hazard_symbol: None,
            hazardous_substances: None,
            initial_round_trip_efficiency_pct: None,
            internal_cell_resistance_mohm: None,
            internal_pack_resistance_mohm: None,
            marking_information: None,
            maximum_voltage_v: None,
            minimal_voltage_v: None,
            not_in_use_temperature_range: None,
            not_in_use_temperature_reference_test: None,
            original_power_capability_w: None,
            power_limit_max_w: None,
            power_limit_min_w: None,
            power_temperature_range: None,
            renewable_content_pct: None,
            round_trip_efficiency_at_half_cycle_life_pct: None,
            safety_measures: None,
            spare_parts_contacts: None,
            test_report_results: None,
            usable_extinguishing_agent: None,
            usage_history: None,
            voltage_temperature_range: None,
            waste_battery_information: None,
            due_diligence_operator_scope: None,
        }))
    }

    #[test]
    fn product_group_data_carries_internal_tag() {
        // Documents the assumption that `validate_against_schema` strips: the
        // internally-tagged enum emits a `product_group` field the schema forbids.
        let json = serde_json::to_value(valid_battery()).unwrap();
        assert_eq!(json["productGroup"], "battery");
    }

    #[test]
    fn valid_battery_passes_versioned_schema() {
        // Resolves to battery v2.0.0; passes only because the `product_group` tag is
        // stripped (the schema uses additionalProperties: false).
        assert!(validate_against_schema(&valid_battery()).is_ok());
    }

    #[test]
    fn schema_rejects_pattern_violation_the_types_allow() {
        // A GTIN of the wrong length is rejected by the schema's `^[0-9]{14}$`
        // pattern — a constraint the Rust types don't carry on the wire shape.
        let version = catalog()
            .resolve_schema_version("battery", None)
            .expect("battery has a current schema");
        let mut json = serde_json::to_value(valid_battery()).unwrap();
        json.as_object_mut().unwrap().remove("productGroup");
        // The unmodified body passes, so the refusal below is the pattern's.
        assert!(
            schema_registry()
                .validate_if_present("battery", &version, &json)
                .is_ok(),
            "the valid battery must pass before one field is broken"
        );
        json["productIdentifier"]["gtin"] = serde_json::json!("123"); // too short for ^[0-9]{14}$
        assert!(
            schema_registry()
                .validate_if_present("battery", &version, &json)
                .is_err(),
            "schema must reject a GTIN that violates its pattern"
        );
    }
}

#[cfg(test)]
mod manufacturer_fields {
    //! What the create route does with the three manufacturer fields core 0.20.0
    //! added. Each is optional on the wire, and "optional" is not "unchecked".

    use super::*;

    fn body(manufacturer: serde_json::Value) -> CreatePassportRequest {
        serde_json::from_value(serde_json::json!({
            "productName": "Widget",
            "manufacturer": manufacturer,
        }))
        .expect("body must deserialize")
    }

    #[test]
    fn an_unassigned_country_code_is_refused_not_merely_a_misshapen_one() {
        // `XX` is two upper-case letters, so a shape check passes it. It is not
        // an assigned ISO 3166-1 alpha-2 code, which is the actual requirement —
        // and the reason the country has its own field rather than sitting in
        // `address`, where nothing could check it at all.
        assert!(
            validate_create_request(&body(
                serde_json::json!({ "name": "M", "address": "A", "country": "XX" })
            ))
            .is_some(),
            "an unassigned country code must be refused"
        );
        assert!(
            validate_create_request(&body(
                serde_json::json!({ "name": "M", "address": "A", "country": "de" })
            ))
            .is_some(),
            "a lower-case country code must be refused rather than normalised"
        );
        assert!(
            validate_create_request(&body(
                serde_json::json!({ "name": "M", "address": "A", "country": "DE" })
            ))
            .is_none(),
            "an assigned, upper-case country code must be accepted"
        );
        assert!(
            validate_create_request(&body(serde_json::json!({ "name": "M", "address": "A" })))
                .is_none(),
            "an unstated country is not an invalid one"
        );
    }

    #[test]
    fn the_new_free_text_fields_are_swept_for_control_characters() {
        // Both land in the same public view as `name` and `address` beside them,
        // so a right-to-left override in either spoofs a display exactly as it
        // would there. A field is not exempt from the sweep because it is new.
        for field in ["registeredTradeName", "electronicAddress"] {
            let mut m = serde_json::json!({ "name": "M", "address": "A" });
            m[field] = serde_json::json!(format!("invoice{}gpj.exe", '\u{202E}'));
            assert!(
                validate_create_request(&body(m)).is_some(),
                "a bidirectional override in `{field}` must be refused"
            );
        }
    }
}

#[cfg(test)]
mod carrier_serial {
    //! What the create route does with the serial an operator attributes to a
    //! passport's GS1 carrier. Optional on the wire, and "optional" is not
    //! "unchecked": a value GS1 would reject must not become a label.

    use super::*;

    fn body(identifier: serde_json::Value, serial: Option<&str>) -> CreatePassportRequest {
        let mut body = serde_json::json!({
            "productName": "All-season 205/55R16",
            "manufacturer": { "name": "M", "address": "A" },
            "productGroupData": {
                "productGroup": "tyre",
                "productIdentifier": identifier,
                "tyreClass": "C1",
                "fuelEfficiencyClass": "A",
                "wetGripClass": "A",
                "externalRollingNoiseDb": 70.0
            }
        });
        if let Some(serial) = serial {
            body["carrierSerial"] = serde_json::json!(serial);
        }
        serde_json::from_value(body).expect("body must deserialize")
    }

    fn gs1() -> serde_json::Value {
        serde_json::json!({ "scheme": "gs1", "gtin": "09506000134352" })
    }

    /// The refusal's status and sentence.
    async fn refusal(body: &CreatePassportRequest) -> (StatusCode, String) {
        let response = validate_create_request(body).expect("the body must be refused");
        let status = response.status();
        let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .expect("read body");
        let problem: serde_json::Value = serde_json::from_slice(&bytes).expect("problem json");
        (
            status,
            problem["detail"].as_str().unwrap_or_default().to_owned(),
        )
    }

    #[test]
    fn a_serial_gs1_would_print_is_accepted() {
        assert!(
            validate_create_request(&body(gs1(), Some("SN-2026-0001"))).is_none(),
            "a serial AI 21 admits must pass every create validation"
        );
        assert!(
            validate_create_request(&body(gs1(), None)).is_none(),
            "no serial is the default, not an invalid one"
        );
    }

    #[tokio::test]
    async fn a_serial_gs1_would_reject_is_refused_with_the_rule_named() {
        for (serial, named) in [
            ("", "must not be empty"),
            (&"X".repeat(21), "at most 20"),
            ("SN 1", "outside GS1 CSET 82"),
        ] {
            let (status, detail) = refusal(&body(gs1(), Some(serial))).await;
            assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{serial:?}");
            assert!(
                detail.contains("carrierSerial") && detail.contains(named),
                "{serial:?} must be refused naming the field and the rule, got: {detail}"
            );
        }
    }

    /// Only a passport identified by a GTIN has a GS1 carrier. A serial on any
    /// other can never be printed, and accepting it would read as an attribution
    /// that does nothing: a field that exists and is never used.
    #[tokio::test]
    async fn a_serial_on_a_passport_with_no_gtin_is_refused() {
        let did = serde_json::json!({ "scheme": "did", "did": "did:web:example.com:item:0001" });
        let link = serde_json::json!({
            "scheme": "identificationLink",
            "url": "https://example.com/p/abc"
        });
        for identifier in [did, link] {
            // Without the serial the same body is fine, so what is refused below
            // is the serial and nothing else about it.
            assert!(
                validate_create_request(&body(identifier.clone(), None)).is_none(),
                "{identifier} must be an acceptable identifier on its own"
            );
            let (status, detail) = refusal(&body(identifier.clone(), Some("SN-1"))).await;
            assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{identifier}");
            assert!(
                detail.contains("carrierSerial") && detail.contains("GTIN"),
                "{identifier}: {detail}"
            );
        }

        // Nor on a passport with no product group data at all.
        let bare: CreatePassportRequest = serde_json::from_value(serde_json::json!({
            "productName": "Widget",
            "manufacturer": { "name": "M", "address": "A" },
            "carrierSerial": "SN-1"
        }))
        .expect("body must deserialize");
        let (status, _) = refusal(&bare).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    }
}

#[cfg(test)]
mod gtin_boundary {
    //! Where a malformed GTIN is actually refused.
    //!
    //! Every typed payload declares `productIdentifier: ProductIdentifier`, whose GS1
    //! arm holds a `Gtin`, and `Gtin`'s `Deserialize`
    //! calls `Gtin::parse`. So a bad check digit is rejected while the request
    //! body is being parsed, for every product group at once, before any handler
    //! validation runs. These tests pin that, because the handler's own GTIN
    //! check reads as if it were the thing enforcing it.
    use super::*;

    fn tyre_body(gtin: &str) -> serde_json::Value {
        serde_json::json!({
            "productName": "All-season 205/55R16",
            "manufacturer": { "name": "M", "address": "A" },
            "productGroupData": {
                "productGroup": "tyre",
                "productIdentifier": { "scheme": "gs1", "gtin": gtin },
                "tyreClass": "C1",
                "fuelEfficiencyClass": "A",
                "wetGripClass": "A",
                "externalRollingNoiseDb": 70.0
            }
        })
    }

    #[test]
    fn a_bad_check_digit_is_refused_while_the_body_is_parsed() {
        // Valid 14-digit shape, wrong GS1 mod-10 check digit.
        let err = serde_json::from_value::<CreatePassportRequest>(tyre_body("09506000134353"))
            .expect_err("a bad check digit must not deserialize");
        assert!(
            err.to_string().to_lowercase().contains("check digit"),
            "the rejection should name the check digit, got: {err}"
        );
    }

    #[test]
    fn a_valid_gtin_parses_and_the_request_is_accepted() {
        let body = serde_json::from_value::<CreatePassportRequest>(tyre_body("09506000134352"))
            .expect("a valid GTIN must deserialize");
        assert!(
            validate_create_request(&body).is_none(),
            "a well-formed tyre body must pass every create validation"
        );
    }

    #[test]
    fn the_handler_reads_the_gtin_generically_not_battery_only() {
        // The handler asks the payload rather than matching on the variant. If
        // this ever returns `None` for a product group that declares a `gtin`,
        // the check silently stops covering it — which is how it came to cover
        // battery alone.
        let body =
            serde_json::from_value::<CreatePassportRequest>(tyre_body("09506000134352")).unwrap();
        let data = body.product_group_data.expect("payload present");
        assert_eq!(data.gtin(), Some("09506000134352"));
    }
}

/// Every validation `POST /api/v1/dpp` applies to a request body, with no side
/// effects. Returns the rejection response, or `None` when the body would be
/// accepted.
///
/// Extracted so the dry-run endpoint runs *this* rather than a second copy — a
/// preview that disagreed with the real thing would be worse than none, because
/// the direction it disagrees is the direction bad data gets through.
pub fn validate_create_request(body: &CreatePassportRequest) -> Option<axum::response::Response> {
    // Shadows the module-level helper so every check below keeps the exact
    // form it had inside `create_handler` — the extraction is a move, not a
    // rewrite, and the compiler enforces that.
    fn api_error(status: StatusCode, code: &str, detail: &str) -> Option<axum::response::Response> {
        Some(super::error::api_error(status, code, detail))
    }
    if body.product_name.trim().is_empty() {
        return api_error(
            StatusCode::UNPROCESSABLE_ENTITY,
            "VALIDATION_ERROR",
            "productName is required",
        );
    }
    if body.manufacturer.name.trim().is_empty() || body.manufacturer.address.trim().is_empty() {
        return api_error(
            StatusCode::UNPROCESSABLE_ENTITY,
            "VALIDATION_ERROR",
            "manufacturer.name and manufacturer.address are required",
        );
    }

    // Reject control / bidirectional-override characters in free text — they have
    // no place in DPP data and enable display spoofing and downstream injection.
    let text_fields = [
        body.product_name.as_str(),
        body.manufacturer.name.as_str(),
        body.manufacturer.address.as_str(),
        // The two free-text manufacturer fields land in the same public view as
        // `name` and `address` beside them, so they are swept on the same terms.
        // A new field is not exempt because it is new.
        body.manufacturer
            .registered_trade_name
            .as_deref()
            .unwrap_or(""),
        body.manufacturer
            .electronic_address
            .as_deref()
            .unwrap_or(""),
        body.batch_id.as_deref().unwrap_or(""),
    ];
    if text_fields.iter().any(|s| has_unsafe_text(s)) {
        return api_error(
            StatusCode::UNPROCESSABLE_ENTITY,
            "VALIDATION_ERROR",
            "text fields must not contain control or bidirectional characters",
        );
    }

    // The serial an operator attributes to the passport's GS1 carrier. Core's
    // `Passport::validate` refuses a value GS1 would reject, but only once the
    // service holds the assembled record, and this route names the field and says
    // why a round-trip earlier. A dry run therefore says the same thing.
    if let Some(serial) = body.carrier_serial.as_deref() {
        if let Some(problem) = dpp_types::carrier_serial_problem(serial) {
            return api_error(
                StatusCode::UNPROCESSABLE_ENTITY,
                "VALIDATION_ERROR",
                &format!("carrierSerial {problem}"),
            );
        }
        // Only a GTIN has a GS1 carrier. A serial on any other passport could
        // never be printed, and accepting it would be an attribution that does
        // nothing.
        let has_gtin = body
            .product_group_data
            .as_ref()
            .and_then(ProductGroupData::product_identifier)
            .is_some_and(|id| id.gtin().is_some());
        if !has_gtin {
            return api_error(
                StatusCode::UNPROCESSABLE_ENTITY,
                "VALIDATION_ERROR",
                "carrierSerial is the serial a GS1 carrier prints, and only a passport \
                 identified by a GTIN has one",
            );
        }
    }

    // Numeric sanity: footprints/scores must be finite and in range.
    if let Some(co2e) = body.co2e_per_unit
        && (!co2e.is_finite() || co2e < 0.0)
    {
        return api_error(
            StatusCode::UNPROCESSABLE_ENTITY,
            "VALIDATION_ERROR",
            "co2ePerUnit must be a finite, non-negative number",
        );
    }
    if let Some(score) = body.repairability_score
        && (!score.is_finite() || !(0.0..=10.0).contains(&score))
    {
        return api_error(
            StatusCode::UNPROCESSABLE_ENTITY,
            "VALIDATION_ERROR",
            "repairabilityScore must be between 0 and 10",
        );
    }

    if let Some(ref sd) = body.product_group_data {
        if let Err(errs) = validate_product_group_data(sd) {
            return api_error(
                StatusCode::UNPROCESSABLE_ENTITY,
                "VALIDATION_ERROR",
                &errs.to_display(),
            );
        }

        // No GTIN check here, deliberately. Every typed payload declares
        // `gtin: Gtin`, and `Gtin`'s `Deserialize` calls `Gtin::parse`, so a bad
        // check digit is refused while this body is being parsed — for all
        // eleven product groups that carry one, before this function is
        // reached. `Gtin`'s inner field is private and `parse` is the only
        // constructor, so a `Gtin` that has not been validated cannot exist.
        //
        // What stood here re-validated `ProductGroupData::Battery`'s already-parsed
        // GTIN and could not fail. It read as the thing enforcing GTIN validity
        // for battery and no other product group, which is the opposite of what
        // was true. See the `gtin_boundary` tests.

        // JSON-Schema validation against the product group's current versioned schema —
        // catches schema-only constraints (string patterns, enum sets, numeric
        // ranges) that the Rust types don't express.
        if let Err(msg) = validate_against_schema(sd) {
            return api_error(StatusCode::UNPROCESSABLE_ENTITY, "VALIDATION_ERROR", &msg);
        }
    }

    // Lineage/BOM refs are fetched cross-operator at verify time, so hold each
    // URI to the same SSRF guard as webhooks (https, no internal hosts) and
    // require the pin to be a lowercase hex SHA-256. Local cycles among
    // `componentRefs` are refused later by the service (it has the repo).
    // Membership against the assigned ISO 3166-1 alpha-2 set, not a
    // two-uppercase-letters shape check: `XX` and `de` are both refused. The
    // same rule the transfer route already holds its operator countries to, and
    // the reason the country has its own field rather than sitting in `address`
    // — a value in free text cannot be checked at all.
    if body.manufacturer.validate_country().is_err() {
        return api_error(
            StatusCode::UNPROCESSABLE_ENTITY,
            "VALIDATION_ERROR",
            "manufacturer.country must be an assigned ISO 3166-1 alpha-2 code in upper case",
        );
    }

    for (i, d) in body.derived_from.iter().enumerate() {
        if let Err(e) = validate_passport_ref(&d.reference, &format!("derivedFrom[{i}]")) {
            return api_error(StatusCode::UNPROCESSABLE_ENTITY, "VALIDATION_ERROR", &e);
        }
    }
    for (i, c) in body.component_refs.iter().enumerate() {
        // The service's own rule, reused rather than restated — it also covers
        // the quantity, which create would otherwise accept unchecked.
        if let Err(e) = crate::domain::service::validate_component_ref(c, i) {
            return api_error(StatusCode::UNPROCESSABLE_ENTITY, "VALIDATION_ERROR", &e);
        }
    }
    // The role must be one the basis can name. Core answers that and the request
    // is refused on its answer, since the node would sign what the request says.
    if let Some(responsibility) = &body.responsibility
        && let Err(reason) = responsibility.check()
    {
        return api_error(
            StatusCode::UNPROCESSABLE_ENTITY,
            "VALIDATION_ERROR",
            &format!("responsibility: {reason}"),
        );
    }

    // ProductGroup is the dispatch key: explicit if supplied, else derived from the
    // typed product group data, else Other. Derived again here rather than passed in —
    // it is pure, and computing it locally keeps this function callable on a
    // bare request body with nothing else in hand.
    // 🚨 **The two declarations must agree, and this is a disclosure rule, not
    // tidiness.**
    //
    // A create body can carry an explicit `productGroup` *and* a
    // `productGroupData` whose internal tag says something else. Nothing
    // compared them, and the two are read by different things: the explicit
    // value becomes the stored `product_group` and picks `schemaVersion`, while
    // the payload is schema-validated against its own tag. Both halves pass.
    //
    // What that reaches is the public view. `publish` filters through
    // `ProductGroupAccessPolicy::for_schema_version(passport.product_group, …)`
    // — the **label** — and a policy that resolves is not the fail-closed case,
    // so the backstop never fires. Every payload field the label's table does
    // not name falls to `default_disclosure`, which is `Public`. Battery's table
    // names neither `svhcSubstances` nor `disassemblyInstructions`; textile's
    // marks both `restricted`. So textile data under a battery label publishes
    // the REACH Art. 33 substance declarations — and signs them into
    // `publicJwsSignature`, where a published passport cannot be edited, only
    // superseded.
    //
    // Refused rather than reconciled: either choice silently discards a
    // declaration the caller made, and this is a create, so there is no existing
    // record whose meaning a rejection would change.
    if let (Some(explicit), Some(data)) = (&body.product_group, &body.product_group_data)
        && explicit != &data.product_group()
    {
        return api_error(
            StatusCode::UNPROCESSABLE_ENTITY,
            "VALIDATION_ERROR",
            &format!(
                "productGroup says `{}` and productGroupData says `{}`. They select different \
                 disclosure tables, so a passport carrying both would be published under one \
                 product group's rules while holding another's data. Send one, or make them agree.",
                explicit.catalog_key(),
                data.product_group().catalog_key()
            ),
        );
    }

    let product_group = body
        .product_group
        .clone()
        .or_else(|| body.product_group_data.as_ref().map(|d| d.product_group()))
        .unwrap_or_else(|| ProductGroup::Other("other".to_owned()));
    let schema_version = catalog()
        .resolve_schema_version(product_group.catalog_key(), None)
        .unwrap_or_else(|| "1.0.0".into());

    if let Some(requested) = body.schema_version.as_deref()
        && requested != schema_version
    {
        return api_error(
            StatusCode::UNPROCESSABLE_ENTITY,
            "VALIDATION_ERROR",
            &format!(
                "schemaVersion must be `{schema_version}` for product_group `{}` (or omitted); \
                 `{requested}` was requested. A new passport is always written at the \
                 product_group's current schema version — the stored version selects the \
                 disclosure table its public view is signed under, so it is not the \
                 caller's to choose.",
                product_group.catalog_key()
            ),
        );
    }

    if let Some(life_status) = body.life_status {
        // ✅ Annex XIII point 4(c) of Reg. (EU) 2023/1542 enumerates the literal
        // values this status is "defined as", and only that regulation defines
        // them. A textile passport asserting `original` would be borrowing a
        // battery term for a question its own instrument does not ask — so this
        // is refused rather than silently stored, which would put a claim on the
        // record that nothing supports.
        if product_group != ProductGroup::Battery {
            return api_error(
                StatusCode::UNPROCESSABLE_ENTITY,
                "VALIDATION_ERROR",
                &format!(
                    "lifeStatus is defined by Annex XIII point 4(c) of Reg. (EU) 2023/1542 and \
                     applies to batteries; product_group `{}` has no such vocabulary. Omit it.",
                    product_group.catalog_key()
                ),
            );
        }

        // 🚨 `waste` is a transition, not a creation state.
        //
        // The other four describe how a unit came to be, and under Art. 77(7)
        // each operation produces a new passport — so a repurposed unit is
        // created as `repurposed`. `waste` is the one that happens to a record
        // which continues, and the article's second subparagraph makes it a
        // responsibility handover as well. Accepting it here would let a caller
        // record the end of a life this node never saw, with no predecessor, no
        // version bump and no transfer.
        if life_status == LifeStatus::Waste {
            return api_error(
                StatusCode::UNPROCESSABLE_ENTITY,
                "VALIDATION_ERROR",
                "lifeStatus `waste` cannot be set when a passport is created. It is a \
                 transition of an existing record and, under Art. 77(7) second subparagraph, \
                 a transfer of responsibility — so it belongs to a versioning event on the \
                 passport that is becoming waste, not to the creation of a new one.",
            );
        }

        // The consistency between a status and the operation that produced it is
        // core's rule (`dpp_rules::lineage::check_life_status_consistency`) and is
        // reported as a lint finding rather than refused here. Deliberate: lints
        // in this workspace are advisory and never block a write, and a create
        // that refused would also have to refuse every import row, where the
        // derivation edges cannot be expressed at all.
    }

    None
}

#[cfg(test)]
mod life_status_at_create {
    //! Where `lifeStatus` can be set, and where it cannot.
    //!
    //! ✅ COMPLIANCE-PIN: Annex XIII point 4(c) of Reg. (EU) 2023/1542, and
    //! Art. 77(7) for why four of the five values are create-time.
    //!
    //! 🚨 Before this, the field could not be set **at all**. It was in core's
    //! `PROTECTED_PATCH_FIELDS` so `PATCH` refused it, the create body had no
    //! field for it, and the handler wrote a literal `None` under a comment
    //! saying it was "set by the life-status transitions" — of which there were
    //! none. So every passport this node produced carried `None` for ever, the
    //! read route served a field nothing could fill, and core's consistency rule
    //! had nothing to check.
    use super::*;

    fn body(product_group: &str, life_status: serde_json::Value) -> serde_json::Value {
        let mut b = serde_json::json!({
            "productName": "A unit",
            "manufacturer": { "name": "M", "address": "A" },
            "productGroup": product_group,
        });
        if !life_status.is_null() {
            b["lifeStatus"] = life_status;
        }
        b
    }

    fn parse(v: serde_json::Value) -> CreatePassportRequest {
        serde_json::from_value(v).expect("a well-formed create body")
    }

    /// A battery may be created as any of the four operation outcomes.
    ///
    /// Art. 77(7) makes each operation produce a *new* passport, so a repurposed
    /// unit is created as `repurposed` rather than transitioned into it.
    #[test]
    fn a_battery_may_be_created_in_any_status_an_operation_produces() {
        for status in ["original", "repurposed", "re-used", "remanufactured"] {
            let req = parse(body("battery", serde_json::json!(status)));
            assert!(
                req.life_status.is_some(),
                "`{status}` must parse into the request"
            );
            assert!(
                validate_create_request(&req).is_none(),
                "`{status}` is a lawful creation state and must be accepted"
            );
        }
    }

    /// 🚨 `waste` is refused, because it is a transition and a handover.
    ///
    /// It is the one value that happens to a record which continues, and under
    /// Art. 77(7)'s second subparagraph it moves responsibility too. Accepting
    /// it here would let a caller record the end of a life this node never saw —
    /// with no predecessor, no version bump and no transfer.
    #[test]
    fn a_passport_cannot_be_created_already_waste() {
        let req = parse(body("battery", serde_json::json!("waste")));
        assert_eq!(
            req.life_status,
            Some(LifeStatus::Waste),
            "it parses — the refusal is a decision, not a parse failure"
        );
        assert!(
            validate_create_request(&req).is_some(),
            "and creating a passport that is already waste must be refused"
        );
    }

    /// The vocabulary belongs to one regulation, so it belongs to one product
    /// group.
    ///
    /// Only Reg. (EU) 2023/1542 defines these values. A textile passport
    /// asserting `original` would be borrowing a battery term for a question its
    /// own instrument does not ask, so it is refused rather than stored — a
    /// stored claim nothing supports is worse than a rejected request.
    #[test]
    fn a_non_battery_passport_may_not_claim_a_battery_vocabulary() {
        let req = parse(body("textile", serde_json::json!("original")));
        assert!(
            validate_create_request(&req).is_some(),
            "textile has no Annex XIII point 4(c) status and must not be given one"
        );
    }

    /// Omitting it stays lawful, for every product group.
    ///
    /// `None` is what every non-battery group carries. For a battery it reads as
    /// *not stated* rather than *not applicable*, and publish does not refuse it:
    /// the lint says so instead, because defaulting would put a claim about a
    /// unit on a record that is about to be signed, and a published passport is
    /// corrected by a successor rather than edited.
    #[test]
    fn omitting_it_is_lawful_for_every_product_group() {
        for group in ["battery", "textile"] {
            let req = parse(body(group, serde_json::Value::Null));
            assert_eq!(req.life_status, None);
            assert!(
                validate_create_request(&req).is_none(),
                "`{group}` must be creatable without a life status"
            );
        }
    }
}

#[cfg(test)]
mod the_label_must_match_its_payload {
    //! A passport's product group is the key that picks the disclosure table its
    //! public view is filtered and signed under. These pin that it cannot
    //! disagree with the payload it is filtering.
    //!
    //! 🚨 The failure this prevents is a **disclosure** one, not a tidiness one.
    //! `publish` resolves `ProductGroupAccessPolicy::for_schema_version` from the
    //! stored `product_group` — the label. A coherent-but-wrong label resolves
    //! perfectly, so `audience_view`'s fail-closed backstop (which keys on the
    //! policy failing to resolve) never fires, and every payload field the
    //! label's table does not name falls to `default_disclosure`, which is
    //! `Public`. Battery's table names neither `svhcSubstances` nor
    //! `disassemblyInstructions`; textile's marks both `restricted`.
    use super::*;

    fn textile_payload() -> serde_json::Value {
        serde_json::json!({
            "productGroup": "textile",
            "productIdentifier": { "scheme": "gs1", "gtin": "09506000134352" },
            "fibreComposition": [{ "fibre": "cotton", "pct": 100.0 }],
            "careInstructions": "wash cold",
            "countryOfOrigin": "PT",
            "chemicalComplianceStandard": "oeko-tex-100",
        })
    }

    fn parse(v: serde_json::Value) -> CreatePassportRequest {
        serde_json::from_value(v).expect("a well-formed create body")
    }

    /// 🚨 A label that contradicts its payload is refused at create.
    #[test]
    fn a_product_group_that_contradicts_its_payload_is_refused() {
        let req = parse(serde_json::json!({
            "productName": "A unit",
            "manufacturer": { "name": "M", "address": "A" },
            "productGroup": "battery",
            "productGroupData": textile_payload(),
        }));

        assert!(
            validate_create_request(&req).is_some(),
            "battery label over textile data must be refused — it would publish textile's \
             restricted fields through battery's disclosure table"
        );
    }

    /// The two agreeing is the ordinary case and stays lawful.
    #[test]
    fn a_label_that_matches_its_payload_is_accepted() {
        let req = parse(serde_json::json!({
            "productName": "A unit",
            "manufacturer": { "name": "M", "address": "A" },
            "productGroup": "textile",
            "productGroupData": textile_payload(),
        }));

        assert!(
            validate_create_request(&req).is_none(),
            "a body whose two declarations agree must be accepted"
        );
    }

    /// Declaring only the payload stays lawful — the label is derived from it.
    ///
    /// The check is about a *contradiction*, not about requiring both. Omitting
    /// the explicit group is the documented way to let `productGroupData` decide.
    #[test]
    fn omitting_the_explicit_group_is_not_a_contradiction() {
        let req = parse(serde_json::json!({
            "productName": "A unit",
            "manufacturer": { "name": "M", "address": "A" },
            "productGroupData": textile_payload(),
        }));

        assert!(
            validate_create_request(&req).is_none(),
            "with no explicit productGroup there is nothing to contradict"
        );
    }

    /// And a label with no payload at all is still fine.
    #[test]
    fn a_label_with_no_payload_is_not_a_contradiction() {
        let req = parse(serde_json::json!({
            "productName": "A unit",
            "manufacturer": { "name": "M", "address": "A" },
            "productGroup": "battery",
        }));

        assert!(validate_create_request(&req).is_none());
    }
}
