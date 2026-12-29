//! Handler for `GET /dpp/{dppId}` — serves the signed public view as data: the
//! payload that was signed, the same as JSON-LD, or the proof itself.

use axum::{
    extract::{Path, State},
    http::{HeaderMap, StatusCode, header},
    response::IntoResponse,
};
use dpp_common::http_problem;
use dpp_digital_link::DppMediaType;
use serde_json::Value;

use dpp_domain::Audience;
use dpp_domain::access::{
    DocumentScope, ProductGroupAccessPolicy, filter_by_audience, filter_by_audience_in_scope,
};
use dpp_domain::product_group::ProductGroup;

use crate::{infra::did, state::AppState};

/// The representations in which the signed public view is served as data.
///
/// All three come from one proof, `publicJwsSignature`, so what a reader gets in
/// one of them can be checked against another.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignedRepresentation {
    /// `application/json`: the payload the proof covers, byte for byte.
    Payload,
    /// `application/ld+json`: the payload with its JSON-LD context and the proof.
    JsonLd,
    /// `application/jose`: the proof, a compact JWS that carries the payload.
    Proof,
}

impl SignedRepresentation {
    /// Every one of them, in the order a wildcard chooses.
    pub const ALL: [Self; 3] = [Self::Payload, Self::JsonLd, Self::Proof];

    /// The media type it is asked for by and answered as.
    #[must_use]
    pub fn media_type(self) -> &'static str {
        match self {
            Self::Payload => DppMediaType::Json.as_mime(),
            Self::JsonLd => DppMediaType::JsonLd.as_mime(),
            Self::Proof => "application/jose",
        }
    }

    /// Where the response is cached. Named by the representation, because all
    /// three answer the same URL.
    fn cache_key(self, dpp_id: &str, tier: Audience) -> String {
        format!("resolver:{}:{dpp_id}:{tier:?}", self.media_type())
    }

    /// Write a verified `view`, whose proof is `proof`.
    ///
    /// `None` when the proof is what was asked for and there is none, which takes
    /// a resolver with verification switched off.
    fn write(self, mut view: Value, proof: Option<&str>) -> Option<String> {
        match self {
            // The bytes that were signed, never a second serialisation of them.
            Self::Payload => Some(
                proof
                    .and_then(did::signed_payload)
                    .unwrap_or_else(|| view.to_string()),
            ),
            Self::Proof => proof.map(str::to_owned),
            Self::JsonLd => {
                if let Some(members) = view.as_object_mut() {
                    // Re-attach the public proof so consumers can verify
                    // independently.
                    if let Some(proof) = proof {
                        members.insert("publicJwsSignature".into(), proof.into());
                    }
                    // The JSON-LD context comes from `dpp-vc`, never a literal
                    // built here. This handler used to construct its own,
                    // referencing a URL that returned 404 — a remote context is
                    // fetched by the consumer at expansion time, so a dead one
                    // makes this door convey no linked data at all. One
                    // definition, one place to check.
                    members.insert("@context".into(), dpp_vc::context_value());
                }
                Some(view.to_string())
            }
        }
    }
}

/// Serve a DPP as data, in the representation content negotiation chose.
pub async fn resolve_json_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(dpp_id): Path<String>,
    representation: SignedRepresentation,
) -> impl IntoResponse {
    // Validate the id at the resolver's own edge before it touches a cache
    // key or a server-to-server URL — do not rely on the vault for output safety.
    if !crate::domain::is_valid_dpp_id(&dpp_id) {
        return fetch_problem(StatusCode::NOT_FOUND);
    }

    let caller_tier = parse_access_tier(&headers);

    let cache_key = representation.cache_key(&dpp_id, caller_tier);

    // Try cache first (tier-aware key so each view is cached separately).
    if let Some(cached) = state.cache.get(&cache_key).await {
        return (
            StatusCode::OK,
            [(header::CONTENT_TYPE, representation.media_type())],
            cached,
        )
            .into_response();
    }

    let passport = match fetch_passport(&state, &dpp_id).await {
        Ok(v) => v,
        Err(status) => return fetch_problem(status),
    };

    // Verify the public signature against the operator DID. We serve the
    // *verified* payload (the signed public view). Fails closed.
    let verified =
        match did::verify_passport_jws(&state.http, &state.operator_did_url, &passport).await {
            Ok(v) => v,
            Err(status) => return unverified_problem(status),
        };

    // ── Access-tier check ───────────────────────────────────────────────
    // A view the filter would cut is refused, and not cut: the signature covers
    // all of it, and the proof would still carry what was taken out.
    if apply_access_tier_filter(verified.clone(), caller_tier) != verified {
        let schema_version = verified.get("schemaVersion").and_then(Value::as_str);
        tracing::error!(
            dpp_id,
            schema_version,
            "the signed public view holds fields this resolver does not know to be public; \
             not served. If the node is a newer release, upgrade the resolver"
        );
        return fetch_problem(StatusCode::BAD_GATEWAY);
    }

    let proof = passport.get("publicJwsSignature").and_then(Value::as_str);
    let Some(body) = representation.write(verified, proof) else {
        return unverified_problem(StatusCode::CONFLICT);
    };
    state.cache.set(&cache_key, &body).await;

    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, representation.media_type())],
        body,
    )
        .into_response()
}

/// Render a verification failure: `503` when it could not be tried, and
/// otherwise a proof that does not hold.
///
/// `application/problem+json`, not the type this door serves on success: the
/// body is a problem document, and labelling it as JSON-LD hands a JSON-LD client
/// a document to parse as passport data instead of an error to report.
fn unverified_problem(status: StatusCode) -> axum::response::Response {
    let detail = if status == StatusCode::SERVICE_UNAVAILABLE {
        "The passport could not be verified right now; try again later."
    } else {
        "The passport's digital signature could not be verified."
    };
    let problem = http_problem::Problem::new(status, status.canonical_reason().unwrap_or("Error"))
        .with_detail(detail);
    (
        status,
        [(header::CONTENT_TYPE, "application/problem+json")],
        serde_json::to_string(&problem).unwrap_or_default(),
    )
        .into_response()
}

/// The access tier granted to an (unauthenticated) public resolver request.
///
/// The public resolver serves the **Public** tier only. A consumer-supplied
/// `X-Access-Tier` header is deliberately ignored — granting a tier on a
/// self-declared header is an authorization bypass (anyone could read
/// professional/confidential fields). Elevated tiers require an authenticated
/// channel: the operator-authenticated vault API, or (future) an
/// operator-signed tier token verified against the operator DID.
fn parse_access_tier(_headers: &HeaderMap) -> Audience {
    Audience::Public
}

/// Apply two-level access tier filtering:
/// 1. Top-level passport fields (jws, batchId, retentionLocked).
/// 2. ProductGroup-specific fields within `productGroupData` (e.g. battery supply chain data).
///
/// The handler uses the result as a check: a view this would change is not served.
///
/// # A deliberate second opinion
///
/// The vault builds the view it signs with `dpp_domain::access::redact_passport`.
/// This function does **not** call it: it is a second, independent pass over the
/// payload the vault signed, so that a vault which served too much is caught here
/// rather than trusted. A version that called the same function would check
/// nothing.
///
/// It does take its envelope policy from the same composition the vault does,
/// `ProductGroupAccessPolicy::for_passport`, keyed by the passport's own product
/// group and `schemaVersion`. A schema's openings of envelope fields (battery
/// schemas 2.7.0 and later open `batchId` and `serialNumber`) therefore reach both
/// sides, and neither restates them. Where `for_passport` has no policy, an
/// unknown product group or a schema version core does not carry, the envelope
/// falls back to `passport_default()`, which opens nothing and fails closed.
///
/// It must never remove a field from a view the vault signed: the handler refuses
/// a view this would change, so the passport would not be served as data at all.
/// The parity test
/// `this_filter_removes_nothing_from_a_view_the_vault_already_signed` is the
/// contract: a change that breaks it is a change to that contract, not a test to
/// update.
pub(crate) fn apply_access_tier_filter(passport: Value, tier: Audience) -> Value {
    // Read before filtering: the version that governs this passport's disclosure
    // is the one it was validated against, and it must be taken from the document
    // rather than assumed current. Absent, it stays empty and resolves to no
    // policy — which fails closed for any tagged record.
    let schema_version = passport
        .get("schemaVersion")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned();

    let passport_policy = envelope_policy(&passport, &schema_version);
    let decision = filter_by_audience(&passport, &passport_policy, tier);
    let mut doc = decision.filtered_data;

    // Also filter product group data sub-object if present.
    if let Some(obj) = doc.as_object_mut()
        && let Some(sd) = obj.remove("productGroupData")
    {
        let product_group_policy = detect_product_group_policy(&sd, &schema_version);
        if let Some(policy) = product_group_policy {
            // The sub-object was removed from the envelope above, so it is now
            // its own root document — and its root is already inside the
            // product group. Filtering it as an envelope would apply none of
            // this product group's classes and serve every restricted field.
            let inner =
                filter_by_audience_in_scope(&sd, &policy, tier, DocumentScope::ProductGroupData);
            obj.insert("productGroupData".into(), inner.filtered_data);
        } else if is_tagged_unknown_product_group(&sd) {
            // Fail closed (RT2-1 / RT2-5): the sub-object carries a `product_group`
            // tag the catalog doesn't recognise, so we have no policy telling
            // us which fields are public. Rather than leak professional /
            // confidential fields, drop everything except the product group
            // identifier at non-elevated tiers.
            if tier == Audience::Public {
                obj.insert(
                    "productGroupData".into(),
                    redacted_unknown_product_group(&sd),
                );
            } else {
                obj.insert("productGroupData".into(), sd);
            }
        } else {
            // Genuinely untagged/legacy record: no product group tag and no shape
            // match. Preserve existing passthrough behaviour.
            obj.insert("productGroupData".into(), sd);
        }
    }

    doc
}

/// The policy for the passport's envelope: the one core composes for this
/// passport's product group and `schemaVersion`, which carries the schema's
/// openings of envelope fields.
///
/// The product group is read from the envelope's own `productGroup` member through
/// core's [`ProductGroup`], and its key from core's `catalog_key`, so no mapping is
/// restated here. A document with no readable product group, an unknown product
/// group, or a version core does not carry gets `passport_default()`, which opens
/// nothing.
fn envelope_policy(passport: &Value, schema_version: &str) -> ProductGroupAccessPolicy {
    passport
        .get("productGroup")
        .and_then(|tag| serde_json::from_value::<ProductGroup>(tag.clone()).ok())
        .and_then(|group| {
            ProductGroupAccessPolicy::for_passport(group.catalog_key(), schema_version)
        })
        .unwrap_or_else(ProductGroupAccessPolicy::passport_default)
}

/// True when `productGroupData` carries a non-empty `product_group` tag (i.e. it is a tagged
/// record, as opposed to a legacy untagged one). Used to decide whether an
/// unrecognised product group should fail closed.
fn is_tagged_unknown_product_group(product_group_data: &Value) -> bool {
    product_group_data
        .as_object()
        .and_then(|o| o.get("productGroup"))
        .and_then(Value::as_str)
        .is_some_and(|s| !s.is_empty())
}

/// Minimal, fail-closed `productGroupData` for an unrecognised product group at the Public
/// tier: keep only the `product_group` identifier, drop every other (potentially
/// professional/confidential) field.
fn redacted_unknown_product_group(product_group_data: &Value) -> Value {
    let mut out = serde_json::Map::new();
    if let Some(tag) = product_group_data.get("productGroup") {
        out.insert("productGroup".into(), tag.clone());
    }
    Value::Object(out)
}

/// Select the product group-specific access policy from the catalog.
///
/// The stored `productGroupData` carries a `"product group"` discriminant; the policy and its
/// field tiers come from the catalog, so this covers every product group — not just
/// battery/textile. Falls back to field-shape detection for legacy records that
/// predate the tagged `productGroupData` format.
fn detect_product_group_policy(
    product_group_data: &Value,
    schema_version: &str,
) -> Option<ProductGroupAccessPolicy> {
    let obj = product_group_data.as_object()?;
    let key = match obj.get("productGroup").and_then(Value::as_str) {
        Some(tag) => tag,
        None if obj.contains_key("batteryChemistry") || obj.contains_key("battery_chemistry") => {
            "battery"
        }
        None if obj.contains_key("fibreComposition") || obj.contains_key("fibre_composition") => {
            "textile"
        }
        None => return None,
    };
    // Versioned deliberately: a published passport must be filtered by the
    // disclosure classes in force when its signature was frozen, not by whatever
    // the catalog says today. `None` here — unknown product group *or* unknown version —
    // lands on the fail-closed branch above, which only needs a `product_group` tag to
    // redact, so a known product group at an unrecognised version is covered too.
    ProductGroupAccessPolicy::for_schema_version(key, schema_version)
}

pub(crate) async fn fetch_passport(state: &AppState, dpp_id: &str) -> Result<Value, StatusCode> {
    let url = format!("{}/public/dpp/{dpp_id}", state.vault_base_url);
    let resp = state
        .http
        .get(&url)
        .send()
        .await
        .map_err(|_| StatusCode::BAD_GATEWAY)?;

    // A malformed/unknown id (vault 400/404) is "not found" to a consumer, not
    // an upstream failure.
    if matches!(
        resp.status(),
        StatusCode::NOT_FOUND | StatusCode::BAD_REQUEST
    ) {
        return Err(StatusCode::NOT_FOUND);
    }
    if resp.status() == StatusCode::GONE {
        return Err(StatusCode::GONE);
    }
    if !resp.status().is_success() {
        return Err(StatusCode::BAD_GATEWAY);
    }

    resp.json::<Value>()
        .await
        .map_err(|_| StatusCode::BAD_GATEWAY)
}

/// Render a passport-fetch failure as a problem document whose body agrees with
/// its own status line.
///
/// The status comes from [`fetch_passport`] — 404 for an unknown id, 410 for a
/// withdrawn passport, 502/503 for an upstream failure. The body used to be
/// hardcoded to a 404 "DPP not found" whatever the status was, so a withdrawn
/// passport arrived as `410 Gone` carrying a body that said it had never
/// existed. That is the one distinction 410 exists to draw, and a consumer
/// reading the structured half — which RFC 9457 says mirrors the status line —
/// got the opposite answer from the one in the headers.
pub(crate) fn fetch_problem(status: StatusCode) -> axum::response::Response {
    let detail = match status {
        StatusCode::GONE => "This passport has been withdrawn and is no longer served.",
        StatusCode::NOT_FOUND => "DPP not found",
        StatusCode::SERVICE_UNAVAILABLE => {
            "The passport could not be read right now; try again later."
        }
        _ => "The passport could not be read.",
    };
    let problem = http_problem::Problem::new(status, status.canonical_reason().unwrap_or("Error"))
        .with_detail(detail);
    (
        status,
        [(header::CONTENT_TYPE, "application/problem+json")],
        serde_json::to_string(&problem).unwrap_or_default(),
    )
        .into_response()
}

#[cfg(test)]
mod security_regression {
    //! **RT2-5**: access-tier redaction must fail *closed* for an unrecognised
    //! product group tag — it must not pass professional/confidential `productGroupData`
    //! fields through verbatim at the Public tier.
    use super::*;
    use serde_json::json;

    /// The three answer one URL, so a shared entry would serve one as another.
    /// Neither may take the key the JSON-LD body had while it was the only one:
    /// a resolver just upgraded still finds those entries.
    #[test]
    fn no_two_representations_share_a_cache_entry() {
        let id = "00000000-0000-4000-8000-000000000001";
        let mut keys: Vec<String> = SignedRepresentation::ALL
            .iter()
            .map(|r| r.cache_key(id, Audience::Public))
            .collect();
        keys.push(format!("resolver:json:{id}:Public"));
        let distinct: std::collections::BTreeSet<&String> = keys.iter().collect();
        assert_eq!(distinct.len(), keys.len(), "{keys:?}");
    }

    #[test]
    fn unknown_product_group_tag_fails_closed_at_public_tier() {
        let passport = json!({
            "id": "x",
            "productName": "Widget",
            "productGroupData": {
                "productGroup": "totallyMadeUpProductGroup",
                "supplierCostEur": 12.50,
                "internalNotes": "trade secret"
            }
        });
        let out = apply_access_tier_filter(passport, Audience::Public);
        let sd = out.get("productGroupData").expect("productGroupData kept");
        // Only the product group identifier survives; the unknown sensitive fields drop.
        assert_eq!(
            sd.get("productGroup").and_then(Value::as_str),
            Some("totallyMadeUpProductGroup")
        );
        assert!(sd.get("supplierCostEur").is_none(), "leaked: {sd}");
        assert!(sd.get("internalNotes").is_none(), "leaked: {sd}");
    }

    #[test]
    fn untagged_legacy_product_group_data_passes_through() {
        // No `product_group` tag and no recognised shape → legacy passthrough preserved.
        let passport = json!({
            "id": "x",
            "productGroupData": { "someLegacyField": "value" }
        });
        let out = apply_access_tier_filter(passport, Audience::Public);
        let sd = out.get("productGroupData").expect("productGroupData kept");
        assert_eq!(
            sd.get("someLegacyField").and_then(Value::as_str),
            Some("value")
        );
    }

    /// A battery passport stated at `schema_version`, with both envelope fields a
    /// battery schema can open (`batchId`, `serialNumber`) populated.
    fn battery_passport(schema_version: &str) -> dpp_domain::passport::Passport {
        use dpp_domain::passport::{ManufacturerInfo, Passport, PassportId};
        use dpp_domain::status::PassportStatus;

        let mut passport = Passport {
            id: PassportId::new(),
            batch_id: Some("BATCH-42".into()),
            serial_number: Some("SN-0001".into()),
            product_name: "Cell".into(),
            product_group: ProductGroup::Battery,
            applicable_instruments: Vec::new(),
            granularity: None,
            manufacturer: ManufacturerInfo {
                name: "ACME".into(),
                address: "1 Street".into(),
                registered_trade_name: None,
                electronic_address: None,
                country: None,
                did_web_url: None,
                registered_trade_mark: None,
                website: None,
                email: None,
                telephone: None,
                identifier: None,
            },
            materials: vec![],
            co2e_per_unit: None,
            repairability_score: None,
            compliance_result: None,
            lint_result: None,
            product_group_data: None,
            personal_data: Default::default(),
            status: PassportStatus::Published,
            qr_code_url: None,
            jws_signature: Some("eyJ.full.proof".into()),
            public_jws_signature: Some("eyJ.public.proof".into()),
            disclosure_signatures: Default::default(),
            created_at: chrono::Utc::now(),
            updated_at: chrono::Utc::now(),
            published_at: Some(chrono::Utc::now()),
            placed_on_market_date: None,
            schema_version: schema_version.into(),
            retention_locked: true,
            version: 1,
            supersedes_id: None,
            derived_from: Vec::new(),
            component_refs: Vec::new(),
            life_status: None,
            retention_until: None,
            product_id: None,
            commodity_code: None,
            operator_identifier: None,
            responsible_operator: None,
            facility: None,
            seal: None,
            carrier_serial: None,
            content_specifications: Default::default(),
            left_out: Default::default(),
        };
        passport.product_group_data = Some(
            serde_json::from_value(json!({
                "productGroup": "battery",
                "productIdentifier": { "scheme": "gs1", "gtin": "09506000134352" },
                "batteryChemistry": "LFP",
                "batteryType": "ev",
                "nominalVoltageV": 3.2,
                "nominalCapacityAh": 100.0,
                "co2ePerUnitKg": 85.4,
                "stateOfHealthPct": 87.5,
                "cathodeMaterial": [{ "name": "LFP", "weightPct": 100.0 }],
            }))
            .expect("battery data"),
        );
        passport
    }

    /// Exactly what `publish` signs and what `verify_passport_jws` hands back for
    /// a battery passport at `schema_version`.
    fn signed_battery_view(schema_version: &str) -> Value {
        let signed = dpp_domain::access::redact_passport(
            &battery_passport(schema_version),
            Audience::Public,
        )
        .into_value();
        assert!(
            signed.get("productGroupData").is_some(),
            "the fixture must reach the productGroupData branch for this to mean anything"
        );
        signed
    }

    /// This filter must never remove a field from a view the vault already
    /// signed, because the handler refuses a view this would change.
    ///
    /// `verify_passport_jws` hands this function the **decoded JWS payload** —
    /// what the operator signed. So anything removed here is a passport that a
    /// node publishes and the resolver in front of it answers `502` for.
    ///
    /// **This test is the contract** of that second opinion. The vault's
    /// redaction is `dpp_domain::access::redact_passport`; this filter is an
    /// independent implementation of the same rule (envelope pass plus a scoped
    /// `productGroupData` pass, its own unknown-group backstop, and no
    /// undeclared-key drop), so nothing but this test holds the two together.
    /// Asserting identity — not merely "nothing sensitive leaked" — is what makes
    /// a divergence visible before a consumer meets it as a refusal.
    ///
    /// **It runs at every battery schema version core embeds, not at one
    /// fixture.** A version is where a schema opens an envelope field to the
    /// public, and the vault signs whatever the version in force opens. A fixture
    /// pinned before the openings (this one sat at 2.6.0) passes while the filter
    /// drops `batchId` and `serialNumber` from every passport at 2.7.0 or later.
    /// A schema that adds an opening is covered the day core ships it.
    #[test]
    fn this_filter_removes_nothing_from_a_view_the_vault_already_signed() {
        let registry = dpp_domain::schemas::VersionedSchemaRegistry::new();
        let versions: Vec<String> = registry
            .versions_for("battery")
            .into_iter()
            .map(ToString::to_string)
            .collect();

        // The loop is only a contract if it reaches the versions that matter: the
        // last one before the openings, and the one core currently validates new
        // passports against.
        let current = dpp_domain::catalog::ProductGroupCatalog::new()
            .current_schema_version("battery")
            .map(str::to_owned)
            .expect("the catalog carries battery");
        assert!(versions.iter().any(|v| v == "2.6.0"), "{versions:?}");
        assert!(versions.contains(&current), "{versions:?}");

        for version in &versions {
            let signed = signed_battery_view(version);
            let served = apply_access_tier_filter(signed.clone(), Audience::Public);
            assert_eq!(
                served, signed,
                "battery schema {version}: the resolver filtered a field out of the \
                 payload the vault signed, so it would refuse to serve the passport"
            );
        }
    }

    /// A document holding every property `schema` declares, at every depth.
    fn every_property(schema: &Value, root: &Value) -> Value {
        if let Some(local) = schema["$ref"].as_str() {
            let target = root.pointer(local.trim_start_matches('#'));
            return every_property(target.expect("a local $ref"), root);
        }
        if let Some(items) = schema.get("items") {
            return json!([every_property(items, root)]);
        }
        let mut members = serde_json::Map::new();
        for (name, property) in schema["properties"].as_object().into_iter().flatten() {
            members.insert(name.clone(), every_property(property, root));
        }
        for keyword in ["allOf", "anyOf", "oneOf"] {
            for branch in schema[keyword].as_array().into_iter().flatten() {
                if let Value::Object(more) = every_property(branch, root) {
                    members.extend(more);
                }
            }
        }
        if members.is_empty() {
            json!("x")
        } else {
            Value::Object(members)
        }
    }

    /// The same contract for every other product group, over every field its
    /// schemas declare.
    ///
    /// The vault filters the passport in one pass and this resolver in two, with
    /// the product data as a document of its own in the second. A field the two
    /// passes class differently is a passport this resolver refuses to serve.
    #[test]
    fn no_schema_core_ships_has_a_field_the_two_passes_class_differently() {
        let registry = dpp_domain::schemas::VersionedSchemaRegistry::new();
        let mut withheld = 0;
        for (group, version) in registry.list() {
            let schema: Value =
                serde_json::from_str(registry.get(group, version).unwrap()).unwrap();
            let mut passport = serde_json::to_value(battery_passport("2.6.0")).unwrap();
            passport["productGroup"] = json!(group);
            passport["schemaVersion"] = json!(version.to_string());
            passport["productGroupData"] = every_property(&schema, &schema);
            passport["productGroupData"]["productGroup"] = json!(group);

            let policy = ProductGroupAccessPolicy::for_passport(group, &version.to_string())
                .expect("a policy for a schema core ships");
            let vault = filter_by_audience(&passport, &policy, Audience::Public);
            withheld += vault.redacted_fields.len();
            assert_eq!(
                apply_access_tier_filter(vault.filtered_data.clone(), Audience::Public),
                vault.filtered_data,
                "{group} {version}"
            );
        }
        assert!(
            withheld > 0,
            "no schema withheld anything, so this compared nothing"
        );
    }

    #[test]
    fn a_battery_passport_at_the_current_schema_is_served_with_batch_id_and_serial_number() {
        let current = dpp_domain::catalog::ProductGroupCatalog::new()
            .current_schema_version("battery")
            .map(str::to_owned)
            .expect("the catalog carries battery");
        let signed = signed_battery_view(&current);
        assert_eq!(
            signed.get("batchId").and_then(Value::as_str),
            Some("BATCH-42"),
            "the vault's signed view must carry batchId at {current}"
        );
        assert_eq!(
            signed.get("serialNumber").and_then(Value::as_str),
            Some("SN-0001"),
            "the vault's signed view must carry serialNumber at {current}"
        );

        let served = apply_access_tier_filter(signed.clone(), Audience::Public);

        assert_eq!(served.get("batchId"), signed.get("batchId"), "{served}");
        assert_eq!(
            served.get("serialNumber"),
            signed.get("serialNumber"),
            "{served}"
        );
        assert_eq!(served, signed);
    }

    #[test]
    fn an_envelope_with_a_schema_version_core_does_not_carry_fails_closed() {
        let mut passport = signed_battery_view("2.10.0");
        passport["schemaVersion"] = json!("99.0.0");

        let served = apply_access_tier_filter(passport, Audience::Public);

        assert!(
            served.get("batchId").is_none(),
            "opened without a policy: {served}"
        );
        assert!(
            served.get("serialNumber").is_none(),
            "opened without a policy: {served}"
        );
    }

    #[test]
    fn an_envelope_with_a_product_group_core_does_not_know_fails_closed() {
        let mut passport = signed_battery_view("2.10.0");
        passport["productGroup"] = json!("totallyMadeUpProductGroup");

        let served = apply_access_tier_filter(passport, Audience::Public);

        assert!(
            served.get("batchId").is_none(),
            "opened without a policy: {served}"
        );
        assert!(
            served.get("serialNumber").is_none(),
            "opened without a policy: {served}"
        );
    }
}
