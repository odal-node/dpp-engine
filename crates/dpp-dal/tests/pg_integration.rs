//! Postgres backend integration tests.
//!
//! Run with:
//! ```sh
//! cargo test -p dpp-dal --features integration-tests --test pg_integration -- --nocapture
//! ```
//! Requires Docker. Each test gets a fresh postgres:17 container. Migrations are
//! applied via a privileged admin connection (PgDal::migrate), then PgDal::connect
//! connects as the app role (odal_app) without re-running DDL.
//!
//! Single-tenant: there is no in-process operator isolation (no RLS) — that
//! boundary is now an infrastructure concern, so the former cross-operator
//! isolation (T2) and superuser-refusal (T7) tests are gone by design.
//!
//! Coverage map:
//!   T1 roundtrip parity · T3 retention trigger immutability
//!   T4 audit append-only trigger · T5 key-prefix uniqueness · T6 patch_fields merge
//!   T13 snapshot reconcile outbox upsert/re-arm/due-filter
//!   T14 snapshot repair sweep selectivity · T18 snapshot refresh selectivity
//!   T15 snapshot outbox mark-* methods fail closed on an unknown row id
//!   T16 PgDal::connect refuses a superuser role

#![cfg(feature = "integration-tests")]

use uuid::Uuid;

use dpp_dal::pg::{
    PgApiKeyRepo, PgAuditRepo, PgDal, PgEvidenceDossierRepo, PgPassportRepo, PgScanTelemetryRepo,
    PgSnapshotOutboxRepo, sqlx,
};
use dpp_dal::test_harness::{TestPg, empty_database, start_pg};
use dpp_domain::{
    identifier::gtin::Gtin,
    passport::{FacilitySnapshot, ManufacturerInfo, Passport, PassportId},
    ports::passport_repo::PassportRepository,
    product::ProductIdentity,
    product_group::{BatteryChemistry, BatteryData, BatteryType, ProductGroup, ProductGroupData},
    status::PassportStatus,
};
use dpp_types::{
    api_key::{ApiKey, ApiKeyRecord, ApiKeyRepository},
    audit::{AuditRepository, PassportAuditEntry},
    evidence::{
        DossierManifest, DossierV1, EvidenceDossierRecord, EvidenceDossierRepository, SignedLayer,
    },
    scan::{QrRenderIncrement, ScanIncrement, ScanTelemetryRepository},
    snapshot::SnapshotOutbox,
};
use sqlx::Row;

fn make_passport() -> Passport {
    Passport {
        id: PassportId::new(),
        batch_id: Some("LOT-PG-1".into()),
        serial_number: None,
        product_name: "PG Parity Battery".into(),
        product_group: ProductGroup::Battery,
        applicable_instruments: Vec::new(),
        granularity: None,
        manufacturer: ManufacturerInfo {
            name: "TestCorp GmbH".into(),
            address: "Berlin, DE".into(),
            registered_trade_name: None,
            electronic_address: None,
            country: None,
            did_web_url: None,
        },
        materials: vec![],
        co2e_per_unit: None,
        repairability_score: None,
        compliance_result: None,
        lint_result: None,
        product_group_data: None,
        status: PassportStatus::Draft,
        qr_code_url: None,
        jws_signature: None,
        public_jws_signature: None,
        disclosure_signatures: Default::default(),
        created_at: chrono::Utc::now(),
        updated_at: chrono::Utc::now(),
        published_at: None,
        placed_on_market_date: None,
        schema_version: "2.0.0".into(),
        retention_locked: false,
        version: 1,
        supersedes_id: None,
        derived_from: Vec::new(),
        component_refs: Vec::new(),
        life_status: None,
        personal_data: Default::default(),
        retention_until: None,
        product_id: None,
        commodity_code: None,
        operator_identifier: None,
        responsible_operator: None,
        facility: None,
        seal: None,
        carrier_serial: None,
    }
}

/// A battery passport carrying real `productGroupData` (with `gtin`) and `status`,
/// for the identity-lookup test — `make_passport()` deliberately leaves
/// `product_group_data: None`, which `find_by_identity` can never match.
fn battery_passport_with(gtin: &str, batch: Option<&str>, status: PassportStatus) -> Passport {
    let mut p = make_passport();
    p.id = PassportId::new();
    p.batch_id = batch.map(str::to_owned);
    p.status = status;
    p.product_group_data = Some(ProductGroupData::Battery(Box::new(BatteryData {
        product_identifier: dpp_domain::ProductIdentifier::gs1(
            Gtin::parse(gtin).expect("valid test gtin"),
        ),
        battery_chemistry: BatteryChemistry::Lfp,
        nominal_voltage_v: 3.2,
        nominal_capacity_ah: 100.0,
        expected_lifetime_cycles: Some(3000),
        co2e_per_unit_kg: Some(85.4),
        recycled_content_cobalt_pct: None,
        recycled_content_lithium_pct: None,
        recycled_content_nickel_pct: None,
        state_of_health_pct: None,
        rated_capacity_kwh: None,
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
        // None of them load-bearing for what this harness stores and reads back.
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
    })));
    p
}

/// Build a facility snapshot carrying `value` (other fields are placeholders) for
/// the grouping-filter test.
fn facility_with_value(value: &str) -> FacilitySnapshot {
    FacilitySnapshot {
        scheme: "gln".into(),
        value: value.into(),
        name: "Test Facility".into(),
        country: "DE".into(),
        address: None,
        identifier: None,
    }
}

// T1 — create → find → update → list → count roundtrip, full serde parity.
/// Two nodes that migrate when they start, or a node beside `dpp-node migrate`. One of
/// them applies everything, and none of them fails.
#[tokio::test]
async fn migrations_asked_for_at_the_same_time_are_applied_once() {
    let pg = start_pg().await;
    let empty = empty_database(&pg).await;
    let mut callers = tokio::task::JoinSet::new();
    for _ in 0..4 {
        let url = empty.admin_url.clone();
        callers.spawn(async move { PgDal::migrate(&url).await });
    }
    let applied: Vec<Vec<i64>> = callers
        .join_all()
        .await
        .into_iter()
        .map(|result| result.expect("migrate"))
        .collect();
    let busy = applied.iter().filter(|versions| !versions.is_empty());
    assert_eq!(busy.count(), 1, "{applied:?}");
}

#[tokio::test]
async fn t1_roundtrip_parity() {
    let pg = start_pg().await;
    let repo = PgPassportRepo::new(pg.dal.clone());

    let p = make_passport();
    let id = p.id;
    repo.create(p.clone()).await.expect("create");

    let found = repo.find_by_id(id).await.expect("find").expect("some");
    assert_eq!(found.product_name, "PG Parity Battery");
    assert_eq!(found.product_group, ProductGroup::Battery);

    let mut updated = found.clone();
    updated.product_name = "PG Parity Battery v2".into();
    repo.update(updated).await.expect("update");

    let listed = repo
        .list(None, Some("parity"), None, 10, 0)
        .await
        .expect("list");
    assert_eq!(listed.len(), 1, "ILIKE search finds the renamed passport");
    assert_eq!(repo.count(None, None).await.expect("count"), 1);
}

// `facilityId` is an exact-match grouping filter on list/count, never
// an isolation boundary (every facility's passports remain reachable with no filter).
#[tokio::test]
async fn t1b_list_and_count_filter_by_facility_id() {
    let pg = start_pg().await;
    let repo = PgPassportRepo::new(pg.dal.clone());

    let mut a = make_passport();
    a.facility = Some(facility_with_value("4012345000009"));
    repo.create(a).await.expect("create a");

    let mut b = make_passport();
    b.product_name = "PG Parity Battery (other facility)".into();
    b.facility = Some(facility_with_value("4000001000005"));
    repo.create(b).await.expect("create b");

    let mut c = make_passport();
    c.product_name = "PG Parity Battery (no facility)".into();
    repo.create(c).await.expect("create c");

    let for_facility_a = repo
        .list(None, None, Some("4012345000009"), 10, 0)
        .await
        .expect("list filtered by facility");
    assert_eq!(for_facility_a.len(), 1);
    assert_eq!(
        for_facility_a[0]
            .facility
            .as_ref()
            .map(|f| f.value.as_str()),
        Some("4012345000009")
    );
    assert_eq!(
        repo.count(None, Some("4012345000009"))
            .await
            .expect("count filtered by facility"),
        1
    );

    let unfiltered = repo
        .list(None, None, None, 10, 0)
        .await
        .expect("list without facility filter");
    assert_eq!(
        unfiltered.len(),
        3,
        "no facility filter returns every passport"
    );
}

// T3 — the database itself refuses content changes on retention-locked rows.
#[tokio::test]
async fn t3_retention_trigger_blocks_content_tamper() {
    let pg = start_pg().await;
    let repo = PgPassportRepo::new(pg.dal.clone());

    let mut p = make_passport();
    p.status = PassportStatus::Published;
    p.retention_locked = true;
    p.jws_signature = Some("a signature".into());
    let id = p.id;
    repo.create(p.clone()).await.expect("create published");

    // Mutable-field updates (status flips) must pass...
    let suspended = repo.update_status(id, PassportStatus::Suspended).await;
    assert!(suspended.is_ok(), "status is a whitelisted mutable field");

    // ...but content tampering must be rejected BY THE TRIGGER, even though
    // the repo issues a syntactically valid UPDATE.
    let mut tampered = p.clone();
    tampered.product_name = "Tampered Name".into();
    tampered.status = PassportStatus::Suspended; // match current row state
    let res = repo.update(tampered).await;
    assert!(
        matches!(res, Err(dpp_domain::DppError::RetentionLocked)),
        "expected RetentionLocked, got {res:?}"
    );
}

// T4 — audit rows are immutable at the database layer.
#[tokio::test]
async fn t4_audit_append_only() {
    let pg = start_pg().await;
    let audit = PgAuditRepo::new(pg.dal.clone());
    let entry = PassportAuditEntry {
        id: Uuid::now_v7(),
        passport_id: Uuid::now_v7().to_string(),
        actor: "test".into(),
        action: "created".into(),
        previous_status: None,
        new_status: Some("draft".into()),
        metadata: None,
        timestamp: chrono::Utc::now(),
        request_id: None,
        prev_hash: None,
        entry_hash: None,
    };
    audit.append(entry.clone()).await.expect("append");

    // Direct UPDATE via admin must hit the trigger.
    let admin = sqlx::postgres::PgPoolOptions::new()
        .connect(&pg.admin_url)
        .await
        .expect("admin");
    let res = sqlx::query("UPDATE odal.passport_audit SET actor = 'evil' WHERE id = $1")
        .bind(entry.id)
        .execute(&admin)
        .await;
    assert!(res.is_err(), "audit UPDATE must be rejected by trigger");
    let res = sqlx::query("DELETE FROM odal.passport_audit WHERE id = $1")
        .bind(entry.id)
        .execute(&admin)
        .await;
    assert!(res.is_err(), "audit DELETE must be rejected by trigger");
}

// T7 — audit hash chain: a forward chain verifies; a tampered row is
// caught at the exact index. Tampering bypasses the append-only trigger the way
// only a superuser could, proving the chain detects what the trigger can't.
#[tokio::test]
async fn t7_audit_hash_chain_detects_tamper() {
    let pg = start_pg().await;
    let audit = PgAuditRepo::new(pg.dal.clone());
    let pid = Uuid::now_v7().to_string();

    let mk = |action: &str, new: &str| PassportAuditEntry {
        id: Uuid::now_v7(),
        passport_id: pid.clone(),
        actor: "test".into(),
        action: action.into(),
        previous_status: None,
        new_status: Some(new.to_owned()),
        metadata: None,
        timestamp: chrono::Utc::now(),
        request_id: None,
        prev_hash: None,
        entry_hash: None,
    };
    audit.append(mk("created", "draft")).await.expect("a1");
    audit.append(mk("published", "active")).await.expect("a2");
    audit
        .append(mk("suspended", "suspended"))
        .await
        .expect("a3");

    // (a) the intact forward chain verifies.
    assert!(
        audit.verify_chain(&pid).await.expect("verify").is_none(),
        "freshly appended chain must verify"
    );

    // (a') tamper the middle row's content, disabling the append-only trigger as
    // the table owner (superuser) — the only way the row could change at all.
    let admin = sqlx::postgres::PgPoolOptions::new()
        .max_connections(1)
        .connect(&pg.admin_url)
        .await
        .expect("admin");
    sqlx::query("ALTER TABLE odal.passport_audit DISABLE TRIGGER audit_immutable")
        .execute(&admin)
        .await
        .expect("disable trigger");
    let affected = sqlx::query(
        "UPDATE odal.passport_audit SET new_status = 'evil' \
         WHERE passport_id = $1 AND action = 'published'",
    )
    .bind(&pid)
    .execute(&admin)
    .await
    .expect("tamper update");
    assert_eq!(affected.rows_affected(), 1, "one row tampered");
    sqlx::query("ALTER TABLE odal.passport_audit ENABLE TRIGGER audit_immutable")
        .execute(&admin)
        .await
        .expect("re-enable trigger");

    // verify now reports the break at the exact tampered (second) entry.
    let brk = audit
        .verify_chain(&pid)
        .await
        .expect("verify")
        .expect("tamper must be detected");
    assert_eq!(brk.index, 1, "break reported at the tampered entry");
    assert_eq!(brk.passport_id, pid);
}

// Audit metadata is free JSON. One dpp-core cannot hash is refused as the value
// the caller sent (`Validation`, which the routes answer with `422`), never a
// panic, and no row is written.
#[tokio::test]
async fn an_unhashable_audit_entry_is_refused_not_panicked_and_not_written() {
    let pg = start_pg().await;
    let audit = PgAuditRepo::new(pg.dal.clone());
    let pid = Uuid::now_v7().to_string();
    let metadata: serde_json::Value =
        serde_json::from_str(r#"{"materialRecovery": {"recovered": 9007199254740993}}"#)
            .expect("parses as JSON");
    let entry =
        PassportAuditEntry::new(&pid, "deactivated", "test", None, None).with_metadata(metadata);

    let refused = audit.append(entry).await;
    assert!(
        matches!(refused, Err(dpp_domain::DppError::Validation(_))),
        "expected Validation, got {refused:?}"
    );
    assert!(audit.list_by_passport(&pid).await.expect("list").is_empty());
}

// T5 — key_prefix is UNIQUE at the schema level (collision gap closed).
#[tokio::test]
async fn t5_api_key_prefix_unique() {
    let pg = start_pg().await;
    let repo = PgApiKeyRepo::new(pg.dal.clone());
    let shared_prefix = format!("odal_sk_{}", &Uuid::now_v7().simple().to_string()[..4]);
    let key = |id: Uuid| ApiKeyRecord {
        key: ApiKey {
            id,
            name: format!("k-{id}"),
            key_prefix: shared_prefix.clone(),
            is_active: true,
            scope: dpp_types::api_key::ApiKeyScope::Admin,
            created_at: chrono::Utc::now(),
            last_used_at: None,
            expires_at: None,
        },
        key_hash: "h".into(),
    };
    repo.create(key(Uuid::now_v7())).await.expect("first");
    assert!(
        repo.create(key(Uuid::now_v7())).await.is_err(),
        "duplicate prefix must violate UNIQUE"
    );
}

// T6 — patch_fields merges only the delta, removes nulls, survives concurrency.
#[tokio::test]
async fn t6_patch_fields_merge() {
    let pg = start_pg().await;
    let repo = PgPassportRepo::new(pg.dal.clone());
    let p = make_passport();
    let id = p.id;
    repo.create(p).await.expect("create");

    // Seed a nullable, patchable field for the removal below to act on.
    // `batchId` served that purpose until `dpp-core` 0.20.0 protected it —
    // which physical units a passport covers is set at create, like
    // `serialNumber` beside it — so nulling it here now fails on the protection
    // and proves nothing about null handling.
    //
    // Serialised from the real type rather than hand-written, so the value
    // cannot disagree with the shape the merged document is read back as.
    let footprint = dpp_domain::product_group::CarbonFootprint::from_kg(12.5);
    let seeded = repo
        .patch_fields(id, serde_json::json!({ "co2ePerUnit": footprint }))
        .await
        .expect("seed");
    assert!(
        seeded.co2e_per_unit.is_some(),
        "the field must actually be set, or removing it asserts nothing"
    );

    let patched = repo
        .patch_fields(
            id,
            serde_json::json!({"productName": "Patched", "co2ePerUnit": null}),
        )
        .await
        .expect("patch");
    assert_eq!(patched.product_name, "Patched");
    assert!(
        patched.co2e_per_unit.is_none(),
        "null in delta removes the key"
    );

    let reread = repo.find_by_id(id).await.unwrap().unwrap();
    assert_eq!(reread.product_name, "Patched");
    assert_eq!(reread.schema_version, "2.0.0", "untouched fields survive");
    assert_eq!(
        reread.batch_id.as_deref(),
        Some("LOT-PG-1"),
        "a field the delta never named is left alone — the merge is the delta, not a replace"
    );
}

// patch_fields must reject state-machine / integrity fields so it can't bypass
// the state machine or desync the doc from its enforcing scalar column.
#[tokio::test]
async fn patch_fields_rejects_protected_fields() {
    let pg = start_pg().await;
    let repo = PgPassportRepo::new(pg.dal.clone());
    let p = make_passport();
    let id = p.id;
    repo.create(p).await.expect("create");

    let err = repo
        .patch_fields(
            id,
            serde_json::json!({ "retentionLocked": true, "status": "active" }),
        )
        .await
        .expect_err("protected fields must be rejected");
    assert!(
        matches!(err, dpp_domain::DppError::Validation(_)),
        "got: {err:?}"
    );

    // The passport is untouched — still a retention-unlocked draft.
    let reread = repo.find_by_id(id).await.unwrap().unwrap();
    assert_eq!(reread.status, PassportStatus::Draft);
    assert!(!reread.retention_locked);
}

/// Every label a passport's carrier prints resolves, through the indexed SQL,
/// to that passport and no other sharing its GTIN.
///
/// The carrier is built from `Passport::carrier_qualifier` and the lookup
/// compares against it; the in-memory default proves the two agree in Rust, and
/// this proves the SQL expressions in `PgPassportRepo` agree with them. Four
/// passports share one GTIN at four levels, which is the case a GTIN-only lookup
/// could not answer.
#[tokio::test]
async fn every_printed_label_resolves_to_the_passport_it_was_printed_for() {
    use dpp_domain::{catalog::Granularity, passport::CarrierQualifier};

    let pg = start_pg().await;
    let repo = PgPassportRepo::new(pg.dal.clone());
    const GTIN: &str = "09506000134352";

    let mut model = battery_passport_with(GTIN, None, PassportStatus::Published);
    model.granularity = Some(Granularity::Model);
    let mut lot = battery_passport_with(GTIN, Some("LOT-A"), PassportStatus::Published);
    lot.granularity = Some(Granularity::Batch);
    // No level stated: prints the default serial derived from its id.
    let unit = battery_passport_with(GTIN, Some("LOT-A"), PassportStatus::Published);
    let mut attributed = battery_passport_with(GTIN, None, PassportStatus::Published);
    attributed.granularity = Some(Granularity::Item);
    attributed.carrier_serial = Some("SN-0001".into());

    let passports = [model, lot, unit, attributed];
    for p in &passports {
        repo.create(p.clone()).await.expect("create");
    }

    let identifier = dpp_domain::ProductIdentifier::gs1(Gtin::parse(GTIN).unwrap());
    for p in &passports {
        let qualifier = p
            .carrier_qualifier()
            .expect("every passport here has a carrier");
        let found: Vec<PassportId> = repo
            .find_by_carrier(&identifier, &qualifier)
            .await
            .expect("query")
            .into_iter()
            .map(|f| f.id)
            .collect();
        assert_eq!(
            found,
            [p.id],
            "the label {qualifier:?} must name exactly its passport"
        );
    }

    // A value is compared, never pattern-matched: a LIKE wildcard in a scanned
    // serial or lot must not widen the match.
    for wildcard in ["%", "_", "SN-%"] {
        for qualifier in [
            CarrierQualifier::Serial(wildcard.into()),
            CarrierQualifier::Batch(wildcard.into()),
        ] {
            assert!(
                repo.find_by_carrier(&identifier, &qualifier)
                    .await
                    .expect("query")
                    .is_empty(),
                "{qualifier:?} must match nothing"
            );
        }
    }

    // The same labels under another GTIN name nothing.
    let other = dpp_domain::ProductIdentifier::gs1(Gtin::parse("01234567890128").unwrap());
    assert!(
        repo.find_by_carrier(&other, &CarrierQualifier::Serial("SN-0001".into()))
            .await
            .expect("query")
            .is_empty()
    );
}

/// An amendment keeps the printed label naming the chain: the successor carries
/// its predecessor's effective serial, so one label finds both records.
#[tokio::test]
async fn a_carried_serial_names_every_record_in_the_chain() {
    use dpp_domain::passport::CarrierQualifier;

    let pg = start_pg().await;
    let repo = PgPassportRepo::new(pg.dal.clone());
    const GTIN: &str = "09506000134352";

    let predecessor = battery_passport_with(GTIN, None, PassportStatus::Superseded);
    let label = predecessor.effective_carrier_serial().into_owned();
    repo.create(predecessor.clone()).await.expect("create");

    let mut successor = battery_passport_with(GTIN, None, PassportStatus::Published);
    successor.supersedes_id = Some(predecessor.id);
    successor.carrier_serial = Some(label.clone());
    repo.create(successor.clone()).await.expect("create");

    let identifier = dpp_domain::ProductIdentifier::gs1(Gtin::parse(GTIN).unwrap());
    let mut found: Vec<PassportId> = repo
        .find_by_carrier(&identifier, &CarrierQualifier::Serial(label.into()))
        .await
        .expect("query")
        .into_iter()
        .map(|p| p.id)
        .collect();
    found.sort_by_key(|id| id.0);
    let mut expected = vec![predecessor.id, successor.id];
    expected.sort_by_key(|id| id.0);
    assert_eq!(found, expected);
}

/// A link or a DID finds every passport carrying it, whatever its lot, serial
/// or status, and no passport carrying another, through the indexed SQL.
///
/// Publish asks this whether a link or a DID is already held, so a holder the
/// SQL missed is a second live passport under one identifier.
#[tokio::test]
async fn a_link_or_did_finds_every_passport_carrying_it() {
    use dpp_domain::ProductIdentifier;

    let pg = start_pg().await;
    let repo = PgPassportRepo::new(pg.dal.clone());
    let identified = |identifier: &ProductIdentifier, batch: Option<&str>, status| {
        let mut p = battery_passport_with("09506000134352", batch, status);
        if let Some(ProductGroupData::Battery(battery)) = &mut p.product_group_data {
            battery.product_identifier = identifier.clone();
        }
        p
    };

    let did = ProductIdentifier::did("did:web:acme.example:b:1").expect("did");
    let link = ProductIdentifier::identification_link("https://id.acme.example/p/1").expect("link");
    let other = ProductIdentifier::did("did:web:acme.example:b:2").expect("did");

    let mut unit = identified(&did, Some("LOT-B"), PassportStatus::Draft);
    unit.serial_number = Some("SN-1".into());
    let did_holders = [
        identified(&did, None, PassportStatus::Published),
        identified(&did, Some("LOT-A"), PassportStatus::Superseded),
        unit,
    ];
    let link_holder = identified(&link, Some("LOT-A"), PassportStatus::Published);
    for p in did_holders.iter().chain([&link_holder]) {
        repo.create(p.clone()).await.expect("create");
    }
    repo.create(identified(&other, None, PassportStatus::Published))
        .await
        .expect("create");

    let found = |identifier| {
        let repo = &repo;
        async move {
            let mut ids: Vec<PassportId> = repo
                .find_by_product_identifier(identifier)
                .await
                .expect("query")
                .into_iter()
                .map(|p| p.id)
                .collect();
            ids.sort_by_key(|id| id.0);
            ids
        }
    };
    let mut expected: Vec<PassportId> = did_holders.iter().map(|p| p.id).collect();
    expected.sort_by_key(|id| id.0);
    assert_eq!(found(&did).await, expected);
    assert_eq!(found(&link).await, [link_holder.id]);
}

/// A row carrying the identifier that does not read fails the lookup, rather
/// than being left out of it.
///
/// Publish asks this lookup whether a link or a DID is already held. A row it
/// cannot read might be the live holder, so the lookup fails closed: a publish
/// refused for it can be retried once the row reads, and two live holders of
/// one identifier cannot be repaired.
#[tokio::test]
async fn a_row_carrying_the_identifier_that_cannot_be_read_fails_the_lookup() {
    let pg = start_pg().await;
    let repo = PgPassportRepo::new(pg.dal.clone());
    let did = dpp_domain::ProductIdentifier::did("did:web:acme.example:b:1").expect("did");

    // A document that names the DID and nothing else a passport needs.
    let admin = sqlx::postgres::PgPoolOptions::new()
        .connect(&pg.admin_url)
        .await
        .expect("admin");
    sqlx::query(
        "INSERT INTO odal.passport
           (id, product_group, status, retention_locked, schema_version, version,
            created_at, updated_at, doc)
         VALUES ($1, 'battery', 'draft', false, '1.0.0', 1, now(), now(), $2)",
    )
    .bind(Uuid::now_v7())
    .bind(serde_json::json!({
        "productGroupData": {
            "productGroup": "battery",
            "productIdentifier": { "scheme": "did", "did": did.as_str() }
        }
    }))
    .execute(&admin)
    .await
    .expect("insert the unreadable row");

    assert!(
        repo.find_by_product_identifier(&did).await.is_err(),
        "an unreadable row carrying the identifier must fail the lookup, not vanish from it"
    );
}

// T8 — grant coverage: the app role can read every table a migration creates.
// Catches the "0010's grants were a snapshot" lesson (0017 had to re-grant): a
// migration that adds a table after 0010 must ship its own odal_app grant, or
// reads/writes silently fail with a permissions error nobody sees until
// production. Table list kept in sync with `migration_repo_drift.rs`'s
// `tables_created_in` parser — both read the same `ops/pg/*.sql` set.
#[tokio::test]
async fn t8_app_role_can_read_every_table() {
    let pg = start_pg().await;

    const TABLES: &[&str] = &[
        "odal.operator_config",
        "odal.operator_identifier",
        "odal.facility",
        "odal.api_key",
        "odal.passport",
        "odal.passport_audit",
        "odal.registry_sync",
        "odal.import_job",
        "odal.discard_record",
        "odal.discard_record_passport",
        "odal.evidence_file",
        "odal.evidence_file_content",
        "odal.evidence_file_erasure",
        "odal.discard_record_evidence",
        "odal.unsold_goods_disclosure",
        "odal.registry_identity_audit",
        "odal.passport_transfer",
        "odal.personal_data_record",
        "odal.obligation_notice",
        "odal.obligation_notice_state",
        "identity.did_document",
        "identity.key_pair",
    ];

    for table in TABLES {
        // sqlx 0.9 requires `&'static str` unless the caller asserts safety.
        // A table name cannot be a bind parameter, and these come from the
        // `TABLES` const directly above — no caller input reaches this string.
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT 1 FROM {table} LIMIT 1"
        )))
        .fetch_optional(pg.dal.pool())
        .await
        .unwrap_or_else(|e| panic!("odal_app cannot SELECT from {table}: {e}"));
    }
}

#[tokio::test]
async fn unused_quarter_report_table_is_dropped_by_migration() {
    let pg = start_pg().await;
    let dropped: bool =
        sqlx::query_scalar("SELECT to_regclass('odal.unsold_goods_report') IS NULL")
            .fetch_one(pg.dal.pool())
            .await
            .expect("query for the old report table");
    assert!(dropped, "the obsolete quarter-based table must be absent");
}

// T9 — find_by_identity matches an exact (product group, identifier, batch) across both
// Draft and Published, ignores non-matching rows, and does so via
// the identity index (rebuilt by 0042_passport_identifier_index.sql) rather than a
// sequential scan.
#[tokio::test]
async fn t9_find_by_identity_matches_draft_and_published_via_index() {
    let pg = start_pg().await;
    let repo = PgPassportRepo::new(pg.dal.clone());

    // One decoy per key the lookup compares: the draft's identifier under
    // another batch, and the draft's batch under the published passport's
    // identifier. The second is also what `batch_id: None` below must skip.
    for (gtin, batch) in [("09506000134352", "BATCH-X"), ("01234567890128", "BATCH-D")] {
        repo.create(battery_passport_with(
            gtin,
            Some(batch),
            PassportStatus::Draft,
        ))
        .await
        .expect("create decoy");
    }

    let draft = battery_passport_with("09506000134352", Some("BATCH-D"), PassportStatus::Draft);
    let draft_id = draft.id;
    repo.create(draft).await.expect("create draft");

    let published = battery_passport_with("01234567890128", None, PassportStatus::Published);
    let published_id = published.id;
    repo.create(published).await.expect("create published");

    let draft_identity = ProductIdentity {
        product_group: ProductGroup::Battery,
        identifier: "09506000134352".into(),
        batch_id: Some("BATCH-D".into()),
        serial_number: None,
    };
    let found = repo
        .find_by_identity(&draft_identity)
        .await
        .expect("query")
        .expect("draft must match");
    assert_eq!(found.id, draft_id);

    // batch_id: None must match only passports with no batch set — not "any batch".
    let published_identity = ProductIdentity {
        product_group: ProductGroup::Battery,
        identifier: "01234567890128".into(),
        batch_id: None,
        serial_number: None,
    };
    let found = repo
        .find_by_identity(&published_identity)
        .await
        .expect("query")
        .expect("published must match");
    assert_eq!(found.id, published_id);

    let no_match = ProductIdentity {
        product_group: ProductGroup::Battery,
        identifier: "01234567890128".into(),
        batch_id: Some("WRONG-BATCH".into()),
        serial_number: None,
    };
    assert!(
        repo.find_by_identity(&no_match)
            .await
            .expect("query")
            .is_none(),
        "a batch mismatch must not fall back to matching on gtin alone"
    );

    // The statement `find_by_identity` sends, with the draft's values in place
    // of its parameters. Its whole shape matters, not only the WHERE clause:
    // the ORDER BY and the absence of a LIMIT change what the planner
    // optimises for. The identifier expression is the one `0042` indexes,
    // verbatim: Postgres uses an expression index only for a query that
    // repeats the expression.
    //
    // Sequential scans are priced out rather than outnumbered. On a table this
    // small the planner rightly prefers one; this test used to insert 200
    // decoys, one commit each, to tip it, and on a busy runner that alone ran
    // past the CI time budget. A disabled seq scan still appears when no index
    // can serve the query, so the assertions below keep their meaning.
    let mut tx = pg.dal.pool().begin().await.expect("begin");
    sqlx::query("SET LOCAL enable_seqscan = off")
        .execute(&mut *tx)
        .await
        .expect("disable seq scan");
    let plan_rows = sqlx::query(
        "EXPLAIN SELECT doc FROM odal.passport \
         WHERE status IN ('draft','active') \
           AND product_group = 'battery' \
           AND (COALESCE(doc->'productGroupData'->'productIdentifier'->>'gtin', \
                doc->'productGroupData'->'productIdentifier'->>'url', \
                doc->'productGroupData'->'productIdentifier'->>'did', \
                doc->'productGroupData'->>'gtin')) = '09506000134352' \
           AND doc->>'batchId' IS NOT DISTINCT FROM 'BATCH-D' \
           AND doc->>'serialNumber' IS NOT DISTINCT FROM NULL \
         ORDER BY created_at",
    )
    .fetch_all(&mut *tx)
    .await
    .expect("explain");
    let plan: String = plan_rows
        .iter()
        .map(|r| r.get::<String, _>("QUERY PLAN"))
        .collect::<Vec<_>>()
        .join("\n");
    // By name, not any index scan: `idx_passport_identifier` covers the same
    // expression and `idx_passport_status` the status filter, so either would
    // pass for the identity index if it were gone.
    assert!(
        plan.contains("idx_passport_identity"),
        "expected idx_passport_identity to be used, got plan:\n{plan}"
    );
    assert!(
        !plan.contains("Seq Scan"),
        "find_by_identity must not fall back to a sequential scan, got plan:\n{plan}"
    );
}

/// A structurally-valid but unsigned dossier — enough to persist/round-trip
/// through `doc JSONB`; these tests exercise storage, not verification.
fn minimal_dossier(passport_id: &str) -> DossierV1 {
    DossierV1 {
        manifest: DossierManifest {
            format_version: "1".into(),
            passport_id: passport_id.into(),
            issuer_did: "did:web:pg-test.example".into(),
            created_at: chrono::Utc::now(),
            node_version: "test".into(),
            core_version: "test".into(),
            ruleset_version: None,
            content_hashes: std::collections::BTreeMap::new(),
        },
        manifest_jws: "x.y.z".into(),
        full_view: SignedLayer {
            payload: serde_json::json!({"passportId": passport_id}),
            jws: "x.y.z".into(),
        },
        public_view: SignedLayer {
            payload: serde_json::json!({"passportId": passport_id}),
            jws: "x.y.z".into(),
        },
        did_documents: std::collections::BTreeMap::new(),
        audit_entries: vec![],
        transfer_chain: None,
        earlier_transfer_chains: vec![],
        eol_event: None,
        checkpoint: None,
        calc_receipts: vec![],
        component_graph: None,
        qualified_seal: None,
    }
}

// T10 — evidence dossier round trip: insert, get, list summaries.
#[tokio::test]
async fn t10_evidence_dossier_round_trip() {
    let pg = start_pg().await;
    let passport_repo = PgPassportRepo::new(pg.dal.clone());
    let passport = passport_repo
        .create(make_passport())
        .await
        .expect("create passport");

    let evidence = PgEvidenceDossierRepo::new(pg.dal.clone());
    let dossier = minimal_dossier(&passport.id.to_string());
    let record = EvidenceDossierRecord {
        id: Uuid::now_v7(),
        passport_id: passport.id,
        actor: "test".into(),
        created_at: chrono::Utc::now(),
        doc_hash: "deadbeef".into(),
        dossier,
    };
    evidence.insert(&record).await.expect("insert");

    let fetched = evidence
        .get(record.id)
        .await
        .expect("get")
        .expect("must exist");
    assert_eq!(fetched.doc_hash, record.doc_hash);
    assert_eq!(fetched.actor, "test");
    assert_eq!(
        fetched.dossier.manifest.passport_id,
        passport.id.to_string()
    );

    let summaries = evidence.list_by_passport(passport.id).await.expect("list");
    assert_eq!(summaries.len(), 1);
    assert_eq!(summaries[0].id, record.id);

    assert!(
        evidence.get(Uuid::now_v7()).await.expect("get").is_none(),
        "unknown id must return None, not error"
    );
}

// T11 — evidence dossier rows are immutable at the database layer, and a
// dossier referencing an unknown passport is rejected by the FK.
#[tokio::test]
async fn t11_evidence_dossier_append_only_and_fk_enforced() {
    let pg = start_pg().await;
    let passport_repo = PgPassportRepo::new(pg.dal.clone());
    let passport = passport_repo
        .create(make_passport())
        .await
        .expect("create passport");

    let evidence = PgEvidenceDossierRepo::new(pg.dal.clone());
    let record = EvidenceDossierRecord {
        id: Uuid::now_v7(),
        passport_id: passport.id,
        actor: "test".into(),
        created_at: chrono::Utc::now(),
        doc_hash: "deadbeef".into(),
        dossier: minimal_dossier(&passport.id.to_string()),
    };
    evidence.insert(&record).await.expect("insert");

    let admin = sqlx::postgres::PgPoolOptions::new()
        .connect(&pg.admin_url)
        .await
        .expect("admin");
    let res = sqlx::query("UPDATE odal.evidence_dossier SET actor = 'evil' WHERE id = $1")
        .bind(record.id)
        .execute(&admin)
        .await;
    assert!(res.is_err(), "evidence UPDATE must be rejected by trigger");
    let res = sqlx::query("DELETE FROM odal.evidence_dossier WHERE id = $1")
        .bind(record.id)
        .execute(&admin)
        .await;
    assert!(res.is_err(), "evidence DELETE must be rejected by trigger");

    let orphan = EvidenceDossierRecord {
        id: Uuid::now_v7(),
        passport_id: PassportId::new(),
        actor: "test".into(),
        created_at: chrono::Utc::now(),
        doc_hash: "deadbeef".into(),
        dossier: minimal_dossier(&Uuid::now_v7().to_string()),
    };
    let res = evidence.insert(&orphan).await;
    assert!(
        res.is_err(),
        "insert for an unknown passport_id must fail the FK constraint"
    );
}

// T12 — list_by_passport orders newest-first.
#[tokio::test]
async fn t12_evidence_dossier_list_orders_newest_first() {
    let pg = start_pg().await;
    let passport_repo = PgPassportRepo::new(pg.dal.clone());
    let passport = passport_repo
        .create(make_passport())
        .await
        .expect("create passport");

    let evidence = PgEvidenceDossierRepo::new(pg.dal.clone());
    let mk = || EvidenceDossierRecord {
        id: Uuid::now_v7(),
        passport_id: passport.id,
        actor: "test".into(),
        created_at: chrono::Utc::now(),
        doc_hash: "deadbeef".into(),
        dossier: minimal_dossier(&passport.id.to_string()),
    };
    let first = mk();
    evidence.insert(&first).await.expect("insert first");
    tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    let second = mk();
    evidence.insert(&second).await.expect("insert second");

    let summaries = evidence.list_by_passport(passport.id).await.expect("list");
    assert_eq!(summaries.len(), 2);
    assert_eq!(summaries[0].id, second.id, "newest dossier must be first");
    assert_eq!(summaries[1].id, first.id);
}

// T13 — snapshot reconcile outbox: the upsert/drain semantics the in-memory
// doubles in `dpp-node/tests/snapshot_outbox.rs` only *model*. Those tests prove
// the drain converges; this one proves the SQL underneath actually behaves the
// way they assume — the gap that let an unguarded upsert sit undetected on the
// registry-sync path.
#[tokio::test]
async fn t13_snapshot_outbox_upsert_rearm_and_due_filter() {
    let pg = start_pg().await;
    let passport_repo = PgPassportRepo::new(pg.dal.clone());
    let passport = passport_repo
        .create(make_passport())
        .await
        .expect("create passport");

    let outbox = PgSnapshotOutboxRepo::new(pg.dal.clone());

    // Enqueue is drainable immediately.
    outbox.enqueue(passport.id).await.expect("enqueue");
    let due = outbox.due(50).await.expect("due");
    assert_eq!(due.len(), 1, "a fresh reconcile must be due now");
    assert_eq!(due[0].passport_id, passport.id);
    assert_eq!(due[0].attempts, 0);

    // Idempotence: a second change while one is still pending collapses into the
    // same row rather than stacking a duplicate. This is the `passport_id UNIQUE`
    // upsert doing the work the in-memory double asserts.
    outbox.enqueue(passport.id).await.expect("enqueue again");
    let due = outbox.due(50).await.expect("due");
    assert_eq!(
        due.len(),
        1,
        "repeat enqueues for one passport must collapse to a single pending row"
    );
    let counts = outbox.status_counts().await.expect("counts");
    assert_eq!(counts.pending, 1);
    assert_eq!(counts.reconciled, 0);

    // A transient failure backs the row off: still pending, but no longer due
    // (minimum backoff is 2^1 * 0.75 = 1.5s), so a hot loop cannot spin on it.
    let written = outbox
        .mark_attempt_failed(&due[0], "object store unavailable".into())
        .await
        .expect("mark failed");
    assert!(written, "nothing queued it since it was read");
    assert!(
        outbox.due(50).await.expect("due").is_empty(),
        "a backed-off row must not be immediately due again"
    );
    assert_eq!(
        outbox.status_counts().await.expect("counts").pending,
        1,
        "a backed-off row stays pending — nothing is lost"
    );

    // Terminal success removes it from the queue.
    outbox.enqueue(passport.id).await.expect("make it due");
    let due = outbox.due(50).await.expect("due");
    let written = outbox
        .mark_reconciled(&due[0])
        .await
        .expect("mark reconciled");
    assert!(written, "nothing queued it since it was read");
    assert!(outbox.due(50).await.expect("due").is_empty());
    let counts = outbox.status_counts().await.expect("counts");
    assert_eq!(counts.pending, 0);
    assert_eq!(counts.reconciled, 1);

    // Re-arm: a later state change must make a *reconciled* row drainable again,
    // with a fresh attempt budget. Without this the tier would go permanently
    // deaf to a passport after its first reconcile.
    outbox.enqueue(passport.id).await.expect("re-enqueue");
    let due = outbox.due(50).await.expect("due");
    assert_eq!(
        due.len(),
        1,
        "a new state change must re-arm a reconciled row"
    );
    assert_eq!(due[0].attempts, 0, "re-arm resets the retry budget");
    assert_eq!(outbox.status_counts().await.expect("counts").reconciled, 0);

    // Re-arm from `exhausted` too: giving up on a stale state must never make a
    // passport permanently unreconcilable once it changes again.
    let written = outbox
        .mark_exhausted(&due[0], "gave up".into())
        .await
        .expect("mark exhausted");
    assert!(written, "nothing queued it since it was read");
    assert!(outbox.due(50).await.expect("due").is_empty());
    assert_eq!(outbox.status_counts().await.expect("counts").exhausted, 1);

    outbox
        .enqueue(passport.id)
        .await
        .expect("re-enqueue after exhaustion");
    let due = outbox.due(50).await.expect("due");
    assert_eq!(
        due.len(),
        1,
        "an exhausted row must be re-armed by a later state change"
    );
    let counts = outbox.status_counts().await.expect("counts");
    assert_eq!(counts.exhausted, 0);
    assert_eq!(counts.pending, 1);
}

// T13b — a change queued while its passport was being reconciled outlives the
// outcome of that reconcile, whichever of the three it was. There is one row per
// passport, so an outcome written regardless settles the change along with it: the
// snapshot of a passport suspended during its upload then stays public, and the
// sweep does not find it, because the row says it was reconciled after the
// suspension.
#[tokio::test]
async fn t13b_a_change_queued_during_a_reconcile_outlives_its_outcome() {
    let pg = start_pg().await;
    let passport = PgPassportRepo::new(pg.dal.clone())
        .create(make_passport())
        .await
        .expect("create passport");
    let outbox = PgSnapshotOutboxRepo::new(pg.dal.clone());

    for outcome in ["reconciled", "failed attempt", "exhausted"] {
        outbox.enqueue(passport.id).await.expect("enqueue");
        let read = outbox.due(50).await.expect("due").remove(0);

        // The passport changes while the object is being written.
        outbox.enqueue(passport.id).await.expect("enqueue again");

        let written = match outcome {
            "reconciled" => outbox.mark_reconciled(&read).await,
            "failed attempt" => outbox.mark_attempt_failed(&read, "late".into()).await,
            _ => outbox.mark_exhausted(&read, "late".into()).await,
        }
        .expect("an overtaken outcome is not an error");
        assert!(!written, "{outcome}: the row was queued since it was read");

        let due = outbox.due(50).await.expect("due");
        assert_eq!(due.len(), 1, "{outcome}: the change must still be due");
        assert_eq!(due[0].attempts, 0, "{outcome}: with all of its attempts");
    }

    // Nothing queued it this time, so its outcome is written.
    let read = outbox.due(50).await.expect("due").remove(0);
    assert!(outbox.mark_reconciled(&read).await.expect("reconcile"));
    assert!(outbox.due(50).await.expect("due").is_empty());
}

// T14 — the continuity tier's repair sweep: which passports it considers
// divergent, and — just as important — which it leaves alone. The sweep is the
// backstop for reconciles the event-driven path never queued, so its selectivity
// is the whole design: too narrow and drift persists, too broad and every sweep
// re-uploads the world.
#[tokio::test]
async fn t14_snapshot_sweep_requeues_only_divergent_passports() {
    let pg = start_pg().await;
    let passport_repo = PgPassportRepo::new(pg.dal.clone());
    let outbox = PgSnapshotOutboxRepo::new(pg.dal.clone());

    // A draft that was never published: nothing can be stale in the public tier,
    // so it must never be swept in. Without the `published_at` guard every draft
    // ever created would match the "no outbox row" arm forever.
    let draft = passport_repo
        .create(make_passport())
        .await
        .expect("create draft");

    // A published passport that never got an outbox row — the shape left behind
    // by a crash between commit and enqueue, or by an earlier code path that
    // never enqueued at all.
    let mut published = make_passport();
    published.id = PassportId::new();
    published.status = PassportStatus::Published;
    let published = passport_repo.create(published).await.expect("create pub");
    sqlx::query("UPDATE odal.passport SET status = 'active', published_at = now() WHERE id = $1")
        .bind(published.id.0)
        .execute(pg.dal.pool())
        .await
        .expect("mark published");

    let swept = outbox.enqueue_divergent(500).await.expect("sweep");
    assert_eq!(swept, 1, "only the published, never-reconciled passport");
    let due = outbox.due(500).await.expect("due");
    assert_eq!(due.len(), 1);
    assert_eq!(due[0].passport_id, published.id);
    assert!(
        !due.iter().any(|r| r.passport_id == draft.id),
        "a never-published draft must never be swept into the tier"
    );

    // Reconcile it. A converged passport must not be swept again — this is what
    // keeps a steady-state deployment doing zero work.
    outbox
        .mark_reconciled(&due[0])
        .await
        .expect("mark reconciled");
    assert_eq!(
        outbox.enqueue_divergent(500).await.expect("sweep"),
        0,
        "a converged passport must not be re-swept"
    );
    assert!(outbox.due(500).await.expect("due").is_empty());

    // Touch the passport so it changed after its last reconcile: that is the
    // commit-to-enqueue window, and the sweep must catch it.
    sqlx::query("UPDATE odal.passport SET updated_at = now() WHERE id = $1")
        .bind(published.id.0)
        .execute(pg.dal.pool())
        .await
        .expect("touch");
    assert_eq!(
        outbox.enqueue_divergent(500).await.expect("sweep"),
        1,
        "a passport changed after its last reconcile must be re-swept"
    );

    // An exhausted row means the tier may still be serving something stale, so
    // the sweep must re-arm it rather than leave it terminally given-up.
    let row = outbox.due(500).await.expect("due").remove(0);
    outbox
        .mark_exhausted(&row, "gave up".into())
        .await
        .expect("exhaust");
    assert!(outbox.due(500).await.expect("due").is_empty());
    assert_eq!(
        outbox.enqueue_divergent(500).await.expect("sweep"),
        1,
        "an exhausted reconcile must be re-armed by the sweep"
    );
    assert_eq!(outbox.due(500).await.expect("due").len(), 1);

    // A row already `pending` is the drain's to own. Re-arming it every sweep
    // would reset its backoff and turn a failing reconcile into a hot loop.
    let before = outbox.due(500).await.expect("due").remove(0);
    outbox
        .mark_attempt_failed(&before, "transient".into())
        .await
        .expect("fail once");
    assert_eq!(
        outbox.enqueue_divergent(500).await.expect("sweep"),
        0,
        "a pending row must be left to the drain, backoff intact"
    );
    assert!(
        outbox.due(500).await.expect("due").is_empty(),
        "the backed-off row must stay backed off after a sweep"
    );
}

// T14b — the sweep finds a change that came during a reconcile and was never
// queued: the node stopped between committing it and queueing it. The row says
// when it was read, not when the object was finished, so the change is later.
#[tokio::test]
async fn t14b_snapshot_sweep_finds_a_change_made_during_a_reconcile() {
    let pg = start_pg().await;
    let mut p = make_passport();
    p.status = PassportStatus::Published;
    let p = PgPassportRepo::new(pg.dal.clone())
        .create(p)
        .await
        .expect("create");
    sqlx::query("UPDATE odal.passport SET published_at = now(), updated_at = now() WHERE id = $1")
        .bind(p.id.0)
        .execute(pg.dal.pool())
        .await
        .expect("mark published");

    let outbox = PgSnapshotOutboxRepo::new(pg.dal.clone());
    outbox.enqueue(p.id).await.expect("enqueue");
    let read = outbox.due(500).await.expect("due").remove(0);

    sqlx::query("UPDATE odal.passport SET updated_at = now() WHERE id = $1")
        .bind(p.id.0)
        .execute(pg.dal.pool())
        .await
        .expect("change it while its object is written");
    assert!(
        outbox.mark_reconciled(&read).await.expect("reconcile"),
        "the change was not queued, so nothing overtook the row"
    );

    assert_eq!(
        outbox.enqueue_divergent(500).await.expect("sweep"),
        1,
        "the reconcile did not include that change, and nothing else will"
    );
}

/// What a starting node checks its key store against: what it signed last, which can be
/// a passport from long ago that was suspended and published again.
#[tokio::test]
async fn the_newest_public_signature_is_the_last_publish_and_not_the_newest_passport() {
    let pg = start_pg().await;
    let repo = PgPassportRepo::new(pg.dal.clone());
    let audit = PgAuditRepo::new(pg.dal.clone());
    let record = async |passport: &Passport, action: &str| {
        let entry =
            PassportAuditEntry::new(&passport.id.to_string(), action, "operator", None, None);
        audit.append(entry).await.expect("append");
    };
    let newest = async || repo.newest_public_signature().await.expect("read");
    let now = chrono::Utc::now();
    let create = async |published: Option<chrono::DateTime<chrono::Utc>>, signature: &str| {
        let mut p = make_passport();
        p.published_at = published;
        p.public_jws_signature = Some(signature.to_owned());
        repo.create(p).await.expect("create")
    };

    let draft = create(None, "a draft").await;
    record(&draft, "created").await;
    assert_eq!(newest().await, None);

    let first = create(Some(now - chrono::Duration::days(1)), "the first").await;
    record(&first, "published").await;
    let second = create(Some(now), "the second").await;
    record(&second, "published").await;
    record(&first, "suspended").await;
    assert_eq!(newest().await.as_deref(), Some("the second"));

    record(&first, "published").await;
    assert_eq!(newest().await.as_deref(), Some("the first"));
}

// T18 — the continuity tier's refresh pass: which snapshots it renews, and which
// it must not touch. A snapshot carries a signed expiry, so this pass is the only
// thing standing between a live passport and going dark — while renewing the
// wrong set is how it would grow without bound.
#[tokio::test]
async fn t18_snapshot_refresh_renews_only_live_stale_snapshots() {
    let pg = start_pg().await;
    let passport_repo = PgPassportRepo::new(pg.dal.clone());
    let outbox = PgSnapshotOutboxRepo::new(pg.dal.clone());

    // Two published passports with reconciled snapshots, one of them stale.
    let mut ids = Vec::new();
    for _ in 0..2 {
        let mut p = make_passport();
        p.id = PassportId::new();
        p.status = PassportStatus::Published;
        let p = passport_repo.create(p).await.expect("create");
        sqlx::query(
            "UPDATE odal.passport SET status = 'active', published_at = now() WHERE id = $1",
        )
        .bind(p.id.0)
        .execute(pg.dal.pool())
        .await
        .expect("mark published");
        outbox.enqueue(p.id).await.expect("enqueue");
        let row = outbox.due(500).await.expect("due");
        let row = row.iter().find(|r| r.passport_id == p.id).expect("row");
        outbox.mark_reconciled(row).await.expect("reconcile");
        ids.push(p.id);
    }
    let (stale, fresh) = (ids[0], ids[1]);
    age_snapshot(&pg, stale, 26).await;

    let renewed = outbox
        .enqueue_stale(chrono::Duration::hours(24), 500)
        .await
        .expect("refresh");
    assert_eq!(renewed, 1, "only the snapshot past its refresh threshold");
    let due = outbox.due(500).await.expect("due");
    assert_eq!(due.len(), 1);
    assert_eq!(due[0].passport_id, stale);
    assert!(
        !due.iter().any(|r| r.passport_id == fresh),
        "a snapshot renewed recently must not be renewed again"
    );

    // A pending row belongs to the drain. Re-arming it here would reset its
    // backoff every scan, exactly as it would in the divergence sweep.
    assert_eq!(
        outbox
            .enqueue_stale(chrono::Duration::hours(24), 500)
            .await
            .expect("refresh"),
        0,
        "a row already pending must be left to the drain"
    );

    // The bounded-corpus property, and the one most easily lost: a withdrawn
    // passport has nothing in the public tier to renew. Without the status
    // filter every suspended, retired and deactivated passport would be
    // re-armed on every scan for the life of the deployment, each one driving a
    // delete against an object that is already gone.
    outbox.mark_reconciled(&due[0]).await.expect("reconcile");
    sqlx::query("UPDATE odal.passport SET status = 'suspended' WHERE id = $1")
        .bind(stale.0)
        .execute(pg.dal.pool())
        .await
        .expect("suspend");
    age_snapshot(&pg, stale, 26).await;
    assert_eq!(
        outbox
            .enqueue_stale(chrono::Duration::hours(24), 500)
            .await
            .expect("refresh"),
        0,
        "a withdrawn passport must not be renewed forever"
    );
}

/// Push a reconciled snapshot row's `reconciled_at` back by `hours`, so the
/// refresh pass sees it as stale without the test having to wait.
async fn age_snapshot(pg: &TestPg, passport_id: PassportId, hours: i64) {
    sqlx::query(
        "UPDATE odal.snapshot_outbox
         SET reconciled_at = now() - ($2::bigint * interval '1 hour')
         WHERE passport_id = $1",
    )
    .bind(passport_id.0)
    .bind(hours)
    .execute(pg.dal.pool())
    .await
    .expect("age the snapshot");
}

/// Scan telemetry: upsert accumulation, per-passport and operator aggregates,
/// the variant CHECK that keeps a QR render out of the scan table, and the
/// retention prune.
#[tokio::test]
async fn t_scan_telemetry_upsert_stats_and_prune() {
    let pg = start_pg().await;
    let passport_repo = PgPassportRepo::new(pg.dal.clone());
    let scan = PgScanTelemetryRepo::new(pg.dal.clone());

    // scan_telemetry/qr_render FK the passport, so it must exist first.
    let p = make_passport();
    let id = p.id;
    passport_repo.create(p).await.expect("create passport");

    let today = chrono::Utc::now().date_naive();

    // First flush: 2 html + 1 json scans, and 1 QR render.
    scan.record_batch(
        &[
            ScanIncrement {
                dpp_id: id,
                day: today,
                variant: "html".into(),
                count: 2,
            },
            ScanIncrement {
                dpp_id: id,
                day: today,
                variant: "json".into(),
                count: 1,
            },
        ],
        &[QrRenderIncrement {
            dpp_id: id,
            day: today,
            count: 1,
        }],
    )
    .await
    .expect("record first batch");

    // Second flush upserts onto the same (dpp, day, variant) row: html 2 -> 5.
    scan.record_batch(
        &[ScanIncrement {
            dpp_id: id,
            day: today,
            variant: "html".into(),
            count: 3,
        }],
        &[],
    )
    .await
    .expect("record second batch");

    let stats = scan.passport_stats(id, 30).await.expect("passport stats");
    assert_eq!(stats.total_scans, 6, "5 html + 1 json");
    assert_eq!(stats.scans_html, 5);
    assert_eq!(stats.scans_json, 1);
    assert_eq!(
        stats.qr_renders, 1,
        "renders reported separately, not summed"
    );
    assert_eq!(stats.daily.len(), 1);
    assert_eq!(stats.daily[0].count, 6);

    let op = scan.operator_stats(30).await.expect("operator stats");
    assert_eq!(op.total_scans, 6);
    assert_eq!(op.total_qr_renders, 1);
    assert_eq!(op.distinct_passports_scanned, 1);

    // Schema-as-policy: the variant CHECK forbids writing a QR render into the
    // scan table, so the two metrics can never be conflated at the storage layer.
    let bad = scan
        .record_batch(
            &[ScanIncrement {
                dpp_id: id,
                day: today,
                variant: "qr".into(),
                count: 1,
            }],
            &[],
        )
        .await;
    assert!(
        bad.is_err(),
        "variant CHECK must reject 'qr' in scan_telemetry"
    );

    // Retention: a row past the horizon is pruned; the current window survives.
    let old_day = today - chrono::Duration::days(800);
    scan.record_batch(
        &[ScanIncrement {
            dpp_id: id,
            day: old_day,
            variant: "html".into(),
            count: 9,
        }],
        &[],
    )
    .await
    .expect("record old-dated batch");
    let pruned = scan.prune(730).await.expect("prune");
    assert!(
        pruned.scans >= 1,
        "the 800-day-old row is past the 730-day horizon"
    );
    let after = scan
        .passport_stats(id, 30)
        .await
        .expect("stats after prune");
    assert_eq!(
        after.total_scans, 6,
        "current-window data must survive the prune"
    );
}

/// A flush carrying the same key twice sums both, rather than failing.
///
/// This is the case the per-row loop handled by accident and a bulk upsert can
/// break: `ON CONFLICT DO UPDATE` refuses to touch the same row twice in one
/// statement (`cannot affect row a second time`), so `UNNEST`ing duplicates
/// straight into it errors and loses the whole flush — every counter in the
/// window, not just the duplicated key.
///
/// The resolver aggregates into a map before draining, so it should not emit
/// duplicates today. That is a property of one caller, not of this port, and it
/// is not one this repo can check at the call site — hence the `GROUP BY`, and
/// hence this test, which fails against a naive `UNNEST` rewrite.
#[tokio::test]
async fn t_scan_telemetry_batch_tolerates_a_repeated_key() {
    let pg = start_pg().await;
    let passport_repo = PgPassportRepo::new(pg.dal.clone());
    let scan = PgScanTelemetryRepo::new(pg.dal.clone());

    let p = make_passport();
    let id = p.id;
    passport_repo.create(p).await.expect("create passport");
    let today = chrono::Utc::now().date_naive();

    let dup = |count| ScanIncrement {
        dpp_id: id,
        day: today,
        variant: "html".into(),
        count,
    };
    let dup_qr = |count| QrRenderIncrement {
        dpp_id: id,
        day: today,
        count,
    };

    scan.record_batch(&[dup(2), dup(3), dup(4)], &[dup_qr(1), dup_qr(6)])
        .await
        .expect("a batch repeating one key must not fail");

    let stats = scan.passport_stats(id, 30).await.expect("passport stats");
    assert_eq!(
        stats.scans_html, 9,
        "the three increments for one key must sum, not overwrite or error"
    );
    assert_eq!(stats.qr_renders, 7, "and the same for QR renders");

    // A second flush still accumulates onto what the first wrote.
    scan.record_batch(&[dup(1)], &[]).await.expect("second");
    assert_eq!(
        scan.passport_stats(id, 30).await.expect("stats").scans_html,
        10
    );
}

// T15 — snapshot outbox mark-* methods fail closed on an unknown row id.
// Regression: `mark_reconciled`/`mark_attempt_failed`/`mark_exhausted`
// previously discarded `rows_affected()` entirely, so a stale/wrong id
// silently no-op'd instead of surfacing `NotFound` — inconsistent with the
// registry-sync outbox's own `mark_*` methods, which already checked this.
#[tokio::test]
async fn t15_snapshot_outbox_mark_methods_fail_closed_on_unknown_id() {
    let pg = start_pg().await;
    let outbox = PgSnapshotOutboxRepo::new(pg.dal.clone());
    let unknown = dpp_types::SnapshotReconcileRow {
        id: Uuid::now_v7(),
        passport_id: PassportId::new(),
        attempts: 0,
        written_at: chrono::Utc::now(),
        read_at: chrono::Utc::now(),
    };

    let err = outbox
        .mark_reconciled(&unknown)
        .await
        .expect_err("mark_reconciled on an unknown row must fail, not silently succeed");
    assert!(matches!(err, dpp_domain::DppError::NotFound(_)));

    let err = outbox
        .mark_attempt_failed(&unknown, "irrelevant".into())
        .await
        .expect_err("mark_attempt_failed on an unknown row must fail, not silently succeed");
    assert!(matches!(err, dpp_domain::DppError::NotFound(_)));

    let err = outbox
        .mark_exhausted(&unknown, "irrelevant".into())
        .await
        .expect_err("mark_exhausted on an unknown row must fail, not silently succeed");
    assert!(matches!(err, dpp_domain::DppError::NotFound(_)));
}

// T16 — `PgDal::connect` refuses a superuser role. A superuser silently
// disables the append-only audit trigger's guarantee (it cannot bind the
// table owner), so a `DATABASE_URL` misconfigured to a privileged role
// instead of `odal_app` must fail loudly at boot, not connect quietly.
#[tokio::test]
async fn t16_connect_refuses_a_superuser_role() {
    let pg = start_pg().await;
    match PgDal::connect(&pg.admin_url).await {
        Ok(_) => panic!("connecting as the postgres superuser must be refused"),
        Err(e) => assert!(matches!(e, dpp_domain::DppError::Internal(_))),
    }
}

// T17 — a lifecycle write preserves stored keys the `Passport` struct does not
// model.
//
// This is the write-side half of the guard in `passport_doc_compat.rs`. That one
// says which keys the *type* no longer represents; this one says whether the
// *database* still holds them after a write, which is the part that is
// irreversible.
//
// The failure it exists for: `update_status` is a read-modify-write, publish
// takes the same path, and writing the serialised struct over the whole `doc`
// erases every key the struct does not know. It bites hardest at publish,
// because the retention guard tests `OLD.retention_locked` — still false while
// the row is a draft — so the guard does not fire, the lossy write lands, and
// `retention_locked` becomes true in the same statement. Every later write is
// guarded, so the loss can never be repaired in place.
//
// `facilityId` is the real instance: it is present in the committed
// `battery_2.0.0.json` fixture and superseded in the type by `facility`.
#[tokio::test]
async fn t17_lifecycle_write_preserves_unmodelled_keys() {
    let pg = start_pg().await;
    let repo = PgPassportRepo::new(pg.dal.clone());

    let p = make_passport();
    let id = p.id;
    repo.create(p).await.expect("create draft");

    // Put a key on the stored document that `Passport` does not model, exactly
    // as a document written by an older dpp-domain would carry it.
    let admin = sqlx::postgres::PgPoolOptions::new()
        .max_connections(1)
        .connect(&pg.admin_url)
        .await
        .expect("admin connect");
    sqlx::query("UPDATE odal.passport SET doc = doc || '{\"facilityId\":\"LEGACY-1\"}'::jsonb WHERE id = $1")
        .bind(id.0)
        .execute(&admin)
        .await
        .expect("seed an unmodelled key");

    // The publish transition: the one write that is unguarded and then freezes.
    repo.update_status(id, PassportStatus::Published)
        .await
        .expect("publish");

    let row = sqlx::query("SELECT doc, retention_locked FROM odal.passport WHERE id = $1")
        .bind(id.0)
        .fetch_one(&admin)
        .await
        .expect("read back");
    let doc: serde_json::Value = row.get("doc");

    assert_eq!(
        doc.get("facilityId").and_then(|v| v.as_str()),
        Some("LEGACY-1"),
        "publish erased a stored key the struct does not model — this is \
         unrecoverable, because the row is retention-locked by the same statement"
    );
    assert_eq!(
        doc.get("status").and_then(|v| v.as_str()),
        Some("active"),
        "the struct must still win on every key it does model"
    );
    admin.close().await;
}
