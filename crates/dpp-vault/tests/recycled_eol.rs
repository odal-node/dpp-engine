#![cfg(feature = "integration-tests")]

mod helpers;

use chrono::Utc;
use dpp_dal::pg::PgTransferRepo;
use dpp_domain::{
    operator::ResponsibleOperator,
    passport::PassportId,
    transfer::{TransferChain, TransferReason, TransferRecord},
};
use dpp_types::transfer::TransferStore;
use helpers::{TestClient, make_jwt, seed_complete_operator, start_postgres, start_vault};
use serde_json::{Value, json};
use uuid::Uuid;

fn battery() -> Value {
    json!({
        "productName": "Recycling Gate Battery",
        "manufacturer": {"name": "Test Battery Manufacturer", "address": "Test"},
        "materials": [{"name": "Nickel", "weightKg": 0.5}],
        "productGroupData": {
            "productGroup": "battery",
            "productIdentifier": {"scheme": "gs1", "gtin": "09506000134352"},
            "batteryChemistry": "NiMH",
            "batteryType": "portable",
            "nominalVoltageV": 12.0,
            "nominalCapacityAh": 40.0,
            "expectedLifetimeCycles": 1000,
            "co2ePerUnitKg": 20.0
        }
    })
}

fn textile() -> Value {
    json!({
        "productName": "Recycling Gate Textile",
        "manufacturer": {"name": "Test Textile Manufacturer", "address": "Test"},
        "materials": [{"name": "Cotton", "weightKg": 0.2}],
        "productGroupData": {
            "productGroup": "textile",
            "productIdentifier": {"scheme": "gs1", "gtin": "09506000134352"},
            "fibreComposition": [
                {"fibre": "cotton", "pct": 95.0},
                {"fibre": "elastane", "pct": 5.0}
            ],
            "countryOfOrigin": "GB",
            "careInstructions": "Wash at 30°C",
            "chemicalComplianceStandard": "OEKO-TEX 100"
        }
    })
}

async fn create(client: &TestClient, body: Value) -> String {
    let response = client.post_json("/api/v1/dpp", body).await;
    assert_eq!(
        response.status(),
        201,
        "{}",
        response.text().await.unwrap_or_default()
    );
    let created: Value = response.json().await.expect("created passport");
    created["id"].as_str().expect("passport id").to_owned()
}

async fn publish_existing(client: &TestClient, id: &str) {
    let response = client
        .post_json(&format!("/api/v1/dpp/{id}/publish"), json!({}))
        .await;
    assert_eq!(
        response.status(),
        200,
        "{}",
        response.text().await.unwrap_or_default()
    );
}

async fn publish(client: &TestClient, body: Value) -> String {
    let id = create(client, body).await;
    publish_existing(client, &id).await;
    id
}

async fn declare_recycled(client: &TestClient, id: &str) -> reqwest::Response {
    client
        .post_json(
            &format!("/api/v1/dpp/{id}/eol"),
            json!({"reason": {"kind": "recycled"}}),
        )
        .await
}

async fn set_life_status_waste(pg: &helpers::PgContainer, id: &str) {
    let changed = dpp_dal::pg::sqlx::query(
        "UPDATE odal.passport \
            SET doc = jsonb_set(doc, '{lifeStatus}', to_jsonb('waste'::text), true) \
          WHERE id = $1::uuid",
    )
    .bind(id)
    .execute(pg.dal.pool())
    .await
    .expect("seed the passport's waste life status");
    assert_eq!(changed.rows_affected(), 1);
}

fn operator(did: &str) -> ResponsibleOperator {
    serde_json::from_value(json!({
        "did": did,
        "name": "Test Operator",
        "role": "distributor",
        "country": "DE"
    }))
    .expect("valid responsible operator")
}

async fn store_waste_handover(pg: &helpers::PgContainer, id: &str, complete: bool) {
    let passport_id = PassportId(Uuid::parse_str(id).expect("passport UUID"));
    let from = operator("did:web:operator.example");
    let to = operator("did:web:recycler.example");
    let mut chain = TransferChain::new(passport_id, from.clone());
    chain
        .initiate_transfer(TransferRecord {
            transfer_id: Uuid::now_v7(),
            passport_id,
            from_operator: from,
            to_operator: to,
            reason: TransferReason::WasteHandover,
            from_signature: Some("test-signature".to_owned()),
            node_acceptance_attestation: None,
            initiated_at: Utc::now(),
            completed_at: None,
            rejected_at: None,
            cancelled_at: None,
            notes: None,
            effective_at: None,
            evidence_refs: None,
        })
        .expect("append waste handover");

    if complete {
        chain
            .complete_pending("test-acceptance-attestation".to_owned())
            .expect("complete waste handover");
    }

    PgTransferRepo::new(pg.dal.clone())
        .save_chain(&chain)
        .await
        .expect("store transfer chain");
}

async fn amend(client: &TestClient, id: &str, name: &str) -> String {
    let response = client
        .post_json(
            &format!("/api/v1/dpp/{id}/amend"),
            json!({"patch": {"productName": name}}),
        )
        .await;
    assert_eq!(response.status(), 201);
    let successor: Value = response.json().await.expect("the successor");
    successor["id"].as_str().expect("an id").to_owned()
}

/// A correction gets a new id and the handover stays with the passport it replaced.
/// The battery was handed over all the same.
#[tokio::test(flavor = "multi_thread")]
async fn a_waste_handover_counts_after_the_passport_was_corrected() {
    let pg = start_postgres().await;
    let vault = start_vault(pg.dal.clone()).await;
    seed_complete_operator(&pg.dal).await;
    let client = TestClient::new(&vault, make_jwt("00000000-0000-0000-0000-000000000003"));

    let handed_over = publish(&client, battery()).await;
    store_waste_handover(&pg, &handed_over, true).await;
    let once = amend(&client, &handed_over, "Corrected").await;
    let twice = amend(&client, &once, "Corrected again").await;
    let response = declare_recycled(&client, &twice).await;
    assert_eq!(
        response.status(),
        200,
        "{}",
        response.text().await.unwrap_or_default()
    );

    // A correction adds no evidence of its own.
    let pending = publish(&client, battery()).await;
    store_waste_handover(&pg, &pending, false).await;
    let corrected = amend(&client, &pending, "Corrected").await;
    assert_eq!(declare_recycled(&client, &corrected).await.status(), 422);

    // Nor does a passport that only says it replaces another one. The first is
    // still current, so what it records has not passed to the second.
    let current = publish(&client, battery()).await;
    store_waste_handover(&pg, &current, true).await;
    let mut claim = battery();
    claim["supersedesId"] = json!(current);
    let claims = publish(&client, claim).await;
    assert_eq!(declare_recycled(&client, &claims).await.status(), 422);

    // Nor when the other one was replaced, by a third. The handover passed to that one.
    let successor = amend(&client, &current, "Corrected").await;
    assert_eq!(declare_recycled(&client, &claims).await.status(), 422);
    assert_eq!(declare_recycled(&client, &successor).await.status(), 200);
}

#[tokio::test(flavor = "multi_thread")]
async fn recycled_eol_requires_waste_evidence_only_for_batteries() {
    let pg = start_postgres().await;
    let vault = start_vault(pg.dal.clone()).await;
    seed_complete_operator(&pg.dal).await;
    let client = TestClient::new(&vault, make_jwt("00000000-0000-0000-0000-000000000003"));

    let without_evidence = publish(&client, battery()).await;
    let response = declare_recycled(&client, &without_evidence).await;
    assert_eq!(
        response.status(),
        422,
        "a battery without waste evidence must be refused"
    );
    let refusal: Value = response.json().await.expect("validation refusal");
    let refusal_text = refusal.to_string();
    assert!(refusal_text.contains("lifeStatus"), "{refusal}");
    assert!(refusal_text.contains("wasteHandover"), "{refusal}");
    let still_published: Value = client
        .get(&format!("/api/v1/dpp/{without_evidence}"))
        .await
        .json()
        .await
        .expect("unchanged passport");
    assert_eq!(still_published["status"], "active");

    let life_status_waste = create(&client, battery()).await;
    set_life_status_waste(&pg, &life_status_waste).await;
    publish_existing(&client, &life_status_waste).await;
    let response = declare_recycled(&client, &life_status_waste).await;
    assert_eq!(response.status(), 200, "lifeStatus waste is sufficient");

    let completed_handover = publish(&client, battery()).await;
    store_waste_handover(&pg, &completed_handover, true).await;
    let response = declare_recycled(&client, &completed_handover).await;
    assert_eq!(
        response.status(),
        200,
        "a completed waste handover is sufficient"
    );

    let pending_handover = publish(&client, battery()).await;
    store_waste_handover(&pg, &pending_handover, false).await;
    let response = declare_recycled(&client, &pending_handover).await;
    assert_eq!(
        response.status(),
        422,
        "a pending waste handover is not sufficient"
    );

    let non_battery = publish(&client, textile()).await;
    let response = declare_recycled(&client, &non_battery).await;
    assert_eq!(
        response.status(),
        200,
        "non-battery product groups are unaffected"
    );
}
