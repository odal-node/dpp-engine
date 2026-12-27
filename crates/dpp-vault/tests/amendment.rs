//! Integration test for amending a published passport.
//!
//! The merge gate for the version chain. A published passport is immutable, so
//! correcting one issues a successor and supersedes the predecessor; these
//! assertions are the difference between that and an in-place edit, which is the
//! thing the retention guard exists to refuse.

#![cfg(feature = "integration-tests")]

mod helpers;

use helpers::{
    TestClient, make_jwt, seed_complete_operator, start_postgres, start_vault,
    start_vault_with_signer,
};

/// A battery draft body, parameterised by the one field the amendment changes.
fn draft(product_name: &str) -> serde_json::Value {
    serde_json::json!({
        "productName": product_name,
        "manufacturer": {"name": "Amend Inc", "address": "Test"},
        "materials": [{"name": "Nickel", "weightKg": 0.5}],
        "productGroupData": {
            "productGroup": "battery",
            "productIdentifier": { "scheme": "gs1", "gtin": "09506000134352" },
            "batteryChemistry": "NiMH",
            "batteryType": "portable",
            "nominalVoltageV": 12.0,
            "nominalCapacityAh": 40.0,
            "expectedLifetimeCycles": 1000,
            "co2ePerUnitKg": 20.0
        }
    })
}

#[tokio::test(flavor = "multi_thread")]
async fn amending_a_published_passport_issues_a_successor() {
    let pg = start_postgres().await;
    let vault_url = start_vault(pg.dal.clone()).await;
    seed_complete_operator(&pg.dal).await;
    let token = make_jwt("00000000-0000-0000-0000-000000000003");
    let client = TestClient::new(&vault_url, &token);

    // ── Publish the predecessor ──────────────────────────────────────────
    let resp = client
        .post_json("/api/v1/dpp", draft("Original Battery"))
        .await;
    assert_eq!(resp.status(), 201);
    let created: serde_json::Value = resp.json().await.unwrap();
    let original_id = created["id"].as_str().unwrap().to_owned();

    let resp = client
        .post_json(
            &format!("/api/v1/dpp/{original_id}/publish"),
            serde_json::json!({}),
        )
        .await;
    assert_eq!(resp.status(), 200);
    let published: serde_json::Value = resp.json().await.unwrap();
    let original_signature = published["jwsSignature"].as_str().unwrap().to_owned();
    let original_responsible_operator = published["responsibleOperator"].clone();
    assert_eq!(published["version"], 1, "a first publish is version 1");

    let resp = client
        .patch_json(
            "/api/v1/operator",
            serde_json::json!({
                "legalName": "Amended Operator GmbH",
                "address": "New address, DE"
            }),
        )
        .await;
    assert_eq!(resp.status(), 200, "{}", resp.text().await.unwrap());

    // ── Amend ────────────────────────────────────────────────────────────
    let resp = client
        .post_json(
            &format!("/api/v1/dpp/{original_id}/amend"),
            serde_json::json!({
                "patch": { "productName": "Corrected Battery" },
                "reason": "Product name restated after supplier re-declaration"
            }),
        )
        .await;
    let status = resp.status();
    let body = resp.text().await.unwrap();
    assert_eq!(status, 201, "amend should create a successor: {body}");
    let successor: serde_json::Value = serde_json::from_str(&body).unwrap();
    let successor_id = successor["id"].as_str().unwrap().to_owned();

    // The response is a *different* passport from the one in the path.
    assert_ne!(
        successor_id, original_id,
        "the successor takes a new id — `supersedes_id` is a self-FK onto `id`, \
         so it could not share one"
    );
    assert_eq!(successor["version"], 2, "the successor increments version");
    assert_eq!(
        successor["supersedesId"], original_id,
        "the successor points back at what it replaces"
    );
    assert_eq!(successor["status"], "active");
    assert_eq!(successor["productName"], "Corrected Battery");
    assert_eq!(
        successor["responsibleOperator"]["operator"]["did"],
        original_responsible_operator["operator"]["did"],
        "a successor naming this node still names its DID"
    );
    assert_eq!(
        successor["responsibleOperator"]["operator"]["name"], "Amended Operator GmbH",
        "a successor naming this node refreshes its configured name"
    );
    assert_eq!(
        successor["responsibleOperator"]["operator"]["postalAddress"], "New address, DE",
        "a successor naming this node refreshes its configured address"
    );

    // The successor is separately signed. Sharing the predecessor's signature
    // would produce a passport that fails its own verification.
    let successor_signature = successor["jwsSignature"].as_str().unwrap();
    assert_ne!(
        successor_signature, original_signature,
        "the successor must carry its own signature over its own bytes"
    );

    // The schema version is inherited, not advanced — an amendment corrects
    // content, and the disclosure classes are read from the schema version.
    assert_eq!(
        successor["schemaVersion"], published["schemaVersion"],
        "an amendment must not silently migrate the passport's schema version"
    );

    // ── The predecessor ──────────────────────────────────────────────────
    let resp = client.get(&format!("/api/v1/dpp/{original_id}")).await;
    assert_eq!(
        resp.status(),
        200,
        "a superseded passport stays readable by its own id — superseding \
         withdraws it from being current, never from being readable"
    );
    let predecessor: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(predecessor["status"], "superseded");
    assert_eq!(
        predecessor["jwsSignature"], original_signature,
        "the predecessor keeps the signature it was published with — the \
         retention guard must not have been bypassed"
    );
    assert_eq!(
        predecessor["productName"], "Original Battery",
        "the predecessor's content is unchanged; the correction lives on the successor"
    );
    assert_eq!(predecessor["version"], 1);

    // ── The audit trail records why, and points at the successor ─────────
    let resp = client
        .get(&format!("/api/v1/dpp/{original_id}/history"))
        .await;
    assert_eq!(resp.status(), 200);
    let history: Vec<serde_json::Value> = resp.json().await.unwrap();
    let superseded_entry = history
        .iter()
        .find(|e| e["action"] == "superseded")
        .expect("supersession is recorded in the audit trail");
    assert_eq!(
        superseded_entry["metadata"]["successorId"], successor_id,
        "a reader arriving at the old record can find what replaced it"
    );
    assert_eq!(
        superseded_entry["metadata"]["reason"],
        "Product name restated after supplier re-declaration"
    );

    // ── A superseded passport is terminal ────────────────────────────────
    let resp = client
        .post_json(
            &format!("/api/v1/dpp/{original_id}/amend"),
            serde_json::json!({ "patch": { "productName": "Third Attempt" } }),
        )
        .await;
    assert_eq!(
        resp.status(),
        409,
        "a superseded passport cannot be superseded again — corrections chain \
         from the head, not from an arbitrary link"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn amending_under_another_node_keeps_the_predecessors_responsible_operator_statement() {
    let pg = start_postgres().await;
    let first_node_url = start_vault(pg.dal.clone()).await;
    seed_complete_operator(&pg.dal).await;
    let token = make_jwt("00000000-0000-0000-0000-000000000003");
    let first_node = TestClient::new(&first_node_url, &token);

    let resp = first_node
        .post_json("/api/v1/dpp", draft("Original Battery"))
        .await;
    assert_eq!(resp.status(), 201);
    let created: serde_json::Value = resp.json().await.unwrap();
    let original_id = created["id"].as_str().unwrap().to_owned();

    let resp = first_node
        .post_json(
            &format!("/api/v1/dpp/{original_id}/publish"),
            serde_json::json!({}),
        )
        .await;
    assert_eq!(resp.status(), 200);
    let published: serde_json::Value = resp.json().await.unwrap();
    let original_statement = published["responsibleOperator"].clone();

    let other_identity = helpers::real_signer().await;
    let other_node_url =
        start_vault_with_signer(pg.dal.clone(), other_identity.identity.clone()).await;
    let other_node = TestClient::new(&other_node_url, &token);
    assert_ne!(
        original_statement["operator"]["did"],
        "did:web:signer-test.example.com"
    );

    let resp = other_node
        .patch_json(
            "/api/v1/operator",
            serde_json::json!({
                "legalName": "Successor Node Operator GmbH",
                "address": "Successor node address, NL",
                "country": "NL",
                "contactEmail": "successor@example.test"
            }),
        )
        .await;
    assert_eq!(resp.status(), 200, "{}", resp.text().await.unwrap());

    let resp = other_node
        .post_json(
            &format!("/api/v1/dpp/{original_id}/amend"),
            serde_json::json!({
                "patch": { "productName": "Corrected Battery" },
                "reason": "Responsibility remains with the prior operator"
            }),
        )
        .await;
    assert_eq!(resp.status(), 201, "{}", resp.text().await.unwrap());
    let successor: serde_json::Value = resp.json().await.unwrap();

    assert_eq!(
        successor["responsibleOperator"], original_statement,
        "publishing a successor on another node must keep every field of the \
         predecessor's responsible-operator statement"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_draft_cannot_be_amended() {
    let pg = start_postgres().await;
    let vault_url = start_vault(pg.dal.clone()).await;
    seed_complete_operator(&pg.dal).await;
    let token = make_jwt("00000000-0000-0000-0000-000000000003");
    let client = TestClient::new(&vault_url, &token);

    let resp = client
        .post_json("/api/v1/dpp", draft("Draft Battery"))
        .await;
    assert_eq!(resp.status(), 201);
    let created: serde_json::Value = resp.json().await.unwrap();
    let id = created["id"].as_str().unwrap();

    let resp = client
        .post_json(
            &format!("/api/v1/dpp/{id}/amend"),
            serde_json::json!({ "patch": { "productName": "Nope" } }),
        )
        .await;
    assert_eq!(
        resp.status(),
        409,
        "a draft is edited in place with PUT — issuing a successor to an \
         unpublished record would leave a version chain rooted in nothing"
    );

    // And the draft is untouched by the refusal.
    let resp = client.get(&format!("/api/v1/dpp/{id}")).await;
    let after: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(after["productName"], "Draft Battery");
    assert_eq!(after["status"], "draft");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_refused_amendment_leaves_the_predecessor_live() {
    let pg = start_postgres().await;
    let vault_url = start_vault(pg.dal.clone()).await;
    seed_complete_operator(&pg.dal).await;
    let token = make_jwt("00000000-0000-0000-0000-000000000003");
    let client = TestClient::new(&vault_url, &token);

    let resp = client.post_json("/api/v1/dpp", draft("Live Battery")).await;
    assert_eq!(resp.status(), 201);
    let created: serde_json::Value = resp.json().await.unwrap();
    let id = created["id"].as_str().unwrap().to_owned();

    let resp = client
        .post_json(&format!("/api/v1/dpp/{id}/publish"), serde_json::json!({}))
        .await;
    assert_eq!(resp.status(), 200);

    // A correction the publish gates refuse: a chemistry the product-group
    // schema does not admit.
    let resp = client
        .post_json(
            &format!("/api/v1/dpp/{id}/amend"),
            serde_json::json!({
                "patch": {
                    "productGroupData": {
                        "productGroup": "battery",
                        "productIdentifier": { "scheme": "gs1", "gtin": "09506000134352" },
                        "batteryChemistry": "NiMH",
                        "batteryType": "not-a-battery-type",
                        "nominalVoltageV": 12.0,
                        "nominalCapacityAh": 40.0,
                        "expectedLifetimeCycles": 1000,
                        "co2ePerUnitKg": 20.0
                    }
                }
            }),
        )
        .await;
    assert!(
        resp.status() == 422 || resp.status() == 400,
        "an invalid correction is refused, got {}",
        resp.status()
    );

    // This is the reason the predecessor is superseded last: a refused
    // amendment must leave the product with a live passport, not none.
    let resp = client.get(&format!("/api/v1/dpp/{id}")).await;
    let after: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(
        after["status"], "active",
        "a refused amendment must not have superseded anything"
    );
    assert_eq!(after["productName"], "Live Battery");
}

/// After an amendment, two records carry the product's GTIN. These pin which
/// one its code resolves to — the question the by-GTIN lookup could not answer
/// deterministically until a superseded record was excluded from it.
#[tokio::test(flavor = "multi_thread")]
async fn an_amended_products_code_resolves_to_the_successor() {
    let pg = start_postgres().await;
    let vault_url = start_vault(pg.dal.clone()).await;
    seed_complete_operator(&pg.dal).await;
    let token = make_jwt("00000000-0000-0000-0000-000000000003");
    let client = TestClient::new(&vault_url, &token);

    let successor_id = publish_then_amend(&client, "Public Battery").await;

    let resp = client.get("/public/dpp/by-gtin/09506000134352").await;
    assert_eq!(resp.status(), 200);
    let served: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(
        served["id"], successor_id,
        "the GTIN resolves to the live successor, not to the record it replaced"
    );
    assert_eq!(served["productName"], "Corrected Public Battery");
}

/// The recall signal has to survive an amendment.
///
/// The predecessor keeps the product's GTIN in its `qrCodeUrl` forever, so it
/// matches the same lookup the successor does. While it could answer, an amended
/// product that was later recalled reported `404` — "no such GTIN", the answer
/// for a mistyped label — to the one person holding the recalled product.
#[tokio::test(flavor = "multi_thread")]
async fn an_amended_then_recalled_product_still_signals_the_recall() {
    let pg = start_postgres().await;
    let vault_url = start_vault(pg.dal.clone()).await;
    seed_complete_operator(&pg.dal).await;
    let token = make_jwt("00000000-0000-0000-0000-000000000003");
    let client = TestClient::new(&vault_url, &token);

    let successor_id = publish_then_amend(&client, "Recalled Battery").await;

    let resp = client
        .post_json(
            &format!("/api/v1/dpp/{successor_id}/suspend"),
            serde_json::json!({ "reason": "safety recall" }),
        )
        .await;
    assert_eq!(
        resp.status(),
        200,
        "the successor is the record that is recalled"
    );

    let resp = client.get("/public/dpp/by-gtin/09506000134352").await;
    assert_eq!(
        resp.status(),
        410,
        "the code on the product must report the recall, not report itself unknown"
    );
}

/// An amendment keeps the identifier the product was marked with.
///
/// A passport that attributed no carrier serial prints one derived from its id,
/// and the successor has a new id. Without carrying the serial forward the
/// successor would print a different carrier from the one on the object, so the
/// identifier would change under an amendment even though the old label still
/// resolves. That resolving is by walking forward from the superseded record,
/// so a lookup alone cannot tell the two cases apart; the carrier can.
#[tokio::test(flavor = "multi_thread")]
async fn an_amended_passport_prints_the_carrier_of_the_one_it_replaced() {
    let pg = start_postgres().await;
    let vault_url = start_vault(pg.dal.clone()).await;
    seed_complete_operator(&pg.dal).await;
    let token = make_jwt("00000000-0000-0000-0000-000000000003");
    let client = TestClient::new(&vault_url, &token);

    let resp = client
        .post_json("/api/v1/dpp", draft("Marked Battery"))
        .await;
    assert_eq!(resp.status(), 201);
    let created: serde_json::Value = resp.json().await.unwrap();
    let original_id = created["id"].as_str().unwrap().to_owned();

    let resp = client
        .post_json(
            &format!("/api/v1/dpp/{original_id}/publish"),
            serde_json::json!({}),
        )
        .await;
    assert_eq!(resp.status(), 200);
    let published: serde_json::Value = resp.json().await.unwrap();
    let carrier = published["qrCodeUrl"].as_str().unwrap().to_owned();

    // The default serial is the last twenty hex digits of the canonical id. It is
    // computed here, not asked of the code under test, so that a change to the
    // derivation fails this test rather than moving it along.
    let default_serial = &original_id.replace('-', "")[12..];
    assert!(
        carrier.ends_with(&format!("/21/{default_serial}")),
        "the predecessor prints its derived serial: {carrier}"
    );

    let resp = client
        .post_json(
            &format!("/api/v1/dpp/{original_id}/amend"),
            serde_json::json!({ "patch": { "productName": "Corrected Marked Battery" } }),
        )
        .await;
    assert_eq!(resp.status(), 201);
    let successor: serde_json::Value = resp.json().await.unwrap();

    assert_eq!(
        successor["carrierSerial"], default_serial,
        "the successor states the serial its predecessor printed"
    );
    assert_eq!(
        successor["qrCodeUrl"].as_str(),
        Some(carrier.as_str()),
        "an amended passport prints the same carrier as the one it replaced"
    );

    // And the label on the object reaches the live record.
    let resp = client
        .get(&format!(
            "/public/dpp/by-gtin/09506000134352?serial={default_serial}"
        ))
        .await;
    assert_eq!(resp.status(), 200);
    let served: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(served["id"], successor["id"]);
}

/// The example in the published description, sent as it stands. It is accepted, and
/// it does what the text beside it says: `productGroupData` is replaced as a whole.
#[tokio::test(flavor = "multi_thread")]
async fn the_documented_amendment_example_is_accepted() {
    const SPEC: &str = include_str!("../../../api/openapi.bundled.json");
    let spec: serde_json::Value = serde_json::from_str(SPEC).expect("the bundle is JSON");
    let patch =
        spec["components"]["schemas"]["AmendRequest"]["properties"]["patch"]["example"].clone();
    assert!(patch.is_object(), "the description has no example");

    let pg = start_postgres().await;
    let vault_url = start_vault(pg.dal.clone()).await;
    seed_complete_operator(&pg.dal).await;
    let token = make_jwt("00000000-0000-0000-0000-000000000003");
    let client = TestClient::new(&vault_url, &token);

    let mut body = draft("Model X Battery Pack");
    body["productGroupData"]["ratedEnergyWh"] = serde_json::json!(480.0);
    let resp = client.post_json("/api/v1/dpp", body).await;
    assert_eq!(resp.status(), 201);
    let created: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(created["productGroupData"]["ratedEnergyWh"], 480.0);
    let id = created["id"].as_str().unwrap();
    let resp = client
        .post_json(&format!("/api/v1/dpp/{id}/publish"), serde_json::json!({}))
        .await;
    assert_eq!(resp.status(), 200);

    let resp = client
        .post_json(
            &format!("/api/v1/dpp/{id}/amend"),
            serde_json::json!({ "patch": patch }),
        )
        .await;
    let status = resp.status();
    let text = resp.text().await.unwrap();
    assert_eq!(status, 201, "{text}");
    let successor: serde_json::Value = serde_json::from_str(&text).unwrap();
    assert_eq!(successor["productName"], patch["productName"]);
    assert_eq!(
        successor["productGroupData"]["expectedLifetimeCycles"],
        patch["productGroupData"]["expectedLifetimeCycles"]
    );
    assert!(
        successor["productGroupData"]["ratedEnergyWh"].is_null(),
        "the example leaves it out, and the description says that this removes it: {successor}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn amendment_refuses_battery_status_waste() {
    let pg = start_postgres().await;
    let vault_url = start_vault(pg.dal.clone()).await;
    seed_complete_operator(&pg.dal).await;
    let token = make_jwt("00000000-0000-0000-0000-000000000003");
    let client = TestClient::new(&vault_url, &token);

    let resp = client
        .post_json("/api/v1/dpp", draft("Battery before waste"))
        .await;
    assert_eq!(resp.status(), 201);
    let created: serde_json::Value = resp.json().await.unwrap();
    let original_id = created["id"].as_str().unwrap().to_owned();

    let resp = client
        .post_json(
            &format!("/api/v1/dpp/{original_id}/publish"),
            serde_json::json!({}),
        )
        .await;
    assert_eq!(resp.status(), 200);

    let mut product_group_data = draft("Battery before waste")["productGroupData"].clone();
    product_group_data["batteryStatus"] = serde_json::json!("waste");
    let resp = client
        .post_json(
            &format!("/api/v1/dpp/{original_id}/amend"),
            serde_json::json!({"patch": {"productGroupData": product_group_data}}),
        )
        .await;
    let status = resp.status();
    let message = resp.text().await.unwrap_or_default();
    assert_eq!(
        status, 422,
        "batteryStatus waste must be refused: {message}"
    );
    assert!(
        message.contains("batteryStatus")
            && message.contains("lifeStatus")
            && message.contains("wasteHandover"),
        "{message}"
    );

    let resp = client.get(&format!("/api/v1/dpp/{original_id}")).await;
    assert_eq!(resp.status(), 200);
    let predecessor: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(predecessor["status"], "active");
}

/// Publish a passport and amend it, returning the successor's id.
async fn publish_then_amend(client: &TestClient, product_name: &str) -> String {
    let resp = client.post_json("/api/v1/dpp", draft(product_name)).await;
    assert_eq!(resp.status(), 201);
    let created: serde_json::Value = resp.json().await.unwrap();
    let original_id = created["id"].as_str().unwrap().to_owned();

    let resp = client
        .post_json(
            &format!("/api/v1/dpp/{original_id}/publish"),
            serde_json::json!({}),
        )
        .await;
    assert_eq!(resp.status(), 200);

    let resp = client
        .post_json(
            &format!("/api/v1/dpp/{original_id}/amend"),
            serde_json::json!({ "patch": { "productName": "Corrected Public Battery" } }),
        )
        .await;
    assert_eq!(resp.status(), 201);
    let successor: serde_json::Value = resp.json().await.unwrap();
    successor["id"].as_str().unwrap().to_owned()
}
