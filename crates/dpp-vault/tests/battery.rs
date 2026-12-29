//! Integration tests for battery product group DPP lifecycle.

#![cfg(feature = "integration-tests")]
mod helpers;

use dpp_dal::pg::PgDal;
use helpers::{TestClient, make_jwt, seed_complete_operator, start_postgres, start_vault};
use serde_json::{Value, json};

/// The complete industrial battery of the demo, placed on the market once it owes a
/// passport. The file is what an operator is shown, so it is what is published here.
fn complete_battery() -> Value {
    serde_json::from_str(include_str!(
        "../../../ops/demo/samples/battery-post-cutoff.json"
    ))
    .expect("the demo battery is JSON")
}

async fn create(client: &TestClient, body: &Value) -> String {
    let resp = client.post_json("/api/v1/dpp", body.clone()).await;
    let status = resp.status();
    let made: Value = resp.json().await.expect("an answer in JSON");
    assert_eq!(status, 201, "{made}");
    made["id"].as_str().expect("an id").to_owned()
}

/// Write to a stored passport what an older release would have stored there.
async fn store(dal: &PgDal, id: &str, change: impl FnOnce(&mut Value)) {
    let mut doc: Value =
        dpp_dal::pg::sqlx::query_scalar("SELECT doc FROM odal.passport WHERE id = $1::uuid")
            .bind(id)
            .fetch_one(dal.pool())
            .await
            .expect("the stored passport");
    change(&mut doc);
    dpp_dal::pg::sqlx::query("UPDATE odal.passport SET doc = $2 WHERE id = $1::uuid")
        .bind(id)
        .bind(doc)
        .execute(dal.pool())
        .await
        .expect("store it as it was");
}

#[tokio::test(flavor = "multi_thread")]
async fn test_battery_create_publish_resolve() {
    let pg = start_postgres().await;
    let vault_url = start_vault(pg.dal.clone()).await;
    seed_complete_operator(&pg.dal).await;
    let token = make_jwt("00000000-0000-0000-0000-000000000001");
    let client = TestClient::new(&vault_url, &token);

    // 1. POST /api/v1/dpp
    let resp = client.post_json("/api/v1/dpp", complete_battery()).await;
    assert_eq!(resp.status(), 201, "Failed to create battery passport");

    let passport: Value = resp.json().await.expect("parse response");
    let id = passport["id"]
        .as_str()
        .expect("id missing from create response");

    // 2. GET /api/v1/dpp/{id} — assert draft status
    let resp = client.get(&format!("/api/v1/dpp/{id}")).await;
    assert_eq!(resp.status(), 200);

    let draft: Value = resp.json().await.unwrap();
    assert_eq!(draft["status"], "draft");

    // 3. POST /api/v1/dpp/{id}/publish — assert 200
    let resp = client
        .post_json(&format!("/api/v1/dpp/{id}/publish"), json!({}))
        .await;
    assert_eq!(resp.status(), 200, "Failed to publish passport");

    let published: Value = resp.json().await.unwrap();
    assert_eq!(published["status"], "active");
    assert!(
        published["jwsSignature"].is_string(),
        "jws_signature should be set"
    );

    // 4. GET via public endpoint /public/dpp/{id} — assert GTIN matches
    let resp = client.get(&format!("/public/dpp/{id}")).await;
    assert_eq!(resp.status(), 200);

    let public: Value = resp.json().await.unwrap();
    assert_eq!(
        public["productGroupData"]["productIdentifier"]["gtin"], "09506000134352",
        "GTIN mismatch"
    );
}

/// A first publish is refused when the battery omits content its category makes
/// mandatory, and the refusal names every missing field at once.
///
/// The gate lives in `dpp-domain` and is reachable only through
/// `Passport::transition_to` — it is private, so a consumer cannot call it
/// directly and cannot decline to call it while still transitioning. This test
/// exists because the engine previously did decline it, by setting `status`,
/// `published_at` and `retention_locked` by hand and never transitioning at all.
#[tokio::test(flavor = "multi_thread")]
async fn an_incomplete_industrial_battery_cannot_be_published() {
    let pg = start_postgres().await;
    let vault_url = start_vault(pg.dal.clone()).await;
    seed_complete_operator(&pg.dal).await;
    let token = make_jwt("00000000-0000-0000-0000-0000000ba11e");
    let client = TestClient::new(&vault_url, &token);

    // Valid against the schema — the six required fields are all present — and
    // still missing most of what the Battery Regulation requires of an
    // industrial battery. Schema validity and regulatory completeness are
    // different questions, which is the whole reason for a separate gate.
    let resp = client
        .post_json(
            "/api/v1/dpp",
            json!({
                "productName": "Incomplete Industrial Cell",
                "manufacturer": {"name": "Example Batteries GmbH", "address": "Berlin, DE"},
                "materials": [{"name": "Lithium", "weightKg": 0.8}],
                "productGroupData": {
                    "productGroup": "battery",
                    "productIdentifier": { "scheme": "gs1", "gtin": "09506000134352" },
                    "batteryType": "industrial",
                    "batteryChemistry": "NMC",
                    "nominalVoltageV": 48.0,
                    "nominalCapacityAh": 100.0,
                    "co2ePerUnitKg": 45.2
                }
            }),
        )
        .await;
    assert_eq!(resp.status(), 201, "create is not the gate — publish is");
    let id = resp.json::<Value>().await.unwrap()["id"]
        .as_str()
        .expect("created passport has an id")
        .to_owned();

    let resp = client
        .post_json(&format!("/api/v1/dpp/{id}/publish"), json!({}))
        .await;
    assert_eq!(
        resp.status(),
        422,
        "an industrial battery missing mandatory content must not publish"
    );
    let body = resp.text().await.unwrap_or_default();
    assert!(
        body.contains("mandatory") && body.contains("industrial"),
        "the refusal must say what is wrong and for which category: {body}"
    );
    // Reported together, not one per attempt: an operator fixing these one at a
    // time would need a publish round-trip per field. The missing placing date is
    // among them, since the due diligence row cannot be answered without it.
    for field in [
        "batteryModelId",
        "manufacturingPlace",
        "detailedComposition",
        "wasteBatteryManagement/separateCollectionPoints",
        "placedOnMarketDate",
    ] {
        assert!(
            body.contains(field),
            "every missing field is named at once; `{field}` is absent from: {body}"
        );
    }

    // A refused first publish must leave nothing behind. `retention_locked` is
    // permanent, so setting it on a failed attempt would make the passport
    // unrepairable — it could never be edited into the state that would let it
    // publish.
    let resp = client.get(&format!("/api/v1/dpp/{id}")).await;
    let after: Value = resp.json().await.unwrap();
    assert_eq!(after["status"], "draft", "a refused publish leaves a draft");
    assert!(
        after["publishedAt"].is_null(),
        "a refused publish must not stamp publishedAt"
    );
    assert!(
        after["retentionLocked"] == Value::Bool(false) || after["retentionLocked"].is_null(),
        "a refused publish must not retention-lock the passport: {after}"
    );
}

/// A portable battery publishes without the industrial content set, because the
/// Commission's guidance covers electric-vehicle, LMT and industrial batteries
/// only. Core declines to invent a requirement its source does not state, and
/// this pins that the engine inherits the same scope rather than over-applying
/// the gate to every battery.
#[tokio::test(flavor = "multi_thread")]
async fn a_portable_battery_is_outside_the_mandatory_content_scope() {
    let pg = start_postgres().await;
    let vault_url = start_vault(pg.dal.clone()).await;
    seed_complete_operator(&pg.dal).await;
    let token = make_jwt("00000000-0000-0000-0000-0000000ba11f");
    let client = TestClient::new(&vault_url, &token);

    let resp = client
        .post_json(
            "/api/v1/dpp",
            json!({
                "productName": "Portable Cell",
                "manufacturer": {"name": "Example Batteries GmbH", "address": "Berlin, DE"},
                "materials": [{"name": "Lithium", "weightKg": 0.02}],
                "productGroupData": {
                    "productGroup": "battery",
                    "productIdentifier": { "scheme": "gs1", "gtin": "09506000134352" },
                    "batteryType": "portable",
                    "batteryChemistry": "LFP",
                    "nominalVoltageV": 3.7,
                    "nominalCapacityAh": 2.5,
                    "co2ePerUnitKg": 1.8
                }
            }),
        )
        .await;
    assert_eq!(resp.status(), 201);
    let id = resp.json::<Value>().await.unwrap()["id"]
        .as_str()
        .expect("created passport has an id")
        .to_owned();

    let resp = client
        .post_json(&format!("/api/v1/dpp/{id}/publish"), json!({}))
        .await;
    assert_eq!(
        resp.status(),
        200,
        "portable is ungated — a real hole in the source, not in this engine: {}",
        resp.text().await.unwrap_or_default()
    );
}

/// A battery begun before an upgrade is finished after it. The content its passport owes has
/// keys only the current schema has, and the draft still says it was written for an older one.
#[tokio::test(flavor = "multi_thread")]
async fn a_draft_from_before_an_upgrade_is_completed_and_published() {
    let pg = start_postgres().await;
    let vault_url = start_vault(pg.dal.clone()).await;
    seed_complete_operator(&pg.dal).await;
    let client = TestClient::new(&vault_url, make_jwt("00000000-0000-0000-0000-0000000ba120"));

    let complete = complete_battery();
    let mut begun = complete.clone();
    begun["productGroupData"] = json!({
        "productGroup": "battery",
        "productIdentifier": complete["productGroupData"]["productIdentifier"],
        "batteryType": "industrial",
        "batteryChemistry": "LFP",
        "nominalVoltageV": 48.0,
        "nominalCapacityAh": 100.0,
    });
    let id = create(&client, &begun).await;
    store(&pg.dal, &id, |doc| doc["schemaVersion"] = "2.10.0".into()).await;

    let patch = json!({ "productGroupData": complete["productGroupData"] });
    let resp = client.put_json(&format!("/api/v1/dpp/{id}"), patch).await;
    assert_eq!(resp.status(), 200, "{}", resp.text().await.unwrap());

    let declared: String =
        dpp_dal::pg::sqlx::query_scalar(
            "SELECT schema_version FROM odal.passport WHERE id = $1::uuid AND doc->>'schemaVersion' = schema_version",
        )
        .bind(&id)
        .fetch_one(pg.dal.pool())
        .await
        .expect("the document and the column agree");
    let catalog = dpp_domain::ProductGroupCatalog::new();
    let current = catalog.current_schema_version("battery").unwrap();
    assert_eq!(declared, current, "the draft says what it was completed as");

    let resp = client
        .post_json(&format!("/api/v1/dpp/{id}/publish"), json!({}))
        .await;
    let status = resp.status();
    let published: Value = resp.json().await.expect("an answer in JSON");
    assert_eq!(status, 200, "{published}");
    assert_eq!(published["schemaVersion"], current);
}

/// A draft whose data fits the version it declares keeps it. The version also decides who may
/// read a field, so it does not move without a reason.
#[tokio::test(flavor = "multi_thread")]
async fn a_draft_that_fits_its_older_schema_version_keeps_it() {
    let pg = start_postgres().await;
    let vault_url = start_vault(pg.dal.clone()).await;
    seed_complete_operator(&pg.dal).await;
    let client = TestClient::new(&vault_url, make_jwt("00000000-0000-0000-0000-0000000ba121"));

    let mut portable = complete_battery();
    portable["productGroupData"] = json!({
        "productGroup": "battery",
        "productIdentifier": { "scheme": "gs1", "gtin": "09506000134352" },
        "batteryType": "portable",
        "batteryChemistry": "LFP",
        "nominalVoltageV": 3.7,
        "nominalCapacityAh": 2.5,
    });
    let id = create(&client, &portable).await;
    store(&pg.dal, &id, |doc| doc["schemaVersion"] = "2.10.0".into()).await;

    let resp = client
        .post_json(&format!("/api/v1/dpp/{id}/publish"), json!({}))
        .await;
    let status = resp.status();
    let published: Value = resp.json().await.expect("an answer in JSON");
    assert_eq!(status, 200, "{published}");
    assert_eq!(published["schemaVersion"], "2.10.0");
}
