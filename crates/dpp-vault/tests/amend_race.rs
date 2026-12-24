//! An amendment publishes the successor first and supersedes the old passport last.
//! A suspension in between stops the second step, when the first is already live.
//!
//! The signer here holds the successor's signature until the test lets it go, so the
//! suspension lands between the two every time and not by luck.

#![cfg(feature = "integration-tests")]

mod helpers;

use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use async_trait::async_trait;
use dpp_domain::{
    DppError, credential::SignedCredential, passport::PassportId, ports::identity::IdentityPort,
};
use helpers::{
    MockIdentity, TestClient, make_jwt, seed_complete_operator, start_postgres,
    start_vault_with_signer,
};
use serde_json::{Value, json};
use tokio::sync::Notify;

#[derive(Default)]
struct Gate {
    armed: AtomicBool,
    reached: Notify,
    go: Notify,
}

struct GatedSigner(Arc<Gate>);

#[async_trait]
impl IdentityPort for GatedSigner {
    async fn sign_passport(
        &self,
        id: PassportId,
        payload: &Value,
    ) -> Result<SignedCredential, DppError> {
        if self.0.armed.swap(false, Ordering::SeqCst) {
            self.0.reached.notify_one();
            self.0.go.notified().await;
        }
        MockIdentity.sign_passport(id, payload).await
    }

    async fn verify_signature(&self, jws: &str, payload: &Value) -> Result<bool, DppError> {
        MockIdentity.verify_signature(jws, payload).await
    }

    async fn own_did_document(&self) -> Result<Value, DppError> {
        MockIdentity.own_did_document().await
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn an_amendment_stopped_half_way_names_the_passport_it_published() {
    let pg = start_postgres().await;
    let gate = Arc::new(Gate::default());
    let url = start_vault_with_signer(pg.dal.clone(), Arc::new(GatedSigner(gate.clone()))).await;
    seed_complete_operator(&pg.dal).await;
    let client = Arc::new(TestClient::new(
        &url,
        make_jwt("00000000-0000-0000-0000-000000000003"),
    ));

    let created = client
        .post_json(
            "/api/v1/dpp",
            json!({
                "productName": "Before",
                "manufacturer": { "name": "Inc", "address": "Test" },
                "materials": [{ "name": "Nickel", "weightKg": 0.5 }],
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
            }),
        )
        .await;
    assert_eq!(created.status(), 201);
    let created: Value = created.json().await.expect("a passport");
    let old = created["id"].as_str().expect("an id").to_owned();
    let post = async |step: &str, body: Value| {
        client
            .post_json(&format!("/api/v1/dpp/{old}/{step}"), body)
            .await
    };
    assert_eq!(post("publish", json!({})).await.status(), 200);

    gate.armed.store(true, Ordering::SeqCst);
    let mut amendment = {
        let client = client.clone();
        let path = format!("/api/v1/dpp/{old}/amend");
        tokio::spawn(async move {
            let answer = client
                .post_json(&path, json!({ "patch": { "productName": "After" } }))
                .await;
            let status = answer.status().as_u16();
            (status, answer.json::<Value>().await.expect("a problem"))
        })
    };
    tokio::select! {
        () = gate.reached.notified() => {}
        answer = &mut amendment => panic!("the amendment ended before it signed: {answer:?}"),
        () = tokio::time::sleep(Duration::from_secs(30)) => panic!("the amendment never signed"),
    }
    assert_eq!(post("suspend", json!({})).await.status(), 200);
    gate.go.notify_one();

    let (status, problem) = amendment.await.expect("the amendment");
    assert_eq!(status, 409, "{problem}");
    let detail = problem["detail"].as_str().expect("a detail");

    // The answer names the passport that is live now, and it is the correction.
    let page: Value = client
        .get("/api/v1/dpps?status=active")
        .await
        .json()
        .await
        .expect("a page");
    let live = page["dpps"].as_array().expect("the passports");
    assert_eq!(live.len(), 1, "{page}");
    assert_eq!(live[0]["supersedesId"], json!(old));
    assert_eq!(live[0]["productName"], "After");
    let new = live[0]["id"].as_str().expect("an id");
    assert!(detail.contains(new), "{detail}");
    assert!(detail.contains("not superseded"), "{detail}");

    // And the way to finish that it gives works.
    assert_eq!(post("publish", json!({})).await.status(), 200);
    let finished = post("supersede", json!({ "supersededBy": new })).await;
    assert_eq!(finished.status(), 200);
    let old_now: Value = client
        .get(&format!("/api/v1/dpp/{old}"))
        .await
        .json()
        .await
        .expect("the old passport");
    assert_eq!(old_now["status"], "superseded");
}
