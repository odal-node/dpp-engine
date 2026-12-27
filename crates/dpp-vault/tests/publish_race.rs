//! A publish signs between reading the passport and writing it. What another
//! request does in that time has to survive: a retirement or an end of life is
//! final, and an edit was answered as stored.
//!
//! The signer here holds a signature until the test lets it go, so the two requests
//! overlap every time and not by luck.

#![cfg(feature = "integration-tests")]

mod helpers;

use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};

use async_trait::async_trait;
use base64::Engine;
use dpp_domain::{
    DppError, credential::SignedCredential, passport::PassportId, ports::identity::IdentityPort,
};
use helpers::{
    MockIdentity, TestClient, make_jwt, seed_complete_operator, start_postgres,
    start_vault_with_signer,
};
use serde_json::{Value, json};
use tokio::sync::Semaphore;

/// Holds the next `armed` signatures. Each one that arrives adds to `reached` and
/// waits for one of `go`. `asked` counts every signature, held or not.
struct Gate {
    asked: AtomicUsize,
    armed: AtomicUsize,
    reached: Semaphore,
    go: Semaphore,
}

struct GatedSigner(Arc<Gate>);

#[async_trait]
impl IdentityPort for GatedSigner {
    async fn sign_passport(
        &self,
        id: PassportId,
        payload: &Value,
    ) -> Result<SignedCredential, DppError> {
        self.0.asked.fetch_add(1, Ordering::SeqCst);
        let held = self
            .0
            .armed
            .try_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1));
        if held.is_ok() {
            self.0.reached.add_permits(1);
            self.0.go.acquire().await.expect("open").forget();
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

/// A vault holding one draft, and the signer's gate.
struct Bench {
    _pg: helpers::PgContainer,
    gate: Arc<Gate>,
    client: Arc<TestClient>,
    id: String,
}

impl Bench {
    async fn with_a_draft() -> Self {
        let pg = start_postgres().await;
        let gate = Arc::new(Gate {
            asked: AtomicUsize::new(0),
            armed: AtomicUsize::new(0),
            reached: Semaphore::new(0),
            go: Semaphore::new(0),
        });
        let url =
            start_vault_with_signer(pg.dal.clone(), Arc::new(GatedSigner(gate.clone()))).await;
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
        Self {
            _pg: pg,
            gate,
            client,
            id: created["id"].as_str().expect("an id").to_owned(),
        }
    }

    async fn post(&self, step: &str, body: Value) -> u16 {
        self.client
            .post_json(&format!("/api/v1/dpp/{}/{step}", self.id), body)
            .await
            .status()
            .as_u16()
    }

    fn publish(&self) -> tokio::task::JoinHandle<u16> {
        let client = self.client.clone();
        let path = format!("/api/v1/dpp/{}/publish", self.id);
        tokio::spawn(async move { client.post_json(&path, json!({})).await.status().as_u16() })
    }

    /// A publish that has read the passport and is waiting for its signature.
    async fn publish_until_it_signs(&self) -> tokio::task::JoinHandle<u16> {
        self.gate.armed.fetch_add(1, Ordering::SeqCst);
        let mut publish = self.publish();
        tokio::select! {
            reached = self.gate.reached.acquire() => reached.expect("open").forget(),
            answer = &mut publish => panic!("answered {answer:?} before it signed"),
        }
        publish
    }

    async fn stored(&self) -> Value {
        self.client
            .get(&format!("/api/v1/dpp/{}", self.id))
            .await
            .json()
            .await
            .expect("the stored passport")
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_retirement_during_a_publish_stands() {
    let bench = Bench::with_a_draft().await;
    let publish = bench.publish_until_it_signs().await;
    assert_eq!(bench.post("retire", json!({})).await, 200);
    bench.gate.go.add_permits(1);

    assert_eq!(publish.await.expect("the publish"), 409);
    let stored = bench.stored().await;
    assert_eq!(stored["status"], "retired", "{stored}");
    assert!(stored["jwsSignature"].is_null(), "{stored}");
}

/// The same for a passport that is live again only once the publish has written.
#[tokio::test(flavor = "multi_thread")]
async fn an_end_of_life_during_a_re_publish_stands() {
    let bench = Bench::with_a_draft().await;
    assert_eq!(bench.post("publish", json!({})).await, 200);
    assert_eq!(bench.post("suspend", json!({})).await, 200);

    let publish = bench.publish_until_it_signs().await;
    assert_eq!(
        bench
            .post("eol", json!({ "reason": { "kind": "exported" } }))
            .await,
        200
    );
    bench.gate.go.add_permits(1);

    assert_eq!(publish.await.expect("the publish"), 409);
    assert_eq!(bench.stored().await["status"], "deactivated");
}

/// An edit answered `200` is in the draft, and what a later publish signs is what
/// it stores.
#[tokio::test(flavor = "multi_thread")]
async fn an_edit_during_a_publish_is_kept_and_signed_by_the_next_one() {
    let bench = Bench::with_a_draft().await;
    let publish = bench.publish_until_it_signs().await;
    let edited = bench
        .client
        .put_json(
            &format!("/api/v1/dpp/{}", bench.id),
            json!({
                "productName": "After",
                "componentRefs": [{
                    "uri": "https://other.example.com/dpp/x",
                    "publicJwsHash": "0".repeat(64),
                }],
            }),
        )
        .await;
    assert_eq!(edited.status(), 200);
    bench.gate.go.add_permits(1);

    assert_eq!(publish.await.expect("the publish"), 409);
    let draft = bench.stored().await;
    assert_eq!(draft["status"], "draft", "{draft}");
    assert_eq!(draft["productName"], "After", "{draft}");

    assert_eq!(bench.post("publish", json!({})).await, 200);
    let published = bench.stored().await;
    let signed: Value = published["jwsSignature"]
        .as_str()
        .and_then(|jws| jws.split('.').nth(1))
        .and_then(|payload| {
            base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(payload)
                .ok()
        })
        .and_then(|bytes| serde_json::from_slice(&bytes).ok())
        .expect("a signed payload");
    assert_eq!(signed["productName"], "After");
    assert_eq!(signed["componentRefs"], published["componentRefs"]);
}

/// Two publishes of one draft: one publishes it, the other is told it is late.
#[tokio::test(flavor = "multi_thread")]
async fn the_second_of_two_publishes_answers_409() {
    let alone = {
        let bench = Bench::with_a_draft().await;
        assert_eq!(bench.post("publish", json!({})).await, 200);
        bench.gate.asked.load(Ordering::SeqCst)
    };
    for _ in 0..5 {
        let bench = Bench::with_a_draft().await;
        let first = bench.publish_until_it_signs().await;
        let second = bench.publish();
        // Time for the second to read the draft. It then waits for the first, so the
        // gate cannot tell when it has.
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        bench.gate.go.add_permits(1);

        let mut answers = [
            first.await.expect("the first"),
            second.await.expect("the second"),
        ];
        answers.sort_unstable();
        assert_eq!(answers, [200, 409]);
        assert_eq!(bench.stored().await["status"], "active");
        // Had it read the published passport, it would have been refused before it
        // signed, and the write would not have been put to the test.
        if bench.gate.asked.load(Ordering::SeqCst) > alone {
            return;
        }
    }
    panic!("the second publish never read the draft before the first wrote it");
}
