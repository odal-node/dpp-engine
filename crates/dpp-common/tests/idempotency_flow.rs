//! End-to-end behaviour of the idempotency middleware, driven through a real
//! axum router against an in-memory store.
//!
//! The unit tests beside the middleware cover the pieces — redaction, the
//! replay header, the problem-type catalogue. This covers the thing those
//! cannot: that a second request with the same key does not reach the handler,
//! and that the handler's side effect therefore happens once.

use std::{
    collections::HashMap,
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use async_trait::async_trait;
use axum::{
    Router,
    body::Body,
    http::{Request, StatusCode},
    response::IntoResponse,
    routing::{get, post},
};
use dpp_common::idempotency::{
    Claim, ClaimToken, IdempotencyError, IdempotencyLayerState, IdempotencyStore, RequestKey,
    Settled, StoredResponse, idempotency_middleware, method_not_allowed,
};
use tower::ServiceExt;

/// An in-memory stand-in for the Postgres store, implementing the same
/// claim/complete/release contract. Its correctness is not what is under test —
/// the pg suite covers that — it is here so the middleware's decisions can be
/// observed without a container.
#[derive(Default)]
struct MemStore {
    rows: Mutex<HashMap<String, Row>>,
}

struct Row {
    fingerprint: String,
    claim: ClaimToken,
    completed: Option<StoredResponse>,
}

fn id(key: &RequestKey) -> String {
    format!("{}|{}|{}|{}", key.principal, key.method, key.path, key.key)
}

#[async_trait]
impl IdempotencyStore for MemStore {
    async fn claim(
        &self,
        key: &RequestKey,
        fingerprint: &str,
        _: Duration,
        _: Duration,
    ) -> Result<Claim, IdempotencyError> {
        let mut rows = self.rows.lock().unwrap();
        match rows.get(&id(key)) {
            None => {
                let claim = ClaimToken::mint();
                rows.insert(
                    id(key),
                    Row {
                        fingerprint: fingerprint.to_owned(),
                        claim: claim.clone(),
                        completed: None,
                    },
                );
                Ok(Claim::Claimed(claim))
            }
            Some(row) if row.fingerprint != fingerprint => Ok(Claim::FingerprintMismatch),
            Some(row) => match &row.completed {
                Some(stored) => Ok(Claim::Replay(stored.clone())),
                None => Ok(Claim::InFlight),
            },
        }
    }

    async fn complete(
        &self,
        key: &RequestKey,
        claim: &ClaimToken,
        response: &StoredResponse,
    ) -> Result<Settled, IdempotencyError> {
        match self.rows.lock().unwrap().get_mut(&id(key)) {
            Some(row) if row.claim == *claim => {
                row.completed = Some(response.clone());
                Ok(Settled::Applied)
            }
            _ => Ok(Settled::Superseded),
        }
    }

    async fn release(
        &self,
        key: &RequestKey,
        claim: &ClaimToken,
    ) -> Result<Settled, IdempotencyError> {
        let mut rows = self.rows.lock().unwrap();
        if rows.get(&id(key)).is_some_and(|row| row.claim == *claim) {
            rows.remove(&id(key));
            Ok(Settled::Applied)
        } else {
            Ok(Settled::Superseded)
        }
    }

    async fn purge_expired(&self) -> Result<u64, IdempotencyError> {
        Ok(0)
    }
}

/// A store that is simply down, for the fail-closed case.
struct DeadStore;

#[async_trait]
impl IdempotencyStore for DeadStore {
    async fn claim(
        &self,
        _: &RequestKey,
        _: &str,
        _: Duration,
        _: Duration,
    ) -> Result<Claim, IdempotencyError> {
        Err(IdempotencyError::Unavailable("down".into()))
    }
    async fn complete(
        &self,
        _: &RequestKey,
        _: &ClaimToken,
        _: &StoredResponse,
    ) -> Result<Settled, IdempotencyError> {
        Err(IdempotencyError::Unavailable("down".into()))
    }
    async fn release(&self, _: &RequestKey, _: &ClaimToken) -> Result<Settled, IdempotencyError> {
        Err(IdempotencyError::Unavailable("down".into()))
    }
    async fn purge_expired(&self) -> Result<u64, IdempotencyError> {
        Err(IdempotencyError::Unavailable("down".into()))
    }
}

/// Counts handler entries, so "did the second request run?" is a fact and not
/// an inference from the response body.
#[derive(Clone)]
struct Calls(Arc<AtomicUsize>);

/// Build a router mirroring the real assembly: a keyed create and an unkeyed
/// transition, both under the vault's nesting, with the middleware as a
/// `route_layer`.
fn app(store: Arc<dyn IdempotencyStore>, calls: Calls) -> Router {
    let created = calls.clone();
    let published = calls.clone();

    let inner = Router::new()
        .route(
            "/dpp",
            post(move || {
                let created = created.clone();
                async move {
                    let n = created.0.fetch_add(1, Ordering::SeqCst);
                    (
                        StatusCode::CREATED,
                        [("content-type", "application/json")],
                        format!(r#"{{"id":"passport-{n}"}}"#),
                    )
                }
            })
            // A served method that is not keyed, on the path a keyed one shares.
            .merge(get(|| async { StatusCode::OK })),
        )
        .route(
            "/dpp/{dppId}/publish",
            post(move || {
                let published = published.clone();
                async move {
                    published.0.fetch_add(1, Ordering::SeqCst);
                    StatusCode::OK
                }
            }),
        )
        .route_layer(axum::middleware::from_fn_with_state(
            IdempotencyLayerState {
                store,
                principal: Arc::new(|_| Some("operator@example.com".to_owned())),
            },
            idempotency_middleware,
        ))
        .method_not_allowed_fallback(method_not_allowed);

    Router::new().nest("/vault", Router::new().nest("/api/v1", inner))
}

fn create(key: Option<&str>, body: &str) -> Request<Body> {
    let mut b = Request::post("/vault/api/v1/dpp").header("content-type", "application/json");
    if let Some(k) = key {
        b = b.header("idempotency-key", k);
    }
    b.body(Body::from(body.to_owned())).unwrap()
}

async fn body_of(response: axum::response::Response) -> String {
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
        .await
        .unwrap();
    String::from_utf8(bytes.to_vec()).unwrap()
}

/// The whole point: a retried create returns the first outcome and creates
/// nothing new.
#[tokio::test]
async fn a_retry_replays_the_first_outcome_and_the_handler_runs_once() {
    let store = Arc::new(MemStore::default());
    let calls = Calls(Arc::new(AtomicUsize::new(0)));

    let first = app(store.clone(), calls.clone())
        .oneshot(create(Some("k-1"), r#"{"productName":"n"}"#))
        .await
        .unwrap();
    assert_eq!(first.status(), StatusCode::CREATED);
    assert!(first.headers().get("idempotency-replayed").is_none());
    let first_body = body_of(first).await;

    let second = app(store.clone(), calls.clone())
        .oneshot(create(Some("k-1"), r#"{"productName":"n"}"#))
        .await
        .unwrap();
    assert_eq!(second.status(), StatusCode::CREATED);
    assert_eq!(
        second.headers().get("idempotency-replayed").unwrap(),
        "true"
    );
    assert_eq!(body_of(second).await, first_body);

    assert_eq!(
        calls.0.load(Ordering::SeqCst),
        1,
        "the handler must not have run a second time"
    );
}

/// The interesting failure. Same key, different body: neither replaying nor
/// executing is right, so it is refused.
#[tokio::test]
async fn the_same_key_with_a_different_body_is_refused() {
    let store = Arc::new(MemStore::default());
    let calls = Calls(Arc::new(AtomicUsize::new(0)));

    app(store.clone(), calls.clone())
        .oneshot(create(Some("k-1"), r#"{"productName":"a"}"#))
        .await
        .unwrap();

    let clash = app(store.clone(), calls.clone())
        .oneshot(create(Some("k-1"), r#"{"productName":"b"}"#))
        .await
        .unwrap();

    assert_eq!(clash.status(), StatusCode::UNPROCESSABLE_ENTITY);
    let body = body_of(clash).await;
    assert!(
        body.contains("idempotency-key-reuse"),
        "the refusal must carry its own problem type, not the generic 422 one: {body}"
    );
    assert_eq!(
        calls.0.load(Ordering::SeqCst),
        1,
        "a refused request must not have run"
    );
}

/// Same key and same body on another passport is another request. The route
/// template and the body are the same, so the concrete path has to tell them
/// apart: answering with the first passport's outcome would report work that was
/// never done for the second.
#[tokio::test]
async fn the_same_key_on_another_passport_is_refused() {
    let ran: Arc<Mutex<Vec<String>>> = Arc::default();
    let log = ran.clone();
    let inner = Router::new()
        .route(
            "/dpp/{dppId}/evidence",
            post(
                move |axum::extract::Path(id): axum::extract::Path<String>| async move {
                    log.lock().unwrap().push(id.clone());
                    (StatusCode::CREATED, format!("dossier of {id}"))
                },
            ),
        )
        .route_layer(axum::middleware::from_fn_with_state(
            IdempotencyLayerState {
                store: Arc::new(MemStore::default()),
                principal: Arc::new(|_| Some("operator@example.com".to_owned())),
            },
            idempotency_middleware,
        ));
    let app = Router::new().nest("/vault", Router::new().nest("/api/v1", inner));
    let evidence = |id: &str| {
        Request::post(format!("/vault/api/v1/dpp/{id}/evidence"))
            .header("idempotency-key", "k-1")
            .body(Body::empty())
            .unwrap()
    };

    let first = app.clone().oneshot(evidence("a")).await.unwrap();
    assert_eq!(first.status(), StatusCode::CREATED);

    let other = app.clone().oneshot(evidence("b")).await.unwrap();
    assert_eq!(other.status(), StatusCode::UNPROCESSABLE_ENTITY);
    let body = body_of(other).await;
    assert!(body.contains("idempotency-key-reuse"), "{body}");
    assert!(!body.contains("dossier of a"), "{body}");

    let retry = app.clone().oneshot(evidence("a")).await.unwrap();
    assert_eq!(retry.status(), StatusCode::CREATED);
    assert_eq!(body_of(retry).await, "dossier of a");
    assert_eq!(*ran.lock().unwrap(), ["a"]);
}

/// A refusal on a route that returns a secret delivered none, so its replay is the
/// refusal and nothing else. The mark would send the operator looking for a
/// credential that was never created.
#[tokio::test]
async fn a_replayed_refusal_does_not_say_a_secret_was_delivered() {
    let inner = Router::new()
        .route(
            "/webhooks",
            post(|| async {
                dpp_common::http_problem::unprocessable("webhook URL must use https")
            }),
        )
        .route_layer(axum::middleware::from_fn_with_state(
            IdempotencyLayerState {
                store: Arc::new(MemStore::default()),
                principal: Arc::new(|_| Some("operator@example.com".to_owned())),
            },
            idempotency_middleware,
        ));
    let app = Router::new().nest("/vault", Router::new().nest("/api/v1", inner));
    let send = || {
        let request = Request::post("/vault/api/v1/webhooks")
            .header("idempotency-key", "k-1")
            .body(Body::from(r#"{"url":"http://x"}"#))
            .unwrap();
        app.clone().oneshot(request)
    };

    let first = send().await.unwrap();
    assert_eq!(first.status(), StatusCode::UNPROCESSABLE_ENTITY);
    let first = body_of(first).await;

    let replay = send().await.unwrap();
    assert_eq!(replay.status(), StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(replay.headers()["idempotency-replayed"], "true");
    assert_eq!(body_of(replay).await, first);
}

/// Refused, not ignored. Silently accepting the header here would tell a client
/// its retry is protected on a route where nothing records it.
#[tokio::test]
async fn a_key_on_an_unkeyed_route_is_refused() {
    let store = Arc::new(MemStore::default());
    let calls = Calls(Arc::new(AtomicUsize::new(0)));

    let response = app(store, calls.clone())
        .oneshot(
            Request::post("/vault/api/v1/dpp/abc/publish")
                .header("idempotency-key", "k-1")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert_eq!(calls.0.load(Ordering::SeqCst), 0);
}

/// A served method that is not keyed still refuses a key, even where a keyed
/// method shares its path. The refusal is per operation, not per path: `GET` on
/// the path `POST` keys would otherwise run with a key that records nothing.
#[tokio::test]
async fn a_key_on_a_served_unkeyed_method_of_a_keyed_path_is_refused() {
    let store = Arc::new(MemStore::default());
    let calls = Calls(Arc::new(AtomicUsize::new(0)));

    let response = app(store, calls.clone())
        .oneshot(
            Request::get("/vault/api/v1/dpp")
                .header("idempotency-key", "k-1")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert!(body_of(response).await.contains("does not accept"));
}

/// A method the router does not serve for the path is answered `405` by the
/// router, not refused as a key on the wrong route: the method is the first thing
/// wrong with the request, and a `route_layer` never sees it.
#[tokio::test]
async fn a_key_on_a_method_the_router_does_not_serve_is_a_405() {
    for method in ["PUT", "DELETE", "PATCH", "TRACE"] {
        let store = Arc::new(MemStore::default());
        let calls = Calls(Arc::new(AtomicUsize::new(0)));

        let response = app(store, calls.clone())
            .oneshot(
                Request::builder()
                    .method(method)
                    .uri("/vault/api/v1/dpp")
                    .header("idempotency-key", "k-1")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(
            response.status(),
            StatusCode::METHOD_NOT_ALLOWED,
            "{method} is not served for this path"
        );
        let allow = response
            .headers()
            .get("allow")
            .and_then(|value| value.to_str().ok())
            .unwrap_or_default();
        assert!(
            allow.contains("POST") && allow.contains("GET"),
            "the 405 names what the path serves: {allow:?}"
        );
        assert_eq!(
            response
                .headers()
                .get("content-type")
                .and_then(|value| value.to_str().ok()),
            Some("application/problem+json"),
            "{method}: the 405 is a problem document, like every other refusal"
        );
        let problem: serde_json::Value =
            serde_json::from_str(&body_of(response).await).expect("a JSON body");
        assert_eq!(problem["status"], 405, "{method}: {problem}");
        assert_eq!(
            problem["title"], "Method Not Allowed",
            "{method}: {problem}"
        );
        assert_eq!(calls.0.load(Ordering::SeqCst), 0, "{method} ran a handler");
    }
}

/// The refusal is shared by every unkeyed route, and not every one of them
/// converges: a route that takes personal data is unkeyed because a key would
/// store a hash of that data, and a repeat of it stores a second record. So the
/// refusal may not say that repeating an unkeyed request reaches the same state,
/// or send the caller to retry it.
#[tokio::test]
async fn the_refusal_of_a_key_does_not_promise_that_a_retry_is_safe() {
    let store = Arc::new(MemStore::default());
    let calls = Calls(Arc::new(AtomicUsize::new(0)));

    let response = app(store, calls)
        .oneshot(
            Request::post("/vault/api/v1/dpp/abc/publish")
                .header("idempotency-key", "k-1")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);

    let body = body_of(response).await;
    assert!(
        body.contains("does not accept an `Idempotency-Key`"),
        "it still says the key is refused: {body}"
    );
    assert!(
        body.contains("a retry is not protected"),
        "it says what the refusal means for a retry: {body}"
    );
    for promise in [
        "reaches the same state",
        "idempotent by",
        "Retry it directly",
    ] {
        assert!(
            !body.contains(promise),
            "a refusal shared with routes that do not converge cannot say `{promise}`: {body}"
        );
    }
}

/// A key that names nothing, or is longer than the store keeps, is refused before anything
/// is created. The longest one allowed is taken.
#[tokio::test]
async fn a_blank_or_overlong_key_is_refused() {
    let store = Arc::new(MemStore::default());
    let calls = Calls(Arc::new(AtomicUsize::new(0)));

    for key in ["", "   ", &"k".repeat(256)] {
        let response = app(store.clone(), calls.clone())
            .oneshot(create(Some(key), r#"{"productName":"n"}"#))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{key:?}");
    }
    assert_eq!(calls.0.load(Ordering::SeqCst), 0, "nothing may be created");

    let longest = "k".repeat(255);
    let response = app(store, calls)
        .oneshot(create(Some(&longest), r#"{"productName":"n"}"#))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::CREATED);
}

/// The body is held to compare a retry with it, up to 9 MiB.
#[tokio::test]
async fn a_body_of_up_to_9_mib_can_be_sent_under_a_key_and_a_larger_one_is_refused() {
    const LIMIT: usize = 9 * 1024 * 1024;
    let store = Arc::new(MemStore::default());
    let calls = Calls(Arc::new(AtomicUsize::new(0)));

    for (key, size, status) in [
        ("k-1", LIMIT, StatusCode::CREATED),
        ("k-2", LIMIT + 1, StatusCode::PAYLOAD_TOO_LARGE),
    ] {
        let response = app(store.clone(), calls.clone())
            .oneshot(create(Some(key), &"x".repeat(size)))
            .await
            .unwrap();
        assert_eq!(response.status(), status, "{size} bytes");
    }
    assert_eq!(calls.0.load(Ordering::SeqCst), 1);
}

/// The header is opt-in. A caller that sends none is unaffected, on a keyed
/// route as much as anywhere else.
#[tokio::test]
async fn no_key_means_no_change_in_behaviour() {
    let store = Arc::new(MemStore::default());
    let calls = Calls(Arc::new(AtomicUsize::new(0)));

    for _ in 0..2 {
        let response = app(store.clone(), calls.clone())
            .oneshot(create(None, r#"{"productName":"n"}"#))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::CREATED);
        assert!(response.headers().get("idempotency-replayed").is_none());
    }
    assert_eq!(
        calls.0.load(Ordering::SeqCst),
        2,
        "without a key both requests must execute, exactly as before"
    );
}

/// Fail closed. Running the write with no record would produce precisely the
/// outcome the caller asked to be protected from.
#[tokio::test]
async fn an_unavailable_store_refuses_the_write_rather_than_running_it() {
    let calls = Calls(Arc::new(AtomicUsize::new(0)));

    let response = app(Arc::new(DeadStore), calls.clone())
        .oneshot(create(Some("k-1"), r#"{"productName":"n"}"#))
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(
        calls.0.load(Ordering::SeqCst),
        0,
        "the handler must not run when the claim could not be recorded"
    );
}

/// A concurrent duplicate is told to wait rather than allowed to double-execute.
#[tokio::test]
async fn a_claim_still_in_flight_answers_409_with_retry_after() {
    let store = Arc::new(MemStore::default());
    let calls = Calls(Arc::new(AtomicUsize::new(0)));

    // Claim without completing, as a crashed or still-running first attempt
    // would leave it.
    store
        .claim(
            &RequestKey {
                principal: "operator@example.com".into(),
                method: "POST".into(),
                path: "/vault/api/v1/dpp".into(),
                key: "k-1".into(),
            },
            &dpp_common::idempotency::fingerprint("/vault/api/v1/dpp", br#"{"productName":"n"}"#),
            Duration::from_secs(60),
            Duration::from_secs(86_400),
        )
        .await
        .unwrap();

    let response = app(store, calls.clone())
        .oneshot(create(Some("k-1"), r#"{"productName":"n"}"#))
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::CONFLICT);
    assert_eq!(response.headers().get("retry-after").unwrap(), "1");
    assert_eq!(calls.0.load(Ordering::SeqCst), 0);
}

/// The keyed create, turning away its first caller with `refusal`, then accepting
/// the next.
fn refusing_once_app(
    store: Arc<dyn IdempotencyStore>,
    calls: Calls,
    refusal: StatusCode,
) -> Router {
    let inner = Router::new()
        .route(
            "/dpp",
            post(move || {
                let calls = calls.clone();
                async move {
                    if calls.0.fetch_add(1, Ordering::SeqCst) == 0 {
                        refusal.into_response()
                    } else {
                        StatusCode::CREATED.into_response()
                    }
                }
            }),
        )
        .route_layer(axum::middleware::from_fn_with_state(
            IdempotencyLayerState {
                store,
                principal: Arc::new(|_| Some("operator@example.com".to_owned())),
            },
            idempotency_middleware,
        ));

    Router::new().nest("/vault", Router::new().nest("/api/v1", inner))
}

/// 🚨 A `429` says "come back later" and a `409` "not in this state", neither of
/// them "this body is wrong", so neither is recorded: the retry the client makes
/// after `Retry-After`, or after the step the refusal named, has to reach the
/// handler. Recording it would replay the refusal for 24 hours to the one
/// caller that did as it was told.
#[tokio::test]
async fn a_request_refused_with_429_or_409_can_be_retried_under_its_key() {
    for refusal in [StatusCode::TOO_MANY_REQUESTS, StatusCode::CONFLICT] {
        let store = Arc::new(MemStore::default());
        let calls = Calls(Arc::new(AtomicUsize::new(0)));

        let first = refusing_once_app(store.clone(), calls.clone(), refusal)
            .oneshot(create(Some("k-1"), r#"{"productName":"n"}"#))
            .await
            .unwrap();
        assert_eq!(first.status(), refusal);

        let retry = refusing_once_app(store, calls.clone(), refusal)
            .oneshot(create(Some("k-1"), r#"{"productName":"n"}"#))
            .await
            .unwrap();
        assert_eq!(retry.status(), StatusCode::CREATED, "after a {refusal}");
        assert!(retry.headers().get("idempotency-replayed").is_none());
        assert_eq!(calls.0.load(Ordering::SeqCst), 2, "the retry must run");
    }
}

/// The scan-telemetry case, which is the one route in the keyed set that
/// creates nothing.
///
/// Its write is *additive* (`count = count + delta`), so a window re-sent after
/// a lost acknowledgement is added twice — and there is no way to subtract a
/// count nobody knows was double-added. This drives the exact sequence the
/// resolver produces: send, lose the response, re-send the identical batch
/// under the same key.
#[tokio::test]
async fn a_resent_additive_batch_is_counted_once() {
    let store = Arc::new(MemStore::default());
    let total = Arc::new(AtomicUsize::new(0));

    let app = |total: Arc<AtomicUsize>| {
        let store: Arc<dyn IdempotencyStore> = store.clone();
        let inner = Router::new()
            .route(
                "/scan-batch",
                post(move || {
                    let total = total.clone();
                    async move {
                        // What `record_batch` does: add the delta.
                        total.fetch_add(7, Ordering::SeqCst);
                        StatusCode::NO_CONTENT
                    }
                }),
            )
            .route_layer(axum::middleware::from_fn_with_state(
                IdempotencyLayerState {
                    store,
                    // The constant the mTLS gate guarantees.
                    principal: Arc::new(|_| Some("mtls:odal-resolver".to_owned())),
                },
                idempotency_middleware,
            ));
        Router::new().nest("/vault", Router::new().nest("/internal", inner))
    };

    let batch = r#"{"scans":[{"dppId":"abc","day":"2026-09-04","variant":"json","count":7}],"qrRenders":[]}"#;
    let send = |t: Arc<AtomicUsize>| {
        app(t).oneshot(
            Request::post("/vault/internal/scan-batch")
                .header("content-type", "application/json")
                .header("idempotency-key", "batch-1")
                .body(Body::from(batch))
                .unwrap(),
        )
    };

    let first = send(total.clone()).await.unwrap();
    assert_eq!(first.status(), StatusCode::NO_CONTENT);

    // The resolver never saw that response, so it sends the same batch again.
    let second = send(total.clone()).await.unwrap();
    assert_eq!(second.status(), StatusCode::NO_CONTENT);
    assert_eq!(
        second.headers().get("idempotency-replayed").unwrap(),
        "true"
    );

    assert_eq!(
        total.load(Ordering::SeqCst),
        7,
        "the window must be counted once; folding it back and re-sending is \
         what used to inflate an operator's resolution counts"
    );
}

/// Keys are scoped to the caller, so one principal's key can neither collide
/// with nor reveal another's.
#[tokio::test]
async fn a_key_is_scoped_to_its_principal() {
    let store = Arc::new(MemStore::default());
    let calls = Calls(Arc::new(AtomicUsize::new(0)));

    let one = |principal: &'static str| {
        let store: Arc<dyn IdempotencyStore> = store.clone();
        let calls = calls.clone();
        let inner = Router::new()
            .route(
                "/dpp",
                post(move || {
                    let calls = calls.clone();
                    async move {
                        calls.0.fetch_add(1, Ordering::SeqCst);
                        (StatusCode::CREATED, "{}")
                    }
                }),
            )
            .route_layer(axum::middleware::from_fn_with_state(
                IdempotencyLayerState {
                    store,
                    principal: Arc::new(move |_| Some(principal.to_owned())),
                },
                idempotency_middleware,
            ));
        Router::new().nest("/vault", Router::new().nest("/api/v1", inner))
    };

    for principal in ["alice", "bob"] {
        let response = one(principal)
            .oneshot(create(Some("same-key"), "{}"))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::CREATED);
        assert!(
            response.headers().get("idempotency-replayed").is_none(),
            "{principal} must not have been served another caller's stored response"
        );
    }
    assert_eq!(calls.0.load(Ordering::SeqCst), 2);
}
