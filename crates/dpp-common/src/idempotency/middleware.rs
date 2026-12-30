//! The axum middleware that claims, replays and refuses.

use std::{future::Future, sync::Arc, time::Duration};

use axum::{
    body::{Body, to_bytes},
    extract::{OriginalUri, Request, State},
    http::{HeaderValue, StatusCode, header::CONTENT_TYPE},
    middleware::Next,
    response::{IntoResponse, Response},
};

use super::{
    policy::{RoutePolicy, policy_for},
    store::{
        Claim, ClaimToken, DEFAULT_LEASE, DEFAULT_RETENTION, IdempotencyError, IdempotencyStore,
        RequestKey, Settled, StoredResponse, fingerprint,
    },
};
use crate::http_problem::Problem;

/// The header a client sends to make a write retry-safe.
pub const IDEMPOTENCY_KEY_HEADER: &str = "idempotency-key";

/// Largest request body the middleware will buffer to fingerprint it.
///
/// Above the node's 8 MiB request limit, so it never rejects a request the
/// server would otherwise have accepted.
const MAX_REQUEST_BUFFER: usize = 9 * 1024 * 1024;

/// Largest response body the middleware will buffer for replay.
///
/// A passport response includes the full passport plus up to four compact JWS
/// payloads (full, public and two disclosure views); base64 expansion makes it
/// several times larger than the 8 MiB request limit. The amend publish path
/// checks the final serialized response against this bound before committing.
pub const MAX_IDEMPOTENCY_RESPONSE_BYTES: usize = 64 * 1024 * 1024;

/// Longest `Idempotency-Key` accepted. A key is a client-minted correlation
/// token — a UUID is 36 characters — and the column is the primary key, so an
/// unbounded one is an index-bloat vector.
const MAX_KEY_LEN: usize = 255;

/// Longest the middleware waits on one call to the store.
///
/// The store is a port, and nothing in the port bounds how long a call takes. A
/// database with no free connection, or a network gone quiet, would otherwise
/// hold every keyed request, and anything the request holds, for as long as it
/// stayed silent. The import route's slot is held through the claim, so one
/// stuck store would keep other imports out.
///
/// Well past a single-row upsert, so it fires only when something is wrong, and
/// well inside [`DEFAULT_LEASE`]. A call given up on may still have committed: a
/// claim leaves its key `in_flight` until the lease runs out, so a retry meets
/// `Claim::InFlight` for that long. That is the window a store error already
/// leaves, not a new one.
#[cfg(not(test))]
const STORE_TIMEOUT: Duration = Duration::from_secs(10);
/// Short enough for a test to wait out.
#[cfg(test)]
const STORE_TIMEOUT: Duration = Duration::from_millis(200);

/// Await one call to the store, treating one that does not answer within
/// [`STORE_TIMEOUT`] as the store being unavailable, which every caller below
/// already handles.
async fn bounded<T>(
    call: impl Future<Output = Result<T, IdempotencyError>>,
) -> Result<T, IdempotencyError> {
    tokio::time::timeout(STORE_TIMEOUT, call)
        .await
        .unwrap_or_else(|_| {
            Err(IdempotencyError::Unavailable(format!(
                "no answer within {STORE_TIMEOUT:?}"
            )))
        })
}

/// Resolves the calling principal from a request.
///
/// A closure rather than a trait because the two services that mount keyed
/// routes answer it in genuinely different ways — the vault reads the
/// `AuthContext` its middleware inserted, the integrator (which authenticates
/// inside its handlers) derives a digest of the bearer token — and neither
/// crate can see the other's auth model.
///
/// `None` means the request is unauthenticated, which cannot be keyed: there
/// would be nothing to scope the key to, and an unscoped key is a probe
/// surface.
pub type PrincipalResolver = Arc<dyn Fn(&Request) -> Option<String> + Send + Sync>;

/// Everything the middleware needs, so it can be a plain `from_fn_with_state`
/// on any router that mounts keyed routes.
#[derive(Clone)]
pub struct IdempotencyLayerState {
    /// Where claims and outcomes live.
    pub store: Arc<dyn IdempotencyStore>,
    /// How to name the caller a key is scoped to.
    pub principal: PrincipalResolver,
}

impl std::fmt::Debug for IdempotencyLayerState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IdempotencyLayerState")
            .finish_non_exhaustive()
    }
}

/// The answer for a method a path does not serve: `405` as an RFC 9457 problem
/// document, with the `Allow` header axum adds for the methods the path does
/// serve.
///
/// Mount it with `Router::method_not_allowed_fallback`, straight after the
/// `route_layer` that mounts [`idempotency_middleware`] and before any layer that
/// should still see such a request (authentication does).
///
/// A `route_layer` wraps the router's own `405` as well as the handlers, so
/// without this the middleware reads the key a client sent along with an
/// unserved method, finds no policy for it, and answers `400` "key not accepted
/// here" — the method is the first thing wrong with that request, and RFC 9110
/// §15.5.6 says the answer is `405`. Replacing the fallback lifts only that
/// answer out from under the middleware: a *served* method with no policy is
/// still refused.
pub async fn method_not_allowed() -> Response {
    problem(
        StatusCode::METHOD_NOT_ALLOWED,
        "Method Not Allowed",
        "This path does not serve that method.",
    )
}

/// Enforce idempotency keys on the routes [`policy_for`] names.
///
/// A request with no `Idempotency-Key` passes straight through, keyed route or
/// not: the header is opt-in, and making it mandatory would break every caller
/// for the benefit of the ones that retry.
pub async fn idempotency_middleware(
    State(state): State<IdempotencyLayerState>,
    request: Request,
    next: Next,
) -> Response {
    let Some(raw_key) = request.headers().get(IDEMPOTENCY_KEY_HEADER).cloned() else {
        return next.run(request).await;
    };

    let key_str = match raw_key.to_str() {
        Ok(k) if !k.trim().is_empty() && k.len() <= MAX_KEY_LEN => k.trim().to_owned(),
        _ => {
            return problem(
                StatusCode::BAD_REQUEST,
                "Malformed Idempotency Key",
                &format!(
                    "`Idempotency-Key` must be non-empty printable ASCII of at most \
                     {MAX_KEY_LEN} characters."
                ),
            );
        }
    };

    let template = request
        .extensions()
        .get::<axum::extract::MatchedPath>()
        .map(|m| m.as_str().to_owned())
        .unwrap_or_default();

    // Refused, not ignored. Accepting the header here would tell the caller its
    // retry is protected on a route where nothing is recording it.
    let Some(policy) = policy_for(request.method(), &template) else {
        return problem(
            StatusCode::BAD_REQUEST,
            "Idempotency Key Not Accepted Here",
            &format!(
                "`{} {template}` does not accept an `Idempotency-Key`, so a key would record \
                 nothing and a retry is not protected by one. What a repeat of this request \
                 does is stated for the route in the API description.",
                request.method()
            ),
        );
    };

    let Some(principal) = (state.principal)(&request) else {
        return problem(
            StatusCode::BAD_REQUEST,
            "Idempotency Key Without A Caller",
            "`Idempotency-Key` is scoped to the authenticated caller, and this request has \
             none. Authenticate, or omit the header.",
        );
    };

    let key = RequestKey {
        principal,
        method: request.method().as_str().to_owned(),
        path: template,
        key: key_str,
    };

    // Inside a nested router the request's own URI has lost the prefix, so this
    // reads the one that arrived.
    let target = request
        .extensions()
        .get::<OriginalUri>()
        .map_or_else(|| request.uri(), |original| &original.0)
        .path_and_query()
        .map(|t| t.as_str().to_owned())
        .unwrap_or_default();

    // The body has to be buffered to be digested, and buffering consumes it, so
    // the request is rebuilt around the bytes before the handler ever sees it.
    let (parts, body) = request.into_parts();
    let bytes = match to_bytes(body, MAX_REQUEST_BUFFER).await {
        Ok(b) => b,
        Err(_) => {
            return problem(
                StatusCode::PAYLOAD_TOO_LARGE,
                "Request Too Large To Make Idempotent",
                "The request body exceeds what can be buffered to fingerprint it. Resend \
                 without an `Idempotency-Key`, or send a smaller body.",
            );
        }
    };
    let fp = fingerprint(&target, &bytes);

    let claim = match bounded(
        state
            .store
            .claim(&key, &fp, DEFAULT_LEASE, DEFAULT_RETENTION),
    )
    .await
    {
        Ok(Claim::Replay(stored)) => return replay(&stored),
        Ok(Claim::InFlight) => {
            return problem(
                StatusCode::CONFLICT,
                "Idempotent Request In Flight",
                "An earlier attempt with this `Idempotency-Key` is still running. Retry \
                 shortly; do not change the body.",
            )
            .tap_header("retry-after", "1");
        }
        Ok(Claim::FingerprintMismatch) => {
            // 422 rather than 409: 409 means "the resource is in the wrong
            // state" everywhere else in this API, and this is a statement about
            // the *request*. Matches the IETF idempotency-key draft.
            return problem(
                StatusCode::UNPROCESSABLE_ENTITY,
                "Idempotency Key Reuse",
                "This `Idempotency-Key` was already used for a different request: another path, \
                 another query or another body. A retry must resend byte-identical bytes — \
                 member order and whitespace count, because the fingerprint is over the raw \
                 body. Use a new key for a new request. This refusal does not mean that the \
                 first request failed. A key first used before this node was upgraded can be \
                 refused as well, so if this is a retry, look at what the first request did \
                 before sending it with a new key.",
            );
        }
        Ok(Claim::Claimed(token)) => token,
        Err(e) => {
            // Fail closed. Running the handler anyway would execute the write
            // with no record, which is exactly the outcome the caller asked to
            // be protected from.
            tracing::error!(error = %e, "idempotency store unavailable; refusing the write");
            return problem(
                StatusCode::SERVICE_UNAVAILABLE,
                "Idempotency Store Unavailable",
                "The record that makes this request safe to retry could not be written, so \
                 the request was not run. Retry with the same key.",
            );
        }
    };

    let response = next
        .run(Request::from_parts(parts, Body::from(bytes)))
        .await;

    record_outcome(&state, &key, &claim, policy, response).await
}

/// Store the outcome and hand the response on unchanged.
async fn record_outcome(
    state: &IdempotencyLayerState,
    key: &RequestKey,
    claim: &ClaimToken,
    policy: RoutePolicy,
    response: Response,
) -> Response {
    let status = response.status();

    // A `5xx`, a `429` or a `409` releases the claim rather than recording it: the
    // request failed, was turned away for lack of capacity, or met a state it
    // cannot run in, and did nothing. Sent again unchanged it can succeed, and a
    // recorded one would replay the refusal for a day to a caller that waited as
    // `Retry-After` told it to, or took the step the refusal named. Any other
    // `4xx` is a deterministic rejection of this exact body — replaying it is
    // correct and costs nothing.
    if status.is_server_error()
        || matches!(status, StatusCode::TOO_MANY_REQUESTS | StatusCode::CONFLICT)
    {
        log_settlement(
            bounded(state.store.release(key, claim)).await,
            "could not release an idempotency claim after a 5xx, 429 or 409",
            RELEASE_SUPERSEDED,
        );
        return response;
    }

    let content_type = response
        .headers()
        .get(CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);

    let (parts, body) = response.into_parts();
    let bytes = match to_bytes(body, MAX_IDEMPOTENCY_RESPONSE_BYTES).await {
        Ok(b) => b,
        Err(e) => {
            // The body is consumed and cannot be recovered. Release rather than
            // record — better a re-executed retry than a replayed empty body.
            tracing::warn!(error = %e, "response too large to record for replay; releasing the claim");
            log_settlement(
                bounded(state.store.release(key, claim)).await,
                "could not release an idempotency claim",
                RELEASE_SUPERSEDED,
            );
            return Response::from_parts(parts, Body::empty());
        }
    };

    let stored = StoredResponse {
        status: status.as_u16(),
        // Only a success delivered a secret. A refusal created nothing, and marking it
        // would send the caller looking for a credential that does not exist.
        body: if status.is_success() {
            redact(&bytes, policy)
        } else {
            bytes.to_vec()
        },
        content_type,
    };

    // The residual window this whole design leaves open: the handler has
    // already committed, and if this fails the key expires `in_flight` and a
    // later retry re-executes. Unavoidable without enlisting in the handler's
    // transaction, which the per-operation repository ports do not permit. It
    // is today's behaviour, so it is never a regression — but it is a warning,
    // not a debug line, because it is the one case a duplicate can still occur.
    log_settlement(
        bounded(state.store.complete(key, claim, &stored)).await,
        "the write committed but its idempotency record did not; a retry may duplicate",
        "the claim on this key was no longer held when its outcome was recorded: it was \
         reclaimed after its lease ran out, or its row was purged; the response was not stored",
    );

    Response::from_parts(parts, Body::from(bytes))
}

/// What a release says when the claim it names is no longer the key's.
const RELEASE_SUPERSEDED: &str = "the claim on this key was no longer held when it could be \
     released: it was reclaimed after its lease ran out, or its row was purged; it was left alone";

/// Log what became of an outcome or a release.
///
/// Neither changes the response: the handler has run and answered by now. A
/// `Superseded` answer means the claim is no longer this request's: it ran past
/// its lease and another request reclaimed the key, which the store has kept from
/// being disturbed, or its row was purged. It is a warning because it also means
/// the handler may have run twice, which is the one thing the lease cannot
/// prevent for a request that outlives it.
fn log_settlement(result: Result<Settled, IdempotencyError>, failed: &str, superseded: &str) {
    match result {
        Ok(Settled::Applied) => {}
        Ok(Settled::Superseded) => tracing::warn!("{superseded}"),
        Err(e) => tracing::warn!(error = %e, "{failed}"),
    }
}

/// Remove the members `policy` names from a JSON body, marking that a secret
/// was already delivered.
///
/// A body that is not JSON, or that names none of them, is returned untouched.
fn redact(bytes: &[u8], policy: RoutePolicy) -> Vec<u8> {
    if policy.redact.is_empty() {
        return bytes.to_vec();
    }
    let Ok(mut value) = serde_json::from_slice::<serde_json::Value>(bytes) else {
        // Not JSON, so nothing can be named — but the policy says this route
        // returns a secret, so storing the bytes is not safe. Store nothing
        // recognisable rather than guessing.
        return Vec::new();
    };
    if let Some(obj) = value.as_object_mut() {
        for member in policy.redact {
            obj.remove(*member);
        }
        if policy.secret_already_delivered_marker {
            obj.insert(
                "secretAlreadyDelivered".to_owned(),
                serde_json::Value::Bool(true),
            );
        }
    }
    serde_json::to_vec(&value).unwrap_or_default()
}

/// Rebuild a stored response.
fn replay(stored: &StoredResponse) -> Response {
    let status = StatusCode::from_u16(stored.status).unwrap_or(StatusCode::OK);
    let mut response = (status, stored.body.clone()).into_response();
    if let Some(ct) = stored
        .content_type
        .as_deref()
        .and_then(|v| HeaderValue::from_str(v).ok())
    {
        response.headers_mut().insert(CONTENT_TYPE, ct);
    }
    // So a client can tell a replay from a first execution without diffing
    // anything — it is the difference between "my retry worked" and "my retry
    // created a second one", and the whole point is that it should not have to
    // guess.
    response
        .headers_mut()
        .insert("idempotency-replayed", HeaderValue::from_static("true"));
    response
}

/// An RFC 9457 refusal with its own `type` URI.
///
/// Built from `Problem` directly rather than through a status-derived helper:
/// the `type` is derived from the *title*, so a shared "Unprocessable Entity"
/// title would make every one of these indistinguishable from every other
/// validation failure — which is exactly the thing a client needs to branch on
/// here.
fn problem(status: StatusCode, title: &str, detail: &str) -> Response {
    Problem::new(status, title)
        .with_detail(detail)
        .into_response()
}

/// Small helper so a refusal can carry one extra header without unpacking.
trait TapHeader {
    fn tap_header(self, name: &'static str, value: &'static str) -> Self;
}

impl TapHeader for Response {
    fn tap_header(mut self, name: &'static str, value: &'static str) -> Self {
        self.headers_mut()
            .insert(name, HeaderValue::from_static(value));
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::future;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    fn secret_policy() -> RoutePolicy {
        policy_for(&axum::http::Method::POST, "/vault/api/v1/api-keys").unwrap()
    }

    fn plain_policy() -> RoutePolicy {
        policy_for(&axum::http::Method::POST, "/vault/api/v1/dpp").unwrap()
    }

    #[test]
    fn a_verbatim_route_is_stored_byte_for_byte() {
        let body = br#"{"id":"abc","name":"n"}"#;
        assert_eq!(redact(body, plain_policy()), body.to_vec());
    }

    #[test]
    fn a_secret_is_never_stored_and_its_absence_is_stated() {
        let secret = format!("odal_sk_{}", uuid::Uuid::now_v7().simple());
        let body = serde_json::to_vec(&json!({
            "key": { "id": "k1", "keyPrefix": &secret[..12] },
            "secret": secret,
        }))
        .unwrap();

        let stored = redact(&body, secret_policy());
        let back: serde_json::Value = serde_json::from_slice(&stored).unwrap();

        assert!(
            !String::from_utf8_lossy(&stored).contains(&secret[12..]),
            "the plaintext secret must not reach the store"
        );
        assert_eq!(back["secretAlreadyDelivered"], json!(true));
        // The rest of the resource survives, so the replay still identifies
        // which key was created — that is what makes the orphan actionable.
        assert_eq!(back["key"]["id"], json!("k1"));
    }

    /// A secret-bearing route that answered with something unparseable stores
    /// nothing rather than storing bytes it cannot inspect.
    #[test]
    fn an_unparseable_secret_bearing_body_stores_nothing() {
        let raw = format!("odal_sk_{}", uuid::Uuid::now_v7().simple());
        assert!(redact(raw.as_bytes(), secret_policy()).is_empty());
    }

    #[test]
    fn a_replay_says_so_in_a_header() {
        let stored = StoredResponse {
            status: 201,
            body: b"{}".to_vec(),
            content_type: Some("application/json".into()),
        };
        let response = replay(&stored);
        assert_eq!(response.status(), StatusCode::CREATED);
        assert_eq!(
            response.headers().get("idempotency-replayed").unwrap(),
            "true"
        );
        assert_eq!(
            response.headers().get(CONTENT_TYPE).unwrap(),
            "application/json"
        );
    }

    #[tokio::test]
    async fn a_large_success_response_is_replayed_without_rerunning_the_handler() {
        use axum::{Router, routing::post};
        use std::sync::Mutex;
        use tower::ServiceExt;

        #[derive(Default)]
        struct ReplayStore {
            record: Mutex<Option<(String, Option<StoredResponse>)>>,
        }

        #[async_trait::async_trait]
        impl IdempotencyStore for ReplayStore {
            async fn claim(
                &self,
                _: &RequestKey,
                fingerprint: &str,
                _: Duration,
                _: Duration,
            ) -> Result<Claim, IdempotencyError> {
                let mut record = self.record.lock().unwrap();
                match record.as_ref() {
                    Some((stored_fingerprint, response)) => {
                        if stored_fingerprint != fingerprint {
                            Ok(Claim::FingerprintMismatch)
                        } else if let Some(response) = response {
                            Ok(Claim::Replay(response.clone()))
                        } else {
                            Ok(Claim::InFlight)
                        }
                    }
                    None => {
                        *record = Some((fingerprint.to_owned(), None));
                        Ok(Claim::Claimed(ClaimToken::mint()))
                    }
                }
            }

            async fn complete(
                &self,
                _: &RequestKey,
                _: &ClaimToken,
                response: &StoredResponse,
            ) -> Result<Settled, IdempotencyError> {
                self.record.lock().unwrap().as_mut().unwrap().1 = Some(response.clone());
                Ok(Settled::Applied)
            }

            async fn release(
                &self,
                _: &RequestKey,
                _: &ClaimToken,
            ) -> Result<Settled, IdempotencyError> {
                *self.record.lock().unwrap() = None;
                Ok(Settled::Applied)
            }

            async fn purge_expired(&self) -> Result<u64, IdempotencyError> {
                Ok(0)
            }
        }

        let handler_calls = Arc::new(AtomicUsize::new(0));
        let counted = handler_calls.clone();
        let inner = Router::new()
            .route(
                "/dpp/{dppId}/amend",
                post(move || {
                    let counted = counted.clone();
                    async move {
                        if counted.fetch_add(1, Ordering::SeqCst) == 0 {
                            let mut response =
                                Response::new(Body::from(vec![b'x'; MAX_REQUEST_BUFFER + 1]));
                            *response.status_mut() = StatusCode::CREATED;
                            response.headers_mut().insert(
                                CONTENT_TYPE,
                                HeaderValue::from_static("application/octet-stream"),
                            );
                            response
                        } else {
                            StatusCode::CONFLICT.into_response()
                        }
                    }
                }),
            )
            .route_layer(axum::middleware::from_fn_with_state(
                IdempotencyLayerState {
                    store: Arc::new(ReplayStore::default()),
                    principal: Arc::new(|_| Some("operator".to_owned())),
                },
                idempotency_middleware,
            ));
        let app = Router::new().nest("/vault", Router::new().nest("/api/v1", inner));
        let make_request = || {
            Request::post("/vault/api/v1/dpp/abc/amend")
                .header(IDEMPOTENCY_KEY_HEADER, "amend-retry")
                .body(Body::from("{}"))
                .unwrap()
        };

        let first = app.clone().oneshot(make_request()).await.unwrap();
        assert_eq!(first.status(), StatusCode::CREATED);
        let first_body = to_bytes(first.into_body(), usize::MAX).await.unwrap();
        assert!(first_body.len() > MAX_REQUEST_BUFFER);

        let replayed = app.oneshot(make_request()).await.unwrap();
        assert_eq!(replayed.status(), StatusCode::CREATED);
        assert_eq!(
            replayed
                .headers()
                .get("idempotency-replayed")
                .and_then(|value| value.to_str().ok()),
            Some("true")
        );
        assert_eq!(
            to_bytes(replayed.into_body(), usize::MAX).await.unwrap(),
            first_body
        );
        assert_eq!(handler_calls.load(Ordering::SeqCst), 1);
    }

    /// The assumption the whole policy table rests on, asserted rather than
    /// trusted: inside a `route_layer` on a doubly-nested router, `MatchedPath`
    /// reports the **full** template including both `nest` prefixes.
    ///
    /// If axum ever reported only the innermost segment, every lookup in
    /// [`policy_for`] would miss, every keyed route would silently stop being
    /// keyed, and nothing else in this crate would notice. That is the failure
    /// this test exists to make loud.
    #[tokio::test]
    async fn matched_path_inside_a_nested_route_layer_is_the_full_template() {
        use axum::{Router, body::Body, extract::Request, routing::post};
        use std::sync::{Arc, Mutex};
        use tower::ServiceExt;

        let seen: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
        let captured = seen.clone();

        let inner = Router::new()
            .route("/dpp/{dppId}/evidence", post(|| async { "ok" }))
            .route_layer(axum::middleware::from_fn(
                move |request: Request, next: Next| {
                    let captured = captured.clone();
                    async move {
                        *captured.lock().unwrap() = request
                            .extensions()
                            .get::<axum::extract::MatchedPath>()
                            .map(|m| m.as_str().to_owned());
                        next.run(request).await
                    }
                },
            ));

        // Mirrors the real assembly: the vault nests `/api/v1`, the node nests
        // `/vault` over that.
        let app = Router::new().nest("/vault", Router::new().nest("/api/v1", inner));

        app.oneshot(
            Request::post("/vault/api/v1/dpp/abc/evidence")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

        assert_eq!(
            seen.lock().unwrap().as_deref(),
            Some("/vault/api/v1/dpp/{dppId}/evidence"),
            "the policy table is written in full-path form; if this is the \
             inner template instead, every keyed route has silently stopped \
             being keyed"
        );
    }

    /// Every refusal this middleware raises must be distinguishable by `type`,
    /// which is derived from the title. Two sharing a title would collapse into
    /// one URI and a client could not branch on them.
    #[test]
    fn every_refusal_has_its_own_problem_type() {
        let titles = [
            "Malformed Idempotency Key",
            "Idempotency Key Not Accepted Here",
            "Idempotency Key Without A Caller",
            "Request Too Large To Make Idempotent",
            "Idempotent Request In Flight",
            "Idempotency Key Reuse",
            "Idempotency Store Unavailable",
        ];
        let mut types: Vec<String> = titles
            .iter()
            .map(|t| Problem::new(StatusCode::BAD_REQUEST, *t).problem_type)
            .collect();
        types.sort();
        let before = types.len();
        types.dedup();
        assert_eq!(before, types.len(), "two refusals share a problem type URI");
    }

    /// A store whose chosen calls never return, as a database that has stopped
    /// answering does. The others succeed.
    #[derive(Default)]
    struct StuckStore {
        claim: bool,
        complete: bool,
        release: bool,
    }

    #[async_trait::async_trait]
    impl IdempotencyStore for StuckStore {
        async fn claim(
            &self,
            _: &RequestKey,
            _: &str,
            _: Duration,
            _: Duration,
        ) -> Result<Claim, IdempotencyError> {
            if self.claim {
                future::pending::<()>().await;
            }
            Ok(Claim::Claimed(ClaimToken::mint()))
        }
        async fn complete(
            &self,
            _: &RequestKey,
            _: &ClaimToken,
            _: &StoredResponse,
        ) -> Result<Settled, IdempotencyError> {
            if self.complete {
                future::pending::<()>().await;
            }
            Ok(Settled::Applied)
        }
        async fn release(
            &self,
            _: &RequestKey,
            _: &ClaimToken,
        ) -> Result<Settled, IdempotencyError> {
            if self.release {
                future::pending::<()>().await;
            }
            Ok(Settled::Applied)
        }
        async fn purge_expired(&self) -> Result<u64, IdempotencyError> {
            Ok(0)
        }
    }

    /// A store whose claim is no longer the request's by the time it finishes, as
    /// after a request has outlived its lease and another has reclaimed the key.
    struct SupersededStore;

    #[async_trait::async_trait]
    impl IdempotencyStore for SupersededStore {
        async fn claim(
            &self,
            _: &RequestKey,
            _: &str,
            _: Duration,
            _: Duration,
        ) -> Result<Claim, IdempotencyError> {
            Ok(Claim::Claimed(ClaimToken::mint()))
        }
        async fn complete(
            &self,
            _: &RequestKey,
            _: &ClaimToken,
            _: &StoredResponse,
        ) -> Result<Settled, IdempotencyError> {
            Ok(Settled::Superseded)
        }
        async fn release(
            &self,
            _: &RequestKey,
            _: &ClaimToken,
        ) -> Result<Settled, IdempotencyError> {
            Ok(Settled::Superseded)
        }
        async fn purge_expired(&self) -> Result<u64, IdempotencyError> {
            Ok(0)
        }
    }

    /// The keyed create, answering `status`, behind the middleware over `store`,
    /// and how many times its handler ran.
    fn keyed_app(
        store: impl IdempotencyStore + 'static,
        status: StatusCode,
    ) -> (axum::Router, Arc<AtomicUsize>) {
        use axum::routing::post;
        let ran = Arc::new(AtomicUsize::new(0));
        let counted = ran.clone();
        let inner = axum::Router::new()
            .route(
                "/dpp",
                post(move || {
                    let counted = counted.clone();
                    async move {
                        counted.fetch_add(1, Ordering::SeqCst);
                        status
                    }
                }),
            )
            .route_layer(axum::middleware::from_fn_with_state(
                IdempotencyLayerState {
                    store: Arc::new(store),
                    principal: Arc::new(|_| Some("operator@example.com".to_owned())),
                },
                idempotency_middleware,
            ));
        (
            axum::Router::new().nest("/vault", axum::Router::new().nest("/api/v1", inner)),
            ran,
        )
    }

    /// Send one keyed request, failing the test rather than hanging it if the
    /// middleware never answers.
    async fn send_keyed(app: axum::Router) -> Response {
        use tower::ServiceExt;

        tokio::time::timeout(
            Duration::from_secs(5),
            app.oneshot(
                Request::post("/vault/api/v1/dpp")
                    .header(IDEMPOTENCY_KEY_HEADER, "k-1")
                    .body(Body::from("{}"))
                    .unwrap(),
            ),
        )
        .await
        .expect("the middleware must give up on a store that never answers")
        .unwrap()
    }

    /// 🚨 A claim the store never answers refuses the request, as an unreachable
    /// store does, instead of holding it for as long as the database stays
    /// silent. The request is not run: nothing recorded it.
    #[tokio::test]
    async fn a_claim_the_store_never_answers_is_refused_with_503() {
        let (app, ran) = keyed_app(
            StuckStore {
                claim: true,
                ..Default::default()
            },
            StatusCode::CREATED,
        );

        let response = send_keyed(app).await;

        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(ran.load(Ordering::SeqCst), 0);
    }

    /// 🚨 The handler has already committed by the time its outcome is recorded,
    /// so a store that never takes the record must not hold the caller's
    /// response: the caller would time out and retry a request that succeeded.
    /// The response goes out unchanged, as it does when recording fails.
    #[tokio::test]
    async fn an_outcome_the_store_never_records_does_not_hold_the_response() {
        let (app, ran) = keyed_app(
            StuckStore {
                complete: true,
                ..Default::default()
            },
            StatusCode::CREATED,
        );

        let response = send_keyed(app).await;

        assert_eq!(response.status(), StatusCode::CREATED);
        assert_eq!(ran.load(Ordering::SeqCst), 1);
    }

    /// The same for the release a `5xx`, a `429` or a `409` makes.
    #[tokio::test]
    async fn a_release_the_store_never_answers_does_not_hold_the_response() {
        for status in [
            StatusCode::INTERNAL_SERVER_ERROR,
            StatusCode::TOO_MANY_REQUESTS,
        ] {
            let (app, ran) = keyed_app(
                StuckStore {
                    release: true,
                    ..Default::default()
                },
                status,
            );

            let response = send_keyed(app).await;

            assert_eq!(response.status(), status);
            assert_eq!(ran.load(Ordering::SeqCst), 1);
        }
    }

    /// Counts the `WARN` events emitted while it is a subscriber's only layer.
    struct WarnCounter(Arc<AtomicUsize>);

    impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for WarnCounter {
        fn on_event(
            &self,
            event: &tracing::Event<'_>,
            _: tracing_subscriber::layer::Context<'_, S>,
        ) {
            if *event.metadata().level() == tracing::Level::WARN {
                self.0.fetch_add(1, Ordering::SeqCst);
            }
        }
    }

    /// A request that outlived its lease finds its claim gone when it comes to
    /// record its outcome or release it. The handler has already answered, so the
    /// response goes out as it was: the store's refusal to touch the newer claim
    /// is no reason to change what this caller is told. It is warned about, though,
    /// because it also means the handler may have run twice, and that warning is the
    /// only trace of it.
    #[tokio::test]
    async fn a_superseded_claim_does_not_change_the_response_and_is_warned_about() {
        use tracing::instrument::WithSubscriber;
        use tracing_subscriber::layer::SubscriberExt;

        for status in [
            StatusCode::CREATED,
            StatusCode::UNPROCESSABLE_ENTITY,
            StatusCode::INTERNAL_SERVER_ERROR,
            StatusCode::TOO_MANY_REQUESTS,
        ] {
            let warned = Arc::new(AtomicUsize::new(0));
            let subscriber = tracing_subscriber::registry().with(WarnCounter(warned.clone()));
            let (app, ran) = keyed_app(SupersededStore, status);

            let response = send_keyed(app).with_subscriber(subscriber).await;

            assert_eq!(response.status(), status);
            assert_eq!(ran.load(Ordering::SeqCst), 1);
            assert!(
                warned.load(Ordering::SeqCst) > 0,
                "{status}: a superseded claim must be warned about"
            );
        }
    }
}
