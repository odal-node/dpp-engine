//! `POST /internal/sign` — JWS signing for passport payloads.
//!
//! Accessible only behind the mTLS middleware (`CN=odal-vault`).

use axum::{extract::State, http::StatusCode, response::IntoResponse};
use base64::Engine;
use dpp_common::{extract::Json, http_problem};
use dpp_crypto::jws::KeyAlgorithm;
use serde::{Deserialize, Serialize};

use crate::key_store;
use crate::state::AppState;

/// Whether `operator_id` is a well-formed identifier safe to key the on-disk
/// key store by: 1–64 characters from `[A-Za-z0-9._:-]`.
///
/// Rejecting anything else bounds key auto-provisioning — a typo, retry, or
/// garbage/oversized value can no longer silently grow the (never-pruned) key
/// store with a brand-new key.
pub(crate) fn is_valid_operator_id(id: &str) -> bool {
    (1..=64).contains(&id.len())
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'-'))
}

/// Request body for the signing endpoint.
#[derive(Debug, Deserialize, Serialize)]
pub struct InternalSignRequest {
    /// Operator id whose key is used for signing. Auto-provisioned on first use.
    pub operator_id: String,
    /// The passport id being signed (informational — recorded in the JWS payload).
    pub passport_id: String,
    /// Base64-encoded canonical JSON of the payload to sign.
    pub payload: String,
    /// The algorithm of the key this request provisions: `EdDSA` (the default),
    /// `ES256`, `ES384` or `ES512`. Read only when the operator has no key and this
    /// request makes one; a key that exists signs as it is, and moving it to another
    /// algorithm is a rotation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub algorithm: Option<String>,
}

/// Response body for the signing endpoint.
///
/// A named type rather than a `json!` literal so the OpenAPI contract test can
/// check `components/schemas/identity/InternalSignResponse` against it.
///
/// Note the field is `jws_signature`, not `jwsSignature`: this internal
/// service-to-service surface is snake_case, unlike the public `/api/v1` one.
/// That is the shape already on the wire and the shape the spec records; it is
/// not changed here, because renaming it would break the vault client for a
/// consistency the internal surface never claimed.
#[derive(Debug, Serialize)]
pub struct InternalSignResponse {
    /// Compact JWS over RFC 8785 canonical bytes.
    pub jws_signature: String,
}

/// `POST /internal/sign` — sign a base64-encoded payload with the operator's key.
///
/// Auto-provisions a signing key for `operator_id` if one does not yet exist.
/// Returns `{ "jws_signature": "<compact JWS>" }` on success.
pub async fn sign_handler(
    State(state): State<AppState>,
    Json(body): Json<InternalSignRequest>,
) -> impl IntoResponse {
    if !is_valid_operator_id(&body.operator_id) {
        return http_problem::unprocessable(
            "operator_id must be 1-64 characters of [A-Za-z0-9._:-]",
        )
        .into_response();
    }
    if body.passport_id.is_empty() || body.payload.is_empty() {
        return http_problem::unprocessable("passport_id and payload are required").into_response();
    }

    // Decode payload from base64
    let payload_bytes = match base64::engine::general_purpose::STANDARD.decode(&body.payload) {
        Ok(b) => b,
        Err(_) => {
            return http_problem::bad_request("payload must be valid base64").into_response();
        }
    };

    let payload_value: serde_json::Value = match serde_json::from_slice(&payload_bytes) {
        Ok(v) => v,
        Err(_) => {
            return http_problem::bad_request("decoded payload is not valid JSON").into_response();
        }
    };

    // Auto-provision key for new operators, under the algorithm the request asks
    // for (Ed25519 when it asks for none). A refused algorithm is refused before
    // anything is made.
    let algorithm = match body
        .algorithm
        .as_deref()
        .map(key_store::offered_by_name)
        .transpose()
    {
        Ok(algorithm) => algorithm.unwrap_or(KeyAlgorithm::Ed25519),
        Err(e) => return http_problem::unprocessable(e.to_string()).into_response(),
    };
    if let Err(e) = key_store::provision(&state.store, &body.operator_id, algorithm) {
        tracing::error!(operator_id = %body.operator_id, error = %e, "failed to generate operator key");
        return http_problem::internal_error("failed to provision signing key").into_response();
    }

    // The `kid` is the absolute DID URL of the key's verification method, which
    // is the identifier the DID document this service serves gives that key.
    // `AppState::sign` names the key and signs with it as one step, and refuses a
    // token whose key was rotated while it was being made.
    match state.sign(&body.operator_id, &payload_value) {
        Ok(jws) => (
            StatusCode::OK,
            Json(InternalSignResponse { jws_signature: jws }),
        )
            .into_response(),
        Err(e) => {
            tracing::error!(operator_id = %body.operator_id, error = %e, "signing failed");
            http_problem::internal_error(e.to_string()).into_response()
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use axum::{Router, body::Body, http::Request, routing::post};
    use base64::Engine as _;
    use serde_json::{Value, json};
    use tower::ServiceExt;

    use super::{KeyAlgorithm, StatusCode, is_valid_operator_id, sign_handler};
    use crate::state::AppState;

    /// A router with only the signing route, over a throwaway keystore.
    ///
    /// The store comes back too, so a test can ask whether a refused request
    /// provisioned a key: the keystore is never pruned, so one that did would be
    /// permanent. The `TempDir` owns the directory the store writes into.
    fn sign_app() -> (
        Router,
        Arc<dpp_crypto::keystore::KeyStore>,
        tempfile::TempDir,
    ) {
        // The passphrase is the directory's own random name: a fresh one per
        // fixture, and not a literal in the source.
        let dir = tempfile::Builder::new()
            .prefix("odal-keystore-")
            .rand_bytes(24)
            .tempdir()
            .expect("temp dir");
        let passphrase = dir
            .path()
            .file_name()
            .expect("a named directory")
            .to_string_lossy()
            .into_owned();
        let store = Arc::new(
            dpp_crypto::keystore::KeyStore::create(dir.path().join("keystore.json"), &passphrase)
                .expect("create store"),
        );
        let state = AppState {
            store: Arc::clone(&store),
            did_web_base_url: "http://localhost".into(),
        };
        let app = Router::new()
            .route("/internal/sign", post(sign_handler))
            .with_state(state);
        (app, store, dir)
    }

    /// Post `body` to the signing route; the status and the RFC 9457 body.
    async fn sign_problem(app: &Router, body: Value) -> (StatusCode, Value) {
        let req = Request::builder()
            .method("POST")
            .uri("/internal/sign")
            .header("content-type", "application/json")
            .body(Body::from(body.to_string()))
            .unwrap();
        let resp = app.clone().oneshot(req).await.unwrap();
        let status = resp.status();
        assert_eq!(
            resp.headers()
                .get("content-type")
                .and_then(|v| v.to_str().ok()),
            Some("application/problem+json"),
            "a refusal is an RFC 9457 problem"
        );
        let bytes = axum::body::to_bytes(resp.into_body(), 10_000)
            .await
            .unwrap();
        (status, serde_json::from_slice(&bytes).unwrap())
    }

    fn payload_b64(value: &Value) -> String {
        base64::engine::general_purpose::STANDARD.encode(value.to_string())
    }

    #[tokio::test]
    async fn an_operator_id_outside_the_key_name_alphabet_is_refused_without_provisioning_a_key() {
        let (app, store, _dir) = sign_app();

        let (status, problem) = sign_problem(
            &app,
            json!({
                "operator_id": "a/b",
                "passport_id": "dpp:1",
                "payload": payload_b64(&json!({"id": "dpp:1"}))
            }),
        )
        .await;

        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
        assert!(
            problem["detail"]
                .as_str()
                .is_some_and(|d| d.contains("operator_id")),
            "the problem names the field: {problem}"
        );
        assert!(
            !store.has_key("a/b"),
            "a refused operator id must not grow the key store"
        );
    }

    #[tokio::test]
    async fn an_empty_passport_id_or_payload_is_refused_as_unprocessable() {
        let (app, store, _dir) = sign_app();
        let payload = payload_b64(&json!({"id": "dpp:1"}));

        for body in [
            json!({"operator_id": "op", "passport_id": "", "payload": payload}),
            json!({"operator_id": "op", "passport_id": "dpp:1", "payload": ""}),
        ] {
            let (status, problem) = sign_problem(&app, body.clone()).await;
            assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
            assert!(
                problem["detail"]
                    .as_str()
                    .is_some_and(|d| d.contains("required")),
                "the problem says what is missing: {problem}"
            );
        }
        assert!(
            !store.has_key("op"),
            "no key for a request that was refused"
        );
    }

    /// A body the extractor cannot read never reaches the handler, and is refused
    /// in the same RFC 9457 shape as the handler's own refusals, not as text.
    #[tokio::test]
    async fn a_body_that_is_not_the_request_is_refused_as_a_problem_document() {
        let (app, _store, _dir) = sign_app();
        let (status, problem) = sign_problem(&app, json!("not an object")).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
        assert_eq!(problem["status"], 422, "{problem}");
    }

    #[tokio::test]
    async fn a_payload_that_is_not_base64_is_a_bad_request_not_a_provisioned_key() {
        let (app, store, _dir) = sign_app();

        let (status, problem) = sign_problem(
            &app,
            json!({"operator_id": "op", "passport_id": "dpp:1", "payload": "!!!not base64!!!"}),
        )
        .await;

        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert!(
            problem["detail"]
                .as_str()
                .is_some_and(|d| d.contains("base64")),
            "the problem names the encoding: {problem}"
        );
        assert!(
            !store.has_key("op"),
            "no key for a request that was refused"
        );
    }

    #[tokio::test]
    async fn a_base64_payload_that_is_not_json_is_a_bad_request_not_a_provisioned_key() {
        let (app, store, _dir) = sign_app();
        let not_json = base64::engine::general_purpose::STANDARD.encode("this is not json");

        let (status, problem) = sign_problem(
            &app,
            json!({"operator_id": "op", "passport_id": "dpp:1", "payload": not_json}),
        )
        .await;

        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert!(
            problem["detail"]
                .as_str()
                .is_some_and(|d| d.contains("JSON")),
            "the problem names the format: {problem}"
        );
        assert!(
            !store.has_key("op"),
            "no key for a request that was refused"
        );
    }

    async fn sign_ok(app: &Router, body: Value) -> (StatusCode, Value) {
        let req = Request::builder()
            .method("POST")
            .uri("/internal/sign")
            .header("content-type", "application/json")
            .body(Body::from(body.to_string()))
            .unwrap();
        let resp = app.clone().oneshot(req).await.unwrap();
        let status = resp.status();
        let bytes = axum::body::to_bytes(resp.into_body(), 100_000)
            .await
            .unwrap();
        (status, serde_json::from_slice(&bytes).unwrap())
    }

    fn algorithm_of(store: &dpp_crypto::keystore::KeyStore, operator: &str) -> KeyAlgorithm {
        store
            .public_key(operator)
            .expect("a key")
            .public_key()
            .expect("a key")
            .algorithm()
    }

    /// A first signing request names ES256 and the key it makes is ES256, and the
    /// token it gets back says so. A second request that names the other algorithm
    /// does not change the key: only a rotation does.
    #[tokio::test]
    async fn a_first_request_can_provision_an_es256_key_and_a_later_one_cannot_change_it() {
        let (app, store, _dir) = sign_app();
        let payload = payload_b64(&json!({"id": "dpp:1"}));

        let (status, body) = sign_ok(
            &app,
            json!({"operator_id": "op", "passport_id": "dpp:1", "payload": payload, "algorithm": "ES256"}),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(algorithm_of(&store, "op"), KeyAlgorithm::EcdsaP256);
        let jws = body["jws_signature"].as_str().expect("a token");
        let header = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(jws.split('.').next().unwrap())
            .unwrap();
        let header: Value = serde_json::from_slice(&header).unwrap();
        assert_eq!(header["alg"], "ES256");

        let (status, body) = sign_ok(
            &app,
            json!({"operator_id": "op", "passport_id": "dpp:1", "payload": payload, "algorithm": "EdDSA"}),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(
            algorithm_of(&store, "op"),
            KeyAlgorithm::EcdsaP256,
            "a key that exists is not replaced by a request that names another algorithm"
        );
    }

    /// A first request can auto-provision either newly offered curve, and the
    /// resulting token names the same algorithm.
    #[tokio::test]
    async fn a_first_request_can_provision_an_es384_or_es512_key() {
        let (app, store, _dir) = sign_app();
        let payload = payload_b64(&json!({"id": "dpp:1"}));

        for (operator, algorithm, expected) in [
            ("p384", "ES384", KeyAlgorithm::EcdsaP384),
            ("p521", "ES512", KeyAlgorithm::EcdsaP521),
        ] {
            let (status, body) = sign_ok(
                &app,
                json!({"operator_id": operator, "passport_id": "dpp:1", "payload": payload, "algorithm": algorithm}),
            )
            .await;
            assert_eq!(status, StatusCode::OK, "{body}");
            assert_eq!(algorithm_of(&store, operator), expected);
            let jws = body["jws_signature"].as_str().expect("a token");
            let header = base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(jws.split('.').next().unwrap())
                .unwrap();
            let header: Value = serde_json::from_slice(&header).unwrap();
            assert_eq!(header["alg"], algorithm);
        }
    }

    /// No algorithm named is Ed25519, which is what every request before this one
    /// got; an algorithm this node does not offer is refused with no key made.
    #[tokio::test]
    async fn ed25519_is_the_default_and_rs256_is_refused_without_a_key() {
        let (app, store, _dir) = sign_app();
        let payload = payload_b64(&json!({"id": "dpp:1"}));

        let (status, problem) = sign_problem(
            &app,
            json!({"operator_id": "refused", "passport_id": "dpp:1", "payload": payload, "algorithm": "RS256"}),
        )
        .await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
        assert!(
            problem["detail"]
                .as_str()
                .is_some_and(|d| d.contains("RS256"))
        );
        assert!(
            !store.has_key("refused"),
            "a refused algorithm makes no key"
        );

        let (status, body) = sign_ok(
            &app,
            json!({"operator_id": "plain", "passport_id": "dpp:1", "payload": payload}),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(algorithm_of(&store, "plain"), KeyAlgorithm::Ed25519);
    }

    #[test]
    fn operator_id_validation_bounds_provisioning() {
        assert!(is_valid_operator_id("self_hosted"));
        assert!(is_valid_operator_id("did:web:acme.example"));
        // Rejected: empty, too long, or unsafe characters.
        assert!(!is_valid_operator_id(""));
        assert!(!is_valid_operator_id(&"x".repeat(65)));
        for bad in ["../etc", "a b", "a/b", "a\nb", "a;b"] {
            assert!(!is_valid_operator_id(bad), "should reject: {bad}");
        }
    }
}
