//! `POST /internal/keys/rotate` — rotate the signing key for an operator.
//!
//! Accessible only behind the mTLS middleware (`CN=odal-vault`).
//!
//! Before rotating a production operator's key, follow the custody procedure
//! in `docs/ops/PRODUCTION-RUNBOOK.md`'s key-rotation section — it covers routine
//! archive-and-install rotation and compromise rotation, and what to verify.

use axum::{extract::State, http::StatusCode, response::IntoResponse};
use dpp_common::{extract::Json, http_problem, json_body::JsonObject};
use dpp_crypto::jws::KeyAlgorithm;
use serde::{Deserialize, Serialize};

use dpp_vc::did_builder;

use crate::key_store;
use crate::state::AppState;

/// Request body for the key rotation endpoint.
#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct InternalRotateKeyRequest {
    /// The operator whose active signing key is to be rotated.
    pub operator_id: String,
    /// The algorithm of the new key. Absent, the new key has the algorithm the key
    /// it replaces has. A routine rotation keeps the replaced key published; a
    /// compromise rotation revokes it and cannot change algorithms.
    #[serde(
        default,
        deserialize_with = "dpp_common::json_body::present",
        skip_serializing_if = "Option::is_none"
    )]
    pub algorithm: Option<KeyAlgorithm>,
    /// Revoke the replaced key as part of this rotation, for a compromise response.
    #[serde(default)]
    pub compromised: bool,
}

/// Response body for the key rotation endpoint.
///
/// A named type rather than a `json!` literal so the OpenAPI contract test can
/// check `components/schemas/identity/InternalRotateKeyResponse` against it. snake_case, like the
/// rest of this internal service-to-service surface.
#[derive(Debug, Serialize)]
pub struct InternalRotateKeyResponse {
    pub operator_id: String,
    /// The new primary verification method: the DID, `#`, and the new key's
    /// thumbprint URI, e.g. `did:web:…#urn:ietf:params:oauth:jwk-thumbprint:sha-256:…`.
    pub new_key_id: String,
    /// SHA-256 fingerprint (hex) of the new public key.
    pub fingerprint: String,
    pub rotated: bool,
    /// The rebuilt DID document, carrying the new primary key and every
    /// non-revoked historical key.
    pub did_document: serde_json::Value,
}

/// Rotate the signing key for an operator.
///
/// Workflow:
///   1. For a routine rotation, archive the current key and install a new one in
///      one write. For a compromise rotation, revoke the current key and install
///      a new one in one write; the new key keeps the current algorithm.
///   2. Rebuild the DID document: the new key is the first `authentication`
///      method; non-revoked historical keys remain under `assertionMethod`.
///   3. Return the new key's method id, its fingerprint and the updated DID
///      document.
pub async fn rotate_key_handler(
    State(state): State<AppState>,
    Json(JsonObject(body)): Json<JsonObject<InternalRotateKeyRequest>>,
) -> impl IntoResponse {
    if !super::sign::is_valid_operator_id(&body.operator_id) {
        return http_problem::unprocessable(
            "operator_id must be 1-64 characters of [A-Za-z0-9._:-]",
        )
        .into_response();
    }

    if body.compromised && body.algorithm.is_some() {
        return http_problem::unprocessable(
            "a compromise rotation keeps the current algorithm; omit algorithm",
        )
        .into_response();
    }

    // Which algorithms may be chosen is this node's to say, not core's: core signs
    // under more than it offers.
    let algorithm = match body.algorithm.map(key_store::offered).transpose() {
        Ok(algorithm) => algorithm,
        Err(e) => return http_problem::unprocessable(e.to_string()).into_response(),
    };

    // Both operations are one key-store write. A compromise rotation revokes
    // the old key before the replacement is made current; a routine rotation
    // archives it without revoking it.
    let rotated = if body.compromised {
        state.store.revoke_and_rotate(&body.operator_id)
    } else {
        match algorithm {
            Some(algorithm) => state.store.rotate_key_to(&body.operator_id, algorithm),
            None => state.store.rotate_key(&body.operator_id),
        }
    };
    let new_key = match rotated {
        Ok(k) => k,
        Err(e) => {
            tracing::error!(operator_id = %body.operator_id, error = %e, "key rotation failed");
            return http_problem::internal_error(e.to_string()).into_response();
        }
    };

    // Rebuild the DID document with the new primary key and non-revoked historical keys.
    let did_document = match did_builder::build_did_document(
        &state.store,
        &state.did_web_base_url,
        &body.operator_id,
    ) {
        Ok(doc) => doc,
        Err(e) => {
            tracing::error!(operator_id = %body.operator_id, error = %e, "failed to build DID document after rotation");
            return http_problem::internal_error(e.to_string()).into_response();
        }
    };

    // The method the document just built names as current: its first
    // `authentication` entry. Read from that document rather than asked of the
    // store a second time, because the rotation has already happened: a failure
    // here would report an error for it, and a caller that retried would rotate
    // again, archiving the key it had just been given.
    let Some(new_key_id) = did_document["authentication"][0]
        .as_str()
        .map(str::to_owned)
    else {
        tracing::error!(operator_id = %body.operator_id, "the rebuilt DID document names no current key");
        return http_problem::internal_error("the rebuilt DID document names no current key")
            .into_response();
    };

    (
        StatusCode::OK,
        Json(InternalRotateKeyResponse {
            new_key_id,
            operator_id: body.operator_id,
            // `KeyEntry` implements `Drop` (zeroizing), so the field is cloned
            // rather than moved out.
            fingerprint: new_key.fingerprint.clone(),
            rotated: true,
            did_document,
        }),
    )
        .into_response()
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use dpp_crypto::jws::{signer, verifier};
    use serde_json::json;

    use super::*;
    use crate::state::AppState;

    /// A throwaway keystore in a directory that is removed when the returned
    /// `TempDir` drops.
    ///
    /// The `TempDir` comes back with it deliberately: it owns the directory the
    /// store writes into, so a helper returning only the `KeyStore` would have
    /// the file vanish underneath it. `tempfile` also creates the directory with
    /// restrictive permissions, which `env::temp_dir()` does not — this holds
    /// Ed25519 private keys, throwaway or not.
    fn temp_store() -> (dpp_crypto::keystore::KeyStore, tempfile::TempDir) {
        let (dir, passphrase) = crate::test_support::temp_keystore_passphrase();
        let store =
            dpp_crypto::keystore::KeyStore::create(dir.path().join("keystore.json"), &passphrase)
                .expect("create store");
        (store, dir)
    }

    #[tokio::test]
    async fn an_operator_id_outside_the_key_name_alphabet_is_refused_and_nothing_is_rotated() {
        let (store, _dir) = temp_store();
        let state = AppState {
            store: Arc::new(store),
            did_web_base_url: "http://localhost".into(),
        };

        let resp = rotate_key_handler(
            State(state.clone()),
            Json(JsonObject(InternalRotateKeyRequest {
                operator_id: "../etc".into(),
                algorithm: None,
                compromised: false,
            })),
        )
        .await
        .into_response();

        assert_eq!(resp.status(), StatusCode::UNPROCESSABLE_ENTITY);
        let problem: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(resp.into_body(), usize::MAX)
                .await
                .expect("response body"),
        )
        .expect("response is JSON");
        assert!(
            problem["detail"]
                .as_str()
                .is_some_and(|d| d.contains("operator_id")),
            "the problem names the field: {problem}"
        );
        // Rotation archives and then generates; a refused id must do neither.
        assert!(
            !state.store.has_key("../etc"),
            "a refused operator id must not provision a key"
        );
    }

    /// Regression (custody runbook §"key rotation"): a JWS signed before a key
    /// rotation must still verify afterwards, via `kid`-based lookup against
    /// the archived key the rotation appends to the DID document's
    /// `assertionMethod` set. Without this, rotating a production operator's
    /// key would silently invalidate every passport signed before the
    /// rotation — this is the fix the runbook flags as needing a green test.
    #[tokio::test]
    async fn signature_signed_before_rotation_still_verifies_after() {
        let (store, _dir) = temp_store();
        store.generate_key("op1").expect("provision initial key");

        let state = AppState {
            store: Arc::new(store),
            did_web_base_url: "http://localhost".into(),
        };

        let payload = json!({"id": "dpp:test:1", "status": "published"});
        let kid_before = state
            .verification_method_url("op1")
            .expect("name the key before rotation");
        let jws_before =
            signer::sign(&state.store, "op1", &payload, &kid_before).expect("sign before rotation");

        let resp = rotate_key_handler(
            State(state.clone()),
            Json(JsonObject(InternalRotateKeyRequest {
                operator_id: "op1".into(),
                algorithm: None,
                compromised: false,
            })),
        )
        .await
        .into_response();
        assert_eq!(resp.status(), StatusCode::OK);
        let rotated: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(resp.into_body(), usize::MAX)
                .await
                .expect("response body"),
        )
        .expect("response is JSON");

        let did_document =
            did_builder::build_did_document(&state.store, &state.did_web_base_url, "op1")
                .expect("build did document after rotation");

        // The pre-rotation key must still resolve by the kid it signed under...
        let archived_key = verifier::resolve_verification_key(&did_document, &jws_before)
            .expect("archived key still resolvable by kid after rotation");
        verifier::verify_jws(&jws_before, &archived_key)
            .expect("JWS signed before rotation must still verify against the archived key");

        // ...and it must genuinely be the archived key, not the new primary —
        // otherwise this test would pass even if archival were broken. The new
        // primary is the key a token signed now resolves to.
        let kid_after = state
            .verification_method_url("op1")
            .expect("name the key after rotation");
        assert_ne!(
            kid_before, kid_after,
            "the new key must be named by its own thumbprint, not the old key's name"
        );
        // The id the rotation reports is read from the document it rebuilt, and
        // must be the name a token signed now carries.
        assert_eq!(
            rotated["new_key_id"], kid_after,
            "the reported new_key_id is the method a token signed now names"
        );
        let jws_after =
            signer::sign(&state.store, "op1", &payload, &kid_after).expect("sign after rotation");
        let new_primary = verifier::resolve_verification_key(&did_document, &jws_after)
            .expect("new primary key present");
        assert_ne!(
            archived_key, new_primary,
            "archived key must differ from the new primary"
        );
    }

    #[tokio::test]
    async fn a_compromise_rotation_revokes_the_previous_key_and_excludes_it_from_the_document() {
        let (state, _dir) = state_with_ed25519_key("op1");
        let payload = json!({"id": "dpp:test:compromised"});
        let old_key_id = state
            .verification_method_url("op1")
            .expect("name the key before compromise rotation");
        let old_jws = signer::sign(&state.store, "op1", &payload, &old_key_id)
            .expect("sign before compromise rotation");

        let refused = rotate_key_handler(
            State(state.clone()),
            Json(JsonObject(InternalRotateKeyRequest {
                operator_id: "op1".into(),
                algorithm: Some(KeyAlgorithm::EcdsaP256),
                compromised: true,
            })),
        )
        .await
        .into_response();
        assert_eq!(refused.status(), StatusCode::UNPROCESSABLE_ENTITY);
        assert_eq!(
            state
                .verification_method_url("op1")
                .expect("the refused request leaves the key alone"),
            old_key_id
        );

        let response = rotate_key_handler(
            State(state.clone()),
            Json(JsonObject(InternalRotateKeyRequest {
                operator_id: "op1".into(),
                algorithm: None,
                compromised: true,
            })),
        )
        .await
        .into_response();
        assert_eq!(response.status(), StatusCode::OK);
        let rotated: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(response.into_body(), usize::MAX)
                .await
                .expect("response body"),
        )
        .expect("response is JSON");
        let document = &rotated["did_document"];
        let methods = document["verificationMethod"].as_array().expect("methods");
        assert_eq!(methods.len(), 1, "the revoked method is not published");
        assert!(
            methods.iter().all(|method| method["id"] != old_key_id),
            "the old key is absent: {document}"
        );
        assert!(
            verifier::resolve_verification_key(document, &old_jws).is_none(),
            "the old proof does not resolve against the current DID document"
        );

        let new_key_id = document["authentication"][0]
            .as_str()
            .expect("current key id");
        assert_eq!(rotated["new_key_id"], new_key_id);
        assert_ne!(new_key_id, old_key_id);
        let new_jws = signer::sign(&state.store, "op1", &payload, new_key_id)
            .expect("the replacement key signs");
        let new_key = verifier::resolve_verification_key(document, &new_jws)
            .expect("the replacement key is published");
        verifier::verify_jws(&new_jws, &new_key).expect("the replacement signature verifies");
    }

    async fn rotate(
        state: &AppState,
        operator: &str,
        algorithm: Option<&str>,
    ) -> (StatusCode, serde_json::Value) {
        let algorithm = algorithm
            .map(|a| serde_json::from_value::<KeyAlgorithm>(json!(a)).expect("a name core reads"));
        let resp = rotate_key_handler(
            State(state.clone()),
            Json(JsonObject(InternalRotateKeyRequest {
                operator_id: operator.into(),
                algorithm,
                compromised: false,
            })),
        )
        .await
        .into_response();
        let status = resp.status();
        let body = serde_json::from_slice(
            &axum::body::to_bytes(resp.into_body(), usize::MAX)
                .await
                .expect("response body"),
        )
        .expect("response is JSON");
        (status, body)
    }

    fn state_with_ed25519_key(operator: &str) -> (AppState, tempfile::TempDir) {
        let (store, dir) = temp_store();
        store.generate_key(operator).expect("provision initial key");
        (
            AppState {
                store: Arc::new(store),
                did_web_base_url: "http://localhost".into(),
            },
            dir,
        )
    }

    /// An operator rotates an Ed25519 key to ES256. The DID document then lists
    /// both keys, each in its own JWK shape, and what the Ed25519 key signed before
    /// the rotation still verifies, as does what the ES256 key signs after it.
    #[tokio::test]
    async fn rotating_to_es256_publishes_both_keys_each_in_its_own_jwk_shape() {
        let (state, _dir) = state_with_ed25519_key("op1");
        let payload = json!({"id": "dpp:test:1"});
        let kid_before = state.verification_method_url("op1").expect("name the key");
        let jws_before = signer::sign(&state.store, "op1", &payload, &kid_before).expect("sign");

        let (status, rotated) = rotate(&state, "op1", Some("ES256")).await;
        assert_eq!(status, StatusCode::OK, "{rotated}");

        let document = &rotated["did_document"];
        let methods = document["verificationMethod"].as_array().expect("methods");
        let jwk_shapes: Vec<(&str, &str)> = methods
            .iter()
            .map(|m| {
                let jwk = &m["publicKeyJwk"];
                (
                    jwk["kty"].as_str().unwrap_or(""),
                    jwk["crv"].as_str().unwrap_or(""),
                )
            })
            .collect();
        assert!(jwk_shapes.contains(&("OKP", "Ed25519")), "{jwk_shapes:?}");
        assert!(jwk_shapes.contains(&("EC", "P-256")), "{jwk_shapes:?}");
        assert_eq!(methods.len(), 2, "the current key and the one it replaced");

        let old_key = verifier::resolve_verification_key(document, &jws_before)
            .expect("the Ed25519 key is still published under its own name");
        verifier::verify_jws(&jws_before, &old_key).expect("signed before the rotation");

        let kid_after = state.verification_method_url("op1").expect("name the key");
        let jws_after = signer::sign(&state.store, "op1", &payload, &kid_after).expect("sign");
        let new_key = verifier::resolve_verification_key(document, &jws_after)
            .expect("the ES256 key resolves by the kid a token signed now names");
        assert_eq!(new_key.algorithm(), KeyAlgorithm::EcdsaP256);
        verifier::verify_jws(&jws_after, &new_key).expect("signed after the rotation");
        assert_eq!(rotated["new_key_id"], kid_after);
    }

    /// Ed25519 stays the default: a rotation that names no algorithm keeps the
    /// current key's algorithm, including any EC algorithm an operator chose.
    #[tokio::test]
    async fn a_rotation_naming_no_algorithm_keeps_the_keys_own() {
        let (state, _dir) = state_with_ed25519_key("op1");
        let (status, _) = rotate(&state, "op1", None).await;
        assert_eq!(status, StatusCode::OK);
        let algorithm = |s: &AppState| {
            s.store
                .public_key("op1")
                .expect("key")
                .public_key()
                .expect("a key")
                .algorithm()
        };
        assert_eq!(algorithm(&state), KeyAlgorithm::Ed25519);

        let (status, _) = rotate(&state, "op1", Some("ES256")).await;
        assert_eq!(status, StatusCode::OK);
        let (status, _) = rotate(&state, "op1", None).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(algorithm(&state), KeyAlgorithm::EcdsaP256);

        let (status, _) = rotate(&state, "op1", Some("EdDSA")).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(algorithm(&state), KeyAlgorithm::Ed25519);
    }

    /// Rotating through P-384 and P-521 leaves every key published and every
    /// signature made under an earlier key verifiable.
    #[tokio::test]
    async fn rotating_through_es384_and_es512_keeps_all_three_signatures_verifiable() {
        let (state, _dir) = state_with_ed25519_key("op1");
        let payload = json!({"id": "dpp:test:1"});
        let ed25519_kid = state.verification_method_url("op1").expect("name the key");
        let ed25519_jws =
            signer::sign(&state.store, "op1", &payload, &ed25519_kid).expect("sign with Ed25519");

        let (status, p384_rotation) = rotate(&state, "op1", Some("ES384")).await;
        assert_eq!(status, StatusCode::OK, "{p384_rotation}");
        let p384_kid = state
            .verification_method_url("op1")
            .expect("name the P-384 key");
        let p384_jws =
            signer::sign(&state.store, "op1", &payload, &p384_kid).expect("sign with P-384");

        let (status, p521_rotation) = rotate(&state, "op1", Some("ES512")).await;
        assert_eq!(status, StatusCode::OK, "{p521_rotation}");
        let document = &p521_rotation["did_document"];
        let methods = document["verificationMethod"].as_array().expect("methods");
        let jwk_shapes: Vec<(&str, &str)> = methods
            .iter()
            .map(|method| {
                let jwk = &method["publicKeyJwk"];
                (
                    jwk["kty"].as_str().unwrap_or(""),
                    jwk["crv"].as_str().unwrap_or(""),
                )
            })
            .collect();
        assert!(jwk_shapes.contains(&("OKP", "Ed25519")), "{jwk_shapes:?}");
        assert!(jwk_shapes.contains(&("EC", "P-384")), "{jwk_shapes:?}");
        assert!(jwk_shapes.contains(&("EC", "P-521")), "{jwk_shapes:?}");
        assert_eq!(methods.len(), 3, "the current key and both it replaced");

        for (jws, expected_algorithm) in [
            (&ed25519_jws, KeyAlgorithm::Ed25519),
            (&p384_jws, KeyAlgorithm::EcdsaP384),
        ] {
            let key = verifier::resolve_verification_key(document, jws)
                .expect("an earlier key stays published under its own name");
            assert_eq!(key.algorithm(), expected_algorithm);
            verifier::verify_jws(jws, &key).expect("the earlier signature still verifies");
        }

        let p521_kid = state
            .verification_method_url("op1")
            .expect("name the P-521 key");
        let p521_jws =
            signer::sign(&state.store, "op1", &payload, &p521_kid).expect("sign with P-521");
        let p521_key = verifier::resolve_verification_key(document, &p521_jws)
            .expect("the new key is published under its own name");
        assert_eq!(p521_key.algorithm(), KeyAlgorithm::EcdsaP521);
        verifier::verify_jws(&p521_jws, &p521_key).expect("the new signature verifies");
        assert_eq!(p521_rotation["new_key_id"], p521_kid);

        assert_eq!(
            p384_rotation["new_key_id"], p384_kid,
            "the P-384 rotation reported the key it installed"
        );
    }

    /// An algorithm core does not know never reaches the handler: the body is not
    /// a request.
    #[test]
    fn an_unknown_algorithm_is_not_a_request() {
        for unknown in ["RS256", "none", "ed25519"] {
            let body = json!({"operator_id": "op1", "algorithm": unknown});
            assert!(
                serde_json::from_value::<InternalRotateKeyRequest>(body).is_err(),
                "{unknown:?} must not deserialise"
            );
        }
    }

    /// Through the route, a body the route cannot read is refused with `422`, as
    /// the problem document the API description promises, and rotates nothing: a
    /// rotation cannot be undone.
    #[tokio::test]
    async fn a_body_the_route_cannot_read_is_refused_and_rotates_nothing() {
        use axum::{
            body::Body,
            http::{Request, StatusCode},
        };
        use tower::ServiceExt;

        let (state, _dir) = state_with_ed25519_key("op1");
        let kid_before = state.verification_method_url("op1").expect("name the key");
        let app = axum::Router::new()
            .route(
                "/internal/keys/rotate",
                axum::routing::post(rotate_key_handler),
            )
            .with_state(state.clone());

        for body in [
            r#"{"operator_id":"op1","algorithm":null}"#,
            r#"{"operator_id":"op1","algoritm":"ES256"}"#,
            r#"["op1","ES256"]"#,
        ] {
            let req = Request::builder()
                .method("POST")
                .uri("/internal/keys/rotate")
                .header("content-type", "application/json")
                .body(Body::from(body))
                .expect("request");
            let resp = app.clone().oneshot(req).await.expect("route answers");
            assert_eq!(resp.status(), StatusCode::UNPROCESSABLE_ENTITY, "{body}");
            let content_type = resp
                .headers()
                .get("content-type")
                .and_then(|value| value.to_str().ok())
                .unwrap_or_default()
                .to_owned();
            assert!(
                content_type.starts_with("application/problem+json"),
                "{body} answered {content_type}"
            );
            let problem: serde_json::Value = serde_json::from_slice(
                &axum::body::to_bytes(resp.into_body(), 64 * 1024)
                    .await
                    .expect("read the answer"),
            )
            .expect("a JSON problem document");
            assert_eq!(problem["status"], 422, "{body} answered {problem}");
            assert_eq!(
                state.verification_method_url("op1").expect("name the key"),
                kid_before,
                "{body} rotated the key"
            );
        }
    }
}
