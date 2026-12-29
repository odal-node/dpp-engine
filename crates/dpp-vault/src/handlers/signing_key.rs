//! `POST /api/v1/signing-key/rotate` — admin-only rotation of the node's own
//! signing key.
//!
//! Delegates to the node's [`SigningKeyAdmin`] port. A routine rotation archives
//! the current key and keeps it published; a compromise rotation revokes it and
//! installs a fresh key atomically, removing the old key from the DID document.
//!
//! This is the node's signing key, not an API key: API keys are `/api-keys`.

use axum::{
    extract::State,
    http::StatusCode,
    response::{IntoResponse, Response},
};
use dpp_common::{
    event_codes, json_body::JsonObject, request_id::carry_blocking,
    signing_key_admin::SigningKeyRotationError,
};
use serde::{Deserialize, Serialize};

use crate::{middleware::scope::RequireAdmin, state::AppState};
use dpp_common::extract::Json;

use super::error::{api_error, internal_error};

/// Request body of `POST /api/v1/signing-key/rotate`.
#[derive(Debug, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RotateSigningKeyRequest {
    /// The algorithm of the new key: `EdDSA`, `ES256`, `ES384` or `ES512`. Absent,
    /// the new key has the algorithm of the key it replaces, so a node that never
    /// chose another one stays on Ed25519.
    #[serde(
        default,
        deserialize_with = "dpp_common::json_body::present",
        skip_serializing_if = "Option::is_none"
    )]
    pub algorithm: Option<String>,
    /// Revoke the replaced key as part of this rotation, for a compromise response.
    #[serde(default)]
    pub compromised: bool,
}

/// `POST /api/v1/signing-key/rotate` — replace the key the node signs with.
///
/// Returns `200` with the new key's id and algorithm, the id and algorithm of the
/// key it replaced, and whether the key store now holds an EC key (which ends the
/// option of rolling the node back to a build from before dpp-core 0.25.0).
///
/// Keyed (`Idempotency-Key`): a replay would rotate again, and neither a routine
/// nor a compromise rotation can be undone.
pub async fn rotate_signing_key_handler(
    State(state): State<AppState>,
    // Before the body extractor, so a caller below `admin` is refused without the
    // body being read.
    RequireAdmin(auth): RequireAdmin,
    Json(JsonObject(body)): Json<JsonObject<RotateSigningKeyRequest>>,
) -> Response {
    let Some(admin) = state.signing_key_admin.clone() else {
        return api_error(
            StatusCode::NOT_IMPLEMENTED,
            "SIGNING_KEY_ROTATION_DISABLED",
            "This deployment holds no signing key of its own to rotate: the standalone vault \
             signs through the identity service, which rotates its own key.",
        );
    };

    // Rotation encrypts and writes the key store: keep it off the async workers.
    if body.compromised && body.algorithm.is_some() {
        return api_error(
            StatusCode::UNPROCESSABLE_ENTITY,
            "COMPROMISE_ROTATION_ALGORITHM_UNSUPPORTED",
            "A compromise rotation keeps the current algorithm; omit `algorithm`.",
        );
    }

    let requested = body.algorithm;
    let compromised = body.compromised;
    let rotated = tokio::task::spawn_blocking(carry_blocking(move || {
        if compromised {
            admin.rotate_compromised()
        } else {
            admin.rotate(requested.as_deref())
        }
    }))
    .await;
    match rotated {
        Ok(Ok(rotated)) => {
            // The structured log records who acted and whether this was a
            // compromise rotation; the key store and DID document hold the resulting
            // key state.
            tracing::info!(
                code = event_codes::SIGNING_KEY_ROTATED,
                actor = %auth.user_id,
                api_key_id = ?auth.key_id,
                key_id = %rotated.key_id,
                algorithm = %rotated.algorithm,
                previous_key_id = %rotated.previous_key_id,
                previous_algorithm = %rotated.previous_algorithm,
                previous_key_revoked = compromised,
                "the node's signing key was rotated"
            );
            (StatusCode::OK, Json(rotated)).into_response()
        }
        Ok(Err(e)) => rotation_error(e),
        Err(e) => internal_error(e),
    }
}

/// Map the port's refusal onto the wire.
fn rotation_error(e: SigningKeyRotationError) -> Response {
    match e {
        SigningKeyRotationError::NotOffered(m) => api_error(
            StatusCode::UNPROCESSABLE_ENTITY,
            "ALGORITHM_NOT_OFFERED",
            &m,
        ),
        // Logged by `internal_error`, which answers without the store's own words.
        SigningKeyRotationError::Failed(m) => internal_error(m),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Not offered is the caller's to change, and says so; a failed write is the
    /// node's, and says nothing of the store's internals.
    #[test]
    fn a_refused_algorithm_is_unprocessable_and_a_failed_write_is_a_server_fault() {
        assert_eq!(
            rotation_error(SigningKeyRotationError::NotOffered("RS256".into())).status(),
            StatusCode::UNPROCESSABLE_ENTITY
        );
        assert_eq!(
            rotation_error(SigningKeyRotationError::Failed("disk full".into())).status(),
            StatusCode::INTERNAL_SERVER_ERROR
        );
    }

    #[test]
    fn a_body_naming_anything_but_an_algorithm_is_not_a_request() {
        let ok: RotateSigningKeyRequest =
            serde_json::from_value(serde_json::json!({})).expect("an empty body is a request");
        assert!(ok.algorithm.is_none());
        assert!(!ok.compromised);
        let named: RotateSigningKeyRequest =
            serde_json::from_value(serde_json::json!({"algorithm": "ES256"})).expect("named");
        assert_eq!(named.algorithm.as_deref(), Some("ES256"));
        assert!(
            serde_json::from_value::<RotateSigningKeyRequest>(
                serde_json::json!({"algorithm": "ES256", "keyId": "root"})
            )
            .is_err(),
            "a member the route does not take is refused, not ignored"
        );
        let compromised: RotateSigningKeyRequest =
            serde_json::from_value(serde_json::json!({"compromised": true}))
                .expect("compromise mode is a request");
        assert!(compromised.compromised);
    }

    /// `{}` keeps the current algorithm; `{"algorithm": null}` is not the same body
    /// and does not rotate under it.
    #[test]
    fn a_null_algorithm_is_refused_and_not_read_as_an_absent_one() {
        let error = serde_json::from_value::<RotateSigningKeyRequest>(
            serde_json::json!({"algorithm": null}),
        )
        .expect_err("null is not an algorithm");
        assert!(error.to_string().contains("null"), "{error}");
    }

    /// The body is an object. An array is not read member by member in order, so
    /// `["ES256"]` does not name an algorithm and `[]` does not keep the current one.
    #[test]
    fn an_array_is_not_a_body_even_one_listing_an_algorithm() {
        for body in [serde_json::json!([]), serde_json::json!(["ES256"])] {
            let error = serde_json::from_value::<JsonObject<RotateSigningKeyRequest>>(body.clone())
                .expect_err("an array is not the object the route takes");
            assert!(
                error.to_string().contains("a JSON object"),
                "{body}: {error}"
            );
        }
    }
}
