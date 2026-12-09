//! `POST /api/v1/signing-key/rotate` — admin-only rotation of the node's own
//! signing key.
//!
//! Delegates to the node's [`SigningKeyAdmin`] port, which archives the current key
//! and installs a new one in one write to the key store. The old key stays
//! published in the node's DID document, so every passport signed before the
//! rotation still verifies; a passport published afterwards is signed by the new
//! key.
//!
//! This is the node's signing key, not an API key: API keys are `/api-keys`.

use axum::{
    extract::State,
    http::StatusCode,
    response::{IntoResponse, Response},
};
use dpp_common::{event_codes, signing_key_admin::SigningKeyRotationError};
use serde::{Deserialize, Serialize};

use crate::{extract::Json, middleware::scope::RequireAdmin, state::AppState};

use super::error::{api_error, internal_error};

/// Request body of `POST /api/v1/signing-key/rotate`.
#[derive(Debug, Default, Serialize)]
pub struct RotateSigningKeyRequest {
    /// The algorithm of the new key: `EdDSA`, `ES256`, `ES384` or `ES512`. Absent,
    /// the new key has the algorithm of the key it replaces, so a node that never
    /// chose another one stays on Ed25519.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub algorithm: Option<String>,
}

/// The members a body may hold, read only from an object: see the `Deserialize`
/// impl of [`RotateSigningKeyRequest`].
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Members {
    #[serde(default, deserialize_with = "present_string")]
    algorithm: Option<String>,
}

/// The body is an object. Serde's derived reader also takes an array, member by
/// member in order, so `["ES256"]` would rotate to ES256 and `[]` would rotate
/// under the current algorithm: neither is the body the API describes.
impl<'de> Deserialize<'de> for RotateSigningKeyRequest {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct ObjectOnly;
        impl<'de> serde::de::Visitor<'de> for ObjectOnly {
            type Value = Members;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a JSON object")
            }
            fn visit_map<A: serde::de::MapAccess<'de>>(self, map: A) -> Result<Members, A::Error> {
                Members::deserialize(serde::de::value::MapAccessDeserializer::new(map))
            }
        }
        let Members { algorithm } = d.deserialize_map(ObjectOnly)?;
        Ok(Self { algorithm })
    }
}

/// An `algorithm` member that is there is a string. Serde calls this only for a member
/// the body holds, so `null` reaches `String`'s own reader and is refused: read as
/// absent, it would rotate the key, and a body naming `null` did not ask for that.
fn present_string<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<String>, D::Error> {
    String::deserialize(d).map(Some)
}

/// `POST /api/v1/signing-key/rotate` — replace the key the node signs with.
///
/// Returns `200` with the new key's id and algorithm, the id and algorithm of the
/// key it replaced, and whether the key store now holds an EC key (which ends the
/// option of rolling the node back to a build from before dpp-core 0.25.0).
///
/// Keyed (`Idempotency-Key`): a replay would rotate again, and a rotation cannot
/// be undone, since each key it archives stays published.
pub async fn rotate_signing_key_handler(
    State(state): State<AppState>,
    // Before the body extractor, so a caller below `admin` is refused without the
    // body being read.
    RequireAdmin(auth): RequireAdmin,
    Json(body): Json<RotateSigningKeyRequest>,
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
    let requested = body.algorithm;
    let rotated = tokio::task::spawn_blocking(move || admin.rotate(requested.as_deref())).await;
    match rotated {
        Ok(Ok(rotated)) => {
            // The record of the act, as an admin action that leaves no row of its own
            // is recorded: a stable event code and who did it. What it did is also
            // written to the key store, which keeps the replaced key, and to the DID
            // document, which lists both.
            tracing::info!(
                code = event_codes::SIGNING_KEY_ROTATED,
                actor = %auth.user_id,
                api_key_id = ?auth.key_id,
                key_id = %rotated.key_id,
                algorithm = %rotated.algorithm,
                previous_key_id = %rotated.previous_key_id,
                previous_algorithm = %rotated.previous_algorithm,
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
            let error = serde_json::from_value::<RotateSigningKeyRequest>(body.clone())
                .expect_err("an array is not the object the route takes");
            assert!(
                error.to_string().contains("a JSON object"),
                "{body}: {error}"
            );
        }
    }
}
