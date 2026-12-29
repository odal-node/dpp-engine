//! `POST /api/v1/dpp/{dppId}/publish` — sign and publish a draft passport.

use axum::{
    Json,
    extract::{Extension, Path, State},
    http::StatusCode,
    response::IntoResponse,
};

use crate::{middleware::auth::AuthContext, state::AppState};

use super::error::{
    api_error, conflict_error, field_validation_error, internal_error, not_found_error,
    parse_passport_id, require_write,
};

/// `POST /api/v1/dpp/{dppId}/publish` — Ed25519-sign and publish a draft passport.
///
/// Validates product group data, calls the identity service to sign, then atomically
/// writes the JWS, QR URL, and `Published` status. Returns `409` if the passport
/// is not in a publishable state.
pub async fn publish_handler(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Path(dpp_id): Path<String>,
) -> impl IntoResponse {
    if let Some(resp) = require_write(&auth) {
        return resp;
    }
    let passport_id = match parse_passport_id(&dpp_id) {
        Ok(id) => id,
        Err(e) => return e,
    };

    // Gate: the responsible economic operator's identity must be complete before
    // any passport can be published (EU DPP requirement). Enforced here rather
    // than at bootstrap so key-minting and legal onboarding stay decoupled.
    match state
        .operator_service
        .get(dpp_types::STANDALONE_OPERATOR_ID)
        .await
    {
        Ok(op) if !op.is_complete() => {
            let missing = op.missing_fields().join(", ");
            return api_error(
                StatusCode::UNPROCESSABLE_ENTITY,
                "OPERATOR_INCOMPLETE",
                &format!(
                    "Operator identity is incomplete — set the following before \
                     publishing: {missing}. Use `odal operator set` (or PATCH /vault/api/v1/operator)."
                ),
            );
        }
        Ok(_) => {}
        Err(e) => return internal_error(e),
    }

    match state.service.publish(passport_id, &auth).await {
        Ok(p) => (StatusCode::OK, Json(&p)).into_response(),
        Err(dpp_domain::DppError::NotFound(_)) => not_found_error("DPP not found."),
        Err(dpp_domain::DppError::InvalidTransition { .. }) => conflict_error(
            "DPP cannot be published from its current state, or another request changed it \
                 while it was being published. Read it again before retrying.",
        ),
        // Publish-time gates (Annex III completeness, binding compliance
        // violations, product group-data validation) surface as client errors, not 500s.
        Err(dpp_domain::DppError::Validation(msg)) => field_validation_error(&msg),
        Err(e) => internal_error(e),
    }
}
