//! Facility (ESPR Annex III) and operator-identifier (ESPR Art. 13) management
//! endpoints. Admin-scoped: these are operator-config mutations.

use axum::{
    extract::{Extension, Path, State},
    http::StatusCode,
    response::{IntoResponse, Response},
};
use uuid::Uuid;

use dpp_domain::error::DppError;
use dpp_types::STANDALONE_OPERATOR_ID;
use dpp_types::operator::OperatorConfig;
use dpp_types::registry_identity::{CreateFacilityRequest, CreateOperatorIdentifierRequest};

use crate::{middleware::auth::AuthContext, state::AppState};

use super::error::{
    api_error, conflict_error, field_validation_error, internal_error, not_found_error,
    require_admin,
};
use crate::middleware::scope::RequireAdmin;
use dpp_common::extract::Json;

/// The operator a facility or an identifier belongs to, or the `409` that says to
/// set it up first.
///
/// Both rows refer to the operator's, so before it exists the database refuses
/// them, and a step not yet taken would read as a fault of the node.
#[allow(clippy::result_large_err)]
async fn operator_or_refusal(state: &AppState) -> Result<OperatorConfig, Response> {
    match state.operator_service.find(STANDALONE_OPERATOR_ID).await {
        Ok(Some(operator)) => Ok(operator),
        Ok(None) => Err(conflict_error(
            "The operator is not set up yet, and this record refers to it. Set it up with \
             PATCH /vault/api/v1/operator, then send this again.",
        )),
        Err(e) => Err(internal_error(e)),
    }
}

// ── Facilities ───────────────────────────────────────────────────────────────

/// `GET /api/v1/facilities` — list the operator's facilities.
pub async fn facilities_list_handler(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
) -> impl IntoResponse {
    if let Some(resp) = require_admin(&auth) {
        return resp;
    }
    match state.registry_identity_service.list_facilities().await {
        Ok(items) => (StatusCode::OK, Json(items)).into_response(),
        Err(e) => internal_error(e),
    }
}

/// `POST /api/v1/facilities` — add a facility (validated GLN/country).
pub async fn facilities_create_handler(
    State(state): State<AppState>,
    // The gate is an extractor, and it precedes the body extractor
    // deliberately: axum runs body-less extractors first, so a wrong-scope
    // caller is refused before the body is buffered or parsed.
    RequireAdmin(auth): RequireAdmin,
    Json(body): Json<CreateFacilityRequest>,
) -> impl IntoResponse {
    if let Err(refusal) = operator_or_refusal(&state).await {
        return refusal;
    }
    match state
        .registry_identity_service
        .add_facility(body, &auth.user_id)
        .await
    {
        Ok(f) => (StatusCode::CREATED, Json(f)).into_response(),
        Err(DppError::Validation(msg)) => field_validation_error(&msg),
        Err(e) => internal_error(e),
    }
}

/// `POST /api/v1/facilities/{id}/default` — make this facility the default.
pub async fn facilities_set_default_handler(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Path(id): Path<String>,
) -> impl IntoResponse {
    if let Some(resp) = require_admin(&auth) {
        return resp;
    }
    let parsed = match Uuid::parse_str(&id) {
        Ok(u) => u,
        Err(_) => {
            return api_error(
                StatusCode::BAD_REQUEST,
                "BAD_REQUEST",
                "Invalid facility id",
            );
        }
    };
    match state
        .registry_identity_service
        .set_default_facility(parsed, &auth.user_id)
        .await
    {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(DppError::NotFound(_)) => not_found_error("Facility not found"),
        Err(e) => internal_error(e),
    }
}

/// `DELETE /api/v1/facilities/{id}` — retire a facility (soft-delete; the row is
/// kept as Annex III provenance for passports that stamped its identifier).
pub async fn facilities_delete_handler(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Path(id): Path<String>,
) -> impl IntoResponse {
    if let Some(resp) = require_admin(&auth) {
        return resp;
    }
    let parsed = match Uuid::parse_str(&id) {
        Ok(u) => u,
        Err(_) => {
            return api_error(
                StatusCode::BAD_REQUEST,
                "BAD_REQUEST",
                "Invalid facility id",
            );
        }
    };
    match state
        .registry_identity_service
        .retire_facility(parsed, &auth.user_id)
        .await
    {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(DppError::NotFound(_)) => not_found_error("Facility not found"),
        Err(DppError::Validation(msg)) => field_validation_error(&msg),
        Err(e) => internal_error(e),
    }
}

/// `GET /api/v1/facilities/{id}/audit` — append-only mutation history for a facility.
pub async fn facilities_audit_handler(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Path(id): Path<String>,
) -> impl IntoResponse {
    if let Some(resp) = require_admin(&auth) {
        return resp;
    }
    let parsed = match Uuid::parse_str(&id) {
        Ok(u) => u,
        Err(_) => {
            return api_error(
                StatusCode::BAD_REQUEST,
                "BAD_REQUEST",
                "Invalid facility id",
            );
        }
    };
    match state.registry_identity_service.facility_audit(parsed).await {
        Ok(items) => (StatusCode::OK, Json(items)).into_response(),
        Err(e) => internal_error(e),
    }
}

// ── Operator identifiers ─────────────────────────────────────────────────────

/// `GET /api/v1/operator-identifiers` — list the operator's identifiers.
pub async fn operator_ids_list_handler(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
) -> impl IntoResponse {
    if let Some(resp) = require_admin(&auth) {
        return resp;
    }
    match state
        .registry_identity_service
        .list_operator_identifiers()
        .await
    {
        Ok(items) => (StatusCode::OK, Json(items)).into_response(),
        Err(e) => internal_error(e),
    }
}

/// `POST /api/v1/operator-identifiers` — add an identifier (validated LEI/VAT/…).
pub async fn operator_ids_create_handler(
    State(state): State<AppState>,
    // The gate is an extractor, and it precedes the body extractor
    // deliberately: axum runs body-less extractors first, so a wrong-scope
    // caller is refused before the body is buffered or parsed.
    RequireAdmin(auth): RequireAdmin,
    Json(body): Json<CreateOperatorIdentifierRequest>,
) -> impl IntoResponse {
    // The identifier itself carries no per-entry country (an Art. 13 economic-
    // operator identifier belongs to the operator, not a location) — reuse the
    // operator's own registered country for the `dpp-registry` validation.
    let operator_country = match operator_or_refusal(&state).await {
        Ok(operator) => operator.country,
        Err(refusal) => return refusal,
    };
    match state
        .registry_identity_service
        .add_operator_identifier(body, &operator_country, &auth.user_id)
        .await
    {
        Ok(o) => (StatusCode::CREATED, Json(o)).into_response(),
        Err(DppError::Validation(msg)) => field_validation_error(&msg),
        Err(e) => internal_error(e),
    }
}

/// `POST /api/v1/operator-identifiers/{id}/primary` — make this the primary id.
pub async fn operator_ids_set_primary_handler(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Path(id): Path<String>,
) -> impl IntoResponse {
    if let Some(resp) = require_admin(&auth) {
        return resp;
    }
    let parsed = match Uuid::parse_str(&id) {
        Ok(u) => u,
        Err(_) => {
            return api_error(
                StatusCode::BAD_REQUEST,
                "BAD_REQUEST",
                "Invalid operator-identifier id",
            );
        }
    };
    match state
        .registry_identity_service
        .set_primary_operator_identifier(parsed, &auth.user_id)
        .await
    {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(DppError::NotFound(_)) => not_found_error("Operator identifier not found"),
        Err(e) => internal_error(e),
    }
}

/// `DELETE /api/v1/operator-identifiers/{id}` — retire an identifier (soft-delete;
/// the row is kept as Art. 13 provenance for passports that stamped its value).
pub async fn operator_ids_delete_handler(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Path(id): Path<String>,
) -> impl IntoResponse {
    if let Some(resp) = require_admin(&auth) {
        return resp;
    }
    let parsed = match Uuid::parse_str(&id) {
        Ok(u) => u,
        Err(_) => {
            return api_error(
                StatusCode::BAD_REQUEST,
                "BAD_REQUEST",
                "Invalid operator-identifier id",
            );
        }
    };
    match state
        .registry_identity_service
        .retire_operator_identifier(parsed, &auth.user_id)
        .await
    {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(DppError::NotFound(_)) => not_found_error("Operator identifier not found"),
        Err(DppError::Validation(msg)) => field_validation_error(&msg),
        Err(e) => internal_error(e),
    }
}

/// `GET /api/v1/operator-identifiers/{id}/audit` — append-only mutation history.
pub async fn operator_ids_audit_handler(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Path(id): Path<String>,
) -> impl IntoResponse {
    if let Some(resp) = require_admin(&auth) {
        return resp;
    }
    let parsed = match Uuid::parse_str(&id) {
        Ok(u) => u,
        Err(_) => {
            return api_error(
                StatusCode::BAD_REQUEST,
                "BAD_REQUEST",
                "Invalid operator-identifier id",
            );
        }
    };
    match state
        .registry_identity_service
        .operator_identifier_audit(parsed)
        .await
    {
        Ok(items) => (StatusCode::OK, Json(items)).into_response(),
        Err(e) => internal_error(e),
    }
}
