//! Evidence dossier endpoints: generate, list, fetch, and verify.

use axum::{
    Json,
    body::Bytes,
    extract::{Extension, Path, State},
    http::StatusCode,
    response::IntoResponse,
};
use dpp_types::transfer::ChainError;
use uuid::Uuid;

use crate::{middleware::auth::AuthContext, state::AppState};

use super::error::{
    api_error, field_conflict_error, internal_error, not_found_error, parse_passport_id,
    refused_chain_error, require_write,
};

#[allow(clippy::result_large_err)]
fn parse_dossier_id(s: &str) -> Result<Uuid, axum::response::Response> {
    Uuid::parse_str(s)
        .map_err(|_| api_error(StatusCode::BAD_REQUEST, "BAD_REQUEST", "Invalid dossier id"))
}

/// `POST /api/v1/dpp/{dppId}/evidence` — generate and store a new evidence
/// dossier for a passport.
///
/// **Write-scoped.** Despite reading like an export, this inserts a row into the
/// append-only `evidence_dossier` table — which the app role has no `DELETE`
/// grant on, so the growth is unreclaimable — and it drives the transfer-chain
/// DID fetches, which reach out to hosts named on the passport's transfer
/// records. Neither is something a read-only credential should be able to start.
///
/// The endpoints below stay unscoped: they store nothing. Verifying a dossier of
/// another issuer does fetch that issuer's DID document, and an uploaded file names
/// the issuer. That is left to a read-only credential on purpose, because a check
/// without it says nothing about the signer, and whoever checks dossiers often holds
/// no more than that. It is one guarded request to a public address, the document it
/// brings is never returned, and the credentialed read sends the same kind for a
/// caller who has not authenticated at all.
pub async fn generate_evidence_handler(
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

    match state.service.generate_evidence(passport_id, &auth).await {
        Ok(record) => (StatusCode::CREATED, Json(record)).into_response(),
        Err(ChainError::Refused(refused)) => refused_chain_error(&refused),
        Err(ChainError::Other(dpp_domain::DppError::NotFound(_))) => {
            not_found_error("DPP not found.")
        }
        Err(ChainError::Other(dpp_domain::DppError::Validation(msg))) => field_conflict_error(&msg),
        Err(ChainError::Other(e)) => internal_error(e),
    }
}

/// `GET /api/v1/dpp/{dppId}/evidence` — list stored dossier summaries for a
/// passport, newest first.
pub async fn list_evidence_handler(
    State(state): State<AppState>,
    Extension(_auth): Extension<AuthContext>,
    Path(dpp_id): Path<String>,
) -> impl IntoResponse {
    let passport_id = match parse_passport_id(&dpp_id) {
        Ok(id) => id,
        Err(e) => return e,
    };

    match state.service.list_evidence(passport_id).await {
        Ok(summaries) => (StatusCode::OK, Json(summaries)).into_response(),
        Err(dpp_domain::DppError::NotFound(_)) => not_found_error("DPP not found."),
        Err(e) => internal_error(e),
    }
}

/// `GET /api/v1/evidence/{id}` — fetch one stored dossier's document.
pub async fn get_evidence_handler(
    State(state): State<AppState>,
    Extension(_auth): Extension<AuthContext>,
    Path(id): Path<String>,
) -> impl IntoResponse {
    let dossier_id = match parse_dossier_id(&id) {
        Ok(id) => id,
        Err(e) => return e,
    };

    match state.service.get_evidence(dossier_id).await {
        Ok(record) => (StatusCode::OK, Json(record.dossier)).into_response(),
        Err(ChainError::Refused(refused)) => refused_chain_error(&refused),
        Err(ChainError::Other(dpp_domain::DppError::NotFound(_))) => {
            not_found_error("Dossier not found.")
        }
        Err(ChainError::Other(e)) => internal_error(e),
    }
}

/// `POST /api/v1/evidence/{id}/verify` — verify a stored dossier.
pub async fn verify_evidence_handler(
    State(state): State<AppState>,
    Extension(_auth): Extension<AuthContext>,
    Path(id): Path<String>,
) -> impl IntoResponse {
    let dossier_id = match parse_dossier_id(&id) {
        Ok(id) => id,
        Err(e) => return e,
    };

    match state.service.verify_evidence(dossier_id).await {
        Ok(report) => (StatusCode::OK, Json(report)).into_response(),
        Err(ChainError::Refused(refused)) => refused_chain_error(&refused),
        Err(ChainError::Other(dpp_domain::DppError::NotFound(_))) => {
            not_found_error("Dossier not found.")
        }
        Err(ChainError::Other(e)) => internal_error(e),
    }
}

/// `POST /api/v1/evidence/verify` — verify an uploaded dossier document.
pub async fn verify_document_handler(
    State(state): State<AppState>,
    Extension(_auth): Extension<AuthContext>,
    body: Bytes,
) -> impl IntoResponse {
    // The uploaded file carries the seal and the signature that seal should
    // cover, so that check needs nothing from the node but the ability to read
    // CAdES. A deployment without a seal reader reports the check absent rather
    // than failing it. Who signed the file is asked outside it.
    match state.service.verify_uploaded_evidence(&body).await {
        Ok(report) => (StatusCode::OK, Json(report)).into_response(),
        Err(e) => api_error(
            StatusCode::UNPROCESSABLE_ENTITY,
            "INVALID_DOSSIER",
            &e.to_string(),
        ),
    }
}
