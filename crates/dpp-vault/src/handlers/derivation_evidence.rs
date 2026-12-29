//! `/api/v1/dpp/{dppId}/derivation-evidence` — the documents an operator
//! supplies for a passport's `derivedFrom` edges.

use axum::{
    extract::{Multipart, Path, State, multipart::MultipartRejection},
    http::StatusCode,
    response::{IntoResponse as _, Response},
};
use dpp_domain::{DppError, passport::SecondLifeOperation};
use dpp_types::EVIDENCE_FILE_MAX_BYTES;
use sha2::{Digest as _, Sha256};

use crate::handlers::error::{
    api_error, conflict_error, internal_error, not_found_error, parse_passport_id, validation_error,
};
use crate::handlers::unsold_goods::{
    erased_document_conflict, erased_document_conflict_from_store,
};
use crate::middleware::scope::RequireWrite;
use crate::state::AppState;
use dpp_common::extract::Json;

/// The longest a document type may be, in characters.
const DOCUMENT_TYPE_MAX_CHARS: usize = 128;

/// Attach a document to one edge.
///
/// The form has `predecessor` and `operation`, which name the edge,
/// `documentType`, the caller's own name for what the document is, and `file`.
pub async fn derivation_evidence_attach_handler(
    State(state): State<AppState>,
    RequireWrite(auth): RequireWrite,
    Path(dpp_id): Path<String>,
    multipart: Result<Multipart, MultipartRejection>,
) -> Response {
    let id = match parse_passport_id(&dpp_id) {
        Ok(id) => id,
        Err(response) => return response,
    };
    let mut multipart = match multipart {
        Ok(multipart) => multipart,
        Err(rejection) => {
            return api_error(rejection.status(), "", &rejection.body_text());
        }
    };

    let mut predecessor: Option<String> = None;
    let mut operation: Option<String> = None;
    let mut document_type: Option<String> = None;
    let mut file: Option<Vec<u8>> = None;
    loop {
        let field = match multipart.next_field().await {
            Ok(Some(field)) => field,
            Ok(None) => break,
            Err(e) => return api_error(e.status(), "", &e.body_text()),
        };
        let name = field.name().unwrap_or("").to_owned();
        let target = match name.as_str() {
            "predecessor" => &mut predecessor,
            "operation" => &mut operation,
            "documentType" => &mut document_type,
            _ => {
                match field.bytes().await {
                    Ok(bytes) if name == "file" => file = Some(bytes.to_vec()),
                    Ok(_) => {}
                    Err(e) => return api_error(e.status(), "", &e.body_text()),
                }
                continue;
            }
        };
        match field.text().await {
            Ok(text) => *target = Some(text),
            Err(e) => return api_error(e.status(), "", &e.body_text()),
        }
    }

    let (Some(predecessor), Some(operation), Some(document_type), Some(bytes)) =
        (predecessor, operation, document_type, file)
    else {
        return validation_error(
            "The form needs a `predecessor`, an `operation`, a `documentType` and a `file`.",
        );
    };
    let Ok(operation) =
        serde_json::from_value::<SecondLifeOperation>(serde_json::Value::String(operation))
    else {
        return validation_error(
            "`operation` must be one of the operations dpp-core names, for example \
             `remanufacturing`.",
        );
    };
    let document_type = document_type.trim().to_owned();
    if document_type.is_empty()
        || document_type.chars().count() > DOCUMENT_TYPE_MAX_CHARS
        || document_type.chars().any(char::is_control)
    {
        return validation_error(&format!(
            "`documentType` must be 1 to {DOCUMENT_TYPE_MAX_CHARS} characters, with no control \
             characters."
        ));
    }
    if bytes.len() > EVIDENCE_FILE_MAX_BYTES {
        return api_error(
            StatusCode::PAYLOAD_TOO_LARGE,
            "",
            "The file is larger than the 25 MiB one evidence file may be.",
        );
    }

    let passport = match state.service.find_by_id(id).await {
        Ok(passport) => passport,
        Err(DppError::NotFound(_)) => return not_found_error("DPP not found."),
        Err(e) => return internal_error(e),
    };
    if !passport
        .derived_from
        .iter()
        .any(|edge| edge.reference.uri == predecessor && edge.operation == operation)
    {
        return validation_error(
            "This passport has no `derivedFrom` edge with that predecessor and operation.",
        );
    }

    let sha256 = hex::encode(Sha256::digest(&bytes));
    match state.evidence_store.erasure(&sha256).await {
        Ok(Some(erasure)) => return erased_document_conflict(erasure.erased_at),
        Ok(None) => {}
        Err(error) => return internal_error(error),
    }
    if let Err(e) = state.evidence_store.put(&sha256, &bytes).await {
        if let Some(response) = erased_document_conflict_from_store(&state, &sha256).await {
            return response;
        }
        return internal_error(e);
    }
    match state
        .service
        .attach_derivation_evidence(
            id,
            predecessor,
            operation,
            document_type,
            sha256.clone(),
            &auth,
        )
        .await
    {
        Ok(attached) => (StatusCode::CREATED, Json(attached)).into_response(),
        Err(DppError::InvalidTransition { .. }) => conflict_error(
            "This passport already holds this document under this type for this edge.",
        ),
        Err(e) => match erased_document_conflict_from_store(&state, &sha256).await {
            Some(response) => response,
            None => internal_error(e),
        },
    }
}

/// What is attached to a passport's edges, oldest first, without the bytes.
///
/// A correction's list includes what was attached to the passports it replaced,
/// which still counts for it.
pub async fn derivation_evidence_list_handler(
    State(state): State<AppState>,
    Path(dpp_id): Path<String>,
) -> Response {
    let id = match parse_passport_id(&dpp_id) {
        Ok(id) => id,
        Err(response) => return response,
    };
    match state.service.list_derivation_evidence(id).await {
        Ok(rows) => Json(rows).into_response(),
        Err(DppError::NotFound(_)) => not_found_error("DPP not found."),
        Err(e) => internal_error(e),
    }
}
