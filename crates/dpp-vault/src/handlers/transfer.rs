//! Transfer of responsibility — the four lifecycle routes under
//! `POST /api/v1/dpp/{dppId}/transfer/`: `initiate`, `accept`, `reject` and
//! `cancel`.

use axum::{
    extract::{Extension, Path, State},
    http::StatusCode,
    response::IntoResponse,
};
use dpp_domain::operator::ResponsibleOperator;
use dpp_domain::transfer::TransferReason;
use dpp_types::transfer::ChainError;
use serde::{Deserialize, Serialize};

use crate::{middleware::auth::AuthContext, state::AppState};

use super::error::{
    conflict_error, field_validation_error, internal_error, not_found_error, parse_passport_id,
    refused_chain_error, require_write, validation_error,
};
use crate::middleware::scope::RequireWrite;
use dpp_common::extract::Json;

/// Body for initiating a transfer: the outgoing and incoming operators and the
/// reason. In the managed single-node model the caller supplies both parties.
#[derive(Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TransferInitiateRequest {
    /// The current (outgoing) responsible operator — must match the chain head.
    pub from_operator: ResponsibleOperator,
    /// The incoming responsible operator taking over the DPP.
    pub to_operator: ResponsibleOperator,
    /// Why responsibility is transferring.
    pub reason: TransferReason,
    /// Optional notes (conditions, references).
    #[serde(default)]
    pub notes: Option<String>,
}

/// `POST /api/v1/dpp/{dppId}/transfer/initiate` — the outgoing operator signs a
/// pending handover onto the passport's transfer chain.
pub async fn transfer_initiate_handler(
    State(state): State<AppState>,
    // The gate is an extractor, and it precedes the body extractor
    // deliberately: axum runs body-less extractors first, so a wrong-scope
    // caller is refused before the body is buffered or parsed.
    RequireWrite(auth): RequireWrite,
    Path(dpp_id): Path<String>,
    Json(body): Json<TransferInitiateRequest>,
) -> impl IntoResponse {
    let id = match parse_passport_id(&dpp_id) {
        Ok(i) => i,
        Err(e) => return e,
    };
    // Both DIDs are stored verbatim on the transfer chain and are later resolved
    // over the network to fetch each counterparty's document for the evidence
    // dossier. Refuse loopback, non-public IPs, and names known to be internal at
    // the edge rather than relying only on the fetch-time guard. Other host names
    // still require that guard, because their DNS result is not known here.
    for (label, operator) in [
        ("fromOperator", &body.from_operator),
        ("toOperator", &body.to_operator),
    ] {
        if let Err(e) = validate_counterparty_did(&operator.did) {
            return validation_error(&format!("{label}.did: {e}"));
        }
        if let Err(e) = validate_counterparty_country(&operator.country) {
            return validation_error(&format!("{label}.country: {e}"));
        }
    }
    match state
        .service
        .initiate_transfer(
            id,
            body.from_operator,
            body.to_operator,
            body.reason,
            body.notes,
            &auth,
        )
        .await
    {
        Ok(r) => (StatusCode::OK, Json(r)).into_response(),
        Err(ChainError::Refused(refused)) => refused_chain_error(&refused),
        Err(ChainError::Other(dpp_domain::DppError::NotFound(_))) => {
            not_found_error("DPP not found.")
        }
        Err(ChainError::Other(dpp_domain::DppError::InvalidTransition { .. })) => {
            conflict_error("Only a published DPP can be transferred.")
        }
        Err(ChainError::Other(dpp_domain::DppError::Validation(errs))) => {
            field_validation_error(&errs)
        }
        Err(ChainError::Other(e)) => internal_error(e),
    }
}

/// `POST /api/v1/dpp/{dppId}/transfer/accept` — the incoming operator verifies
/// the outgoing signature and countersigns, completing the handover.
pub async fn transfer_accept_handler(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Path(dpp_id): Path<String>,
) -> impl IntoResponse {
    if let Some(resp) = require_write(&auth) {
        return resp;
    }
    let id = match parse_passport_id(&dpp_id) {
        Ok(i) => i,
        Err(e) => return e,
    };
    match state.service.accept_transfer(id, &auth).await {
        Ok(r) => (StatusCode::OK, Json(r)).into_response(),
        Err(ChainError::Refused(refused)) => refused_chain_error(&refused),
        Err(ChainError::Other(dpp_domain::DppError::NotFound(_))) => {
            not_found_error("No transfer to accept for this DPP.")
        }
        Err(ChainError::Other(dpp_domain::DppError::Validation(errs))) => {
            field_validation_error(&errs)
        }
        Err(ChainError::Other(e)) => internal_error(e),
    }
}

/// `POST /api/v1/dpp/{dppId}/transfer/reject` — end the pending handover as
/// refused.
///
/// Terminal: the record can never complete afterwards, and the chain is free to
/// carry a new transfer. Paired with `transfer_cancel_handler`, this is the only
/// way out of a handover the counterparty never acted on — without it a pending
/// record blocks every later transfer on the passport for good.
///
/// The caller is this node's operator, not the incoming one, which holds no
/// credentials here. The name records the outcome; see
/// `PassportService::terminate_pending_transfer`.
pub async fn transfer_reject_handler(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Path(dpp_id): Path<String>,
) -> impl IntoResponse {
    if let Some(resp) = require_write(&auth) {
        return resp;
    }
    let id = match parse_passport_id(&dpp_id) {
        Ok(i) => i,
        Err(e) => return e,
    };
    match state.service.reject_transfer(id, &auth).await {
        Ok(r) => (StatusCode::OK, Json(r)).into_response(),
        Err(ChainError::Refused(refused)) => refused_chain_error(&refused),
        Err(ChainError::Other(dpp_domain::DppError::NotFound(_))) => {
            not_found_error("No transfer to reject for this DPP.")
        }
        Err(ChainError::Other(dpp_domain::DppError::Validation(errs))) => {
            field_validation_error(&errs)
        }
        Err(ChainError::Other(e)) => internal_error(e),
    }
}

/// `POST /api/v1/dpp/{dppId}/transfer/cancel` — end the pending handover as
/// withdrawn, before it completes.
///
/// The same caller as reject, recording a different outcome. Core permits a
/// cancel from one state more (`Accepted`), which no stored record reaches
/// today — see `PassportService::cancel_transfer`.
pub async fn transfer_cancel_handler(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Path(dpp_id): Path<String>,
) -> impl IntoResponse {
    if let Some(resp) = require_write(&auth) {
        return resp;
    }
    let id = match parse_passport_id(&dpp_id) {
        Ok(i) => i,
        Err(e) => return e,
    };
    match state.service.cancel_transfer(id, &auth).await {
        Ok(r) => (StatusCode::OK, Json(r)).into_response(),
        Err(ChainError::Refused(refused)) => refused_chain_error(&refused),
        Err(ChainError::Other(dpp_domain::DppError::NotFound(_))) => {
            not_found_error("No transfer to cancel for this DPP.")
        }
        Err(ChainError::Other(dpp_domain::DppError::Validation(errs))) => {
            field_validation_error(&errs)
        }
        Err(ChainError::Other(e)) => internal_error(e),
    }
}

/// A transfer counterparty's DID must have the shape of a `did:web` public HTTPS
/// document; loopback, non-public IPs and names known to be internal are refused.
/// DNS resolution still happens at fetch time, so this does not establish that
/// other host names resolve to a public address. The synchronous refusal keeps
/// known-unfetchable targets off the transfer chain and names the offending field.
fn validate_counterparty_did(did: &str) -> Result<(), String> {
    let url = crate::domain::verify::did_web_url(did)?;
    dpp_common::url_guard::validate_public_https_url(&url)
        .map(|_| ())
        .map_err(|e| format!("{did} does not resolve to a public https document ({e})"))
}

/// An operator's country is an assigned ISO 3166-1 alpha-2 code, upper case.
///
/// The field has been documented as alpha-2 since it was introduced and nothing
/// checked it, so the published contract described a shape the node would store
/// anything in. Checked against the **assigned list** rather than the shape —
/// `country_code_valid` is what the facility route already holds its own country
/// to, so the two entry points that take a country now agree.
///
/// Canonical form is required rather than normalised. Both operators sit inside
/// the payload this node signs on initiation, so upper-casing a caller's value
/// first would sign something they did not send. `de` is refused, not corrected.
fn validate_counterparty_country(country: &str) -> Result<(), String> {
    if dpp_rules::country_code_valid(country) {
        Ok(())
    } else {
        Err(format!(
            "'{country}' is not an assigned ISO 3166-1 alpha-2 code in upper case, e.g. 'DE'"
        ))
    }
}

#[cfg(test)]
mod counterparty_country {
    use super::validate_counterparty_country;

    #[test]
    fn an_assigned_upper_case_code_is_accepted() {
        for c in ["DE", "FR", "PT", "SE"] {
            assert!(validate_counterparty_country(c).is_ok(), "{c} is assigned");
        }
    }

    /// The three shapes the length-only contract used to admit, each of which
    /// would have been stored verbatim onto a signed transfer chain.
    #[test]
    fn lower_case_unassigned_and_non_alphabetic_are_refused() {
        for c in ["de", "XX", "1?", "", "DEU"] {
            assert!(
                validate_counterparty_country(c).is_err(),
                "{c:?} must not reach the transfer chain"
            );
        }
    }
}

#[cfg(test)]
mod counterparty_did {
    use super::validate_counterparty_did;

    #[test]
    fn a_public_did_web_is_accepted() {
        assert!(validate_counterparty_did("did:web:acme.example").is_ok());
        assert!(validate_counterparty_did("did:web:acme.example:operators:eu").is_ok());
    }

    /// The input half of the evidence-export fetch: a DID naming an internal
    /// host is not a counterparty, and storing one means a target that has to
    /// be refused on every later export instead of once, here.
    #[test]
    fn an_internal_or_loopback_did_is_refused() {
        for did in [
            "did:web:127.0.0.1",
            "did:web:169.254.169.254",
            "did:web:10.0.0.5",
            "did:web:localhost%3A18001",
            "did:web:printer.local",
        ] {
            assert!(
                validate_counterparty_did(did).is_err(),
                "{did} must not be storable as a counterparty"
            );
        }
    }

    /// Only `did:web` is resolvable by the exporter, so anything else would be
    /// stored as a permanently unfetchable counterparty.
    #[test]
    fn a_non_did_web_is_refused() {
        for did in ["did:key:z6Mk", "did:example:123", "not-a-did", ""] {
            assert!(
                validate_counterparty_did(did).is_err(),
                "{did} must be refused"
            );
        }
    }
}
