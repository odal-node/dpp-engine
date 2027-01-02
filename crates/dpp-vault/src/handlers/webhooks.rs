//! HTTP handlers for webhook subscription management.
//!
//! Webhook configuration is an administrative action — a subscription streams
//! this operator's events to an external URL, so (like API-key management) it
//! requires an admin-scoped credential; a leaked least-privilege key must not be
//! able to point events at an attacker-controlled receiver.

use axum::{
    extract::{Extension, Path, State},
    http::StatusCode,
    response::IntoResponse,
};
use serde::Serialize;
use uuid::Uuid;

use dpp_domain::error::DppError;
use dpp_types::{CreateWebhookRequest, WebhookSubscription};

use crate::{middleware::auth::AuthContext, state::AppState};

use super::error::{
    api_error, field_conflict_error, field_validation_error, internal_error, not_found_error,
    require_admin,
};
use crate::middleware::scope::RequireAdmin;
use dpp_common::extract::Json;

/// Create response — the redacted subscription plus the signing secret, shown once.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CreatedWebhookResponse {
    #[serde(flatten)]
    pub subscription: WebhookSubscription,
    /// Signing secret. Store it now — it is never shown again.
    pub secret: String,
}

/// `GET /api/v1/webhooks` — list subscriptions (secrets redacted).
pub async fn webhooks_list_handler(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
) -> impl IntoResponse {
    if let Some(resp) = require_admin(&auth) {
        return resp;
    }
    match state.webhook_service.list().await {
        Ok(subs) => (StatusCode::OK, Json(subs)).into_response(),
        Err(e) => internal_error(e),
    }
}

/// `POST /api/v1/webhooks` — create a subscription; returns the secret once.
pub async fn webhooks_create_handler(
    State(state): State<AppState>,
    // The gate is an extractor, and it precedes the body extractor
    // deliberately: axum runs body-less extractors first, so a wrong-scope
    // caller is refused before the body is buffered or parsed.
    RequireAdmin(_auth): RequireAdmin,
    Json(body): Json<CreateWebhookRequest>,
) -> impl IntoResponse {
    match state.webhook_service.create(body).await {
        Ok(created) => (
            StatusCode::CREATED,
            Json(CreatedWebhookResponse {
                subscription: created.subscription,
                secret: created.secret,
            }),
        )
            .into_response(),
        Err(DppError::Validation(msg)) => field_validation_error(&msg),
        Err(e) => internal_error(e),
    }
}

/// `DELETE /api/v1/webhooks/{id}` — soft-remove (`active = false`). No new events
/// are enqueued, and what is still queued is not sent.
pub async fn webhooks_delete_handler(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Path(id): Path<String>,
) -> impl IntoResponse {
    if let Some(resp) = require_admin(&auth) {
        return resp;
    }
    let parsed = match Uuid::parse_str(&id) {
        Ok(u) => u,
        Err(_) => return api_error(StatusCode::BAD_REQUEST, "BAD_REQUEST", "Invalid webhook id"),
    };
    match state.webhook_service.deactivate(parsed).await {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(DppError::NotFound(_)) => not_found_error("Webhook subscription not found"),
        Err(e) => internal_error(e),
    }
}

/// `POST /api/v1/webhooks/{id}/test` — enqueue a synthetic test delivery.
pub async fn webhooks_test_handler(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Path(id): Path<String>,
) -> impl IntoResponse {
    if let Some(resp) = require_admin(&auth) {
        return resp;
    }
    let parsed = match Uuid::parse_str(&id) {
        Ok(u) => u,
        Err(_) => return api_error(StatusCode::BAD_REQUEST, "BAD_REQUEST", "Invalid webhook id"),
    };
    match state.webhook_service.test(parsed).await {
        Ok(()) => StatusCode::ACCEPTED.into_response(),
        Err(DppError::NotFound(_)) => not_found_error("Webhook subscription not found"),
        Err(DppError::Validation(msg)) => field_conflict_error(&msg),
        Err(e) => internal_error(e),
    }
}
