//! HTTP client for `dpp-vault` — passport creation and token verification.

use std::fmt;

use dpp_domain::product::ProductIdentity;
use dpp_types::CreatePassportBatchRequest;
use dpp_types::api_key::ApiKeyScope;

use crate::domain::request::CreatePassportRequest;

/// HTTP client for `dpp-vault`.
///
/// Cheap to clone — uses a shared `reqwest::Client` internally.
#[derive(Clone)]
pub struct VaultHttpClient {
    client: reqwest::Client,
    base_url: String,
}

impl VaultHttpClient {
    /// Construct a client that calls the vault at `base_url`.
    ///
    /// Sets a 30-second per-request timeout. Trailing slashes in `base_url` are
    /// stripped so path concatenation is consistent.
    pub fn new(base_url: &str) -> Self {
        Self {
            client: reqwest::Client::builder()
                .timeout(std::time::Duration::from_secs(30))
                .build()
                .expect("failed to build reqwest client"),
            base_url: base_url.trim_end_matches('/').to_owned(),
        }
    }

    /// Validate a caller's bearer token by making an authenticated, side-effect
    /// free call to the vault. Returns `true` only on a 2xx response. Used to
    /// gate read endpoints (e.g. import-job status) behind the same auth as the
    /// rest of the API, since the integrator has no auth provider of its own.
    pub async fn verify_token(&self, token: &str) -> bool {
        if token.is_empty() {
            return false;
        }
        let url = format!("{}/api/v1/dpps?limit=1", self.base_url);
        match self.client.get(&url).bearer_auth(token).send().await {
            Ok(resp) => resp.status().is_success(),
            Err(_) => false,
        }
    }

    /// The scope the vault grants the presented token, or `None` when the vault
    /// refuses it. An import persists jobs and reports, which is a write, so the
    /// admission check needs the scope and not only that the token is valid.
    pub async fn caller_scope(&self, token: &str) -> Option<ApiKeyScope> {
        if token.is_empty() {
            return None;
        }
        let url = format!("{}/api/v1/whoami", self.base_url);
        let resp = self.client.get(&url).bearer_auth(token).send().await.ok()?;
        if !resp.status().is_success() {
            return None;
        }
        let body: serde_json::Value = resp.json().await.ok()?;
        serde_json::from_value(body.get("scope")?.clone()).ok()
    }

    /// POST a single passport creation request to vault.
    ///
    /// The caller's JWT is forwarded as `Authorization: Bearer {auth_token}`.
    pub async fn create_passport(
        &self,
        req: &CreatePassportRequest,
        auth_token: &str,
    ) -> Result<serde_json::Value, VaultClientError> {
        let url = format!("{}/api/v1/dpp", self.base_url);

        let resp = self
            .client
            .post(&url)
            .header("Authorization", format!("Bearer {auth_token}"))
            .json(req)
            .send()
            .await
            .map_err(|e| VaultClientError::Network(e.to_string()))?;

        let status = resp.status();

        match status {
            s if s.is_success() => {
                let body = resp
                    .json::<serde_json::Value>()
                    .await
                    .map_err(|e| VaultClientError::Parse(e.to_string()))?;
                Ok(body)
            }
            s if s == reqwest::StatusCode::UNAUTHORIZED => Err(VaultClientError::Unauthorised),
            s if s == reqwest::StatusCode::FORBIDDEN => Err(VaultClientError::Unauthorised),
            s if s == reqwest::StatusCode::UNPROCESSABLE_ENTITY => {
                let body = resp
                    .json::<serde_json::Value>()
                    .await
                    .unwrap_or(serde_json::json!({"detail": "validation failed"}));
                // RFC 9457 Problem: prefer `detail`, fall back to `title` for older shapes.
                let msg = body
                    .get("detail")
                    .or_else(|| body.get("title"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("validation failed")
                    .to_owned();
                Err(VaultClientError::Validation(msg))
            }
            // The passport would collide with one that exists: a `carrierSerial`
            // another passport already holds under the same GTIN. The problem
            // names the field, so the row error can name the column.
            s if s == reqwest::StatusCode::CONFLICT => {
                let body = resp.json::<serde_json::Value>().await.unwrap_or_default();
                let first = body.get("errors").and_then(|e| e.get(0));
                let field = first
                    .and_then(|e| e.get("field"))
                    .and_then(|v| v.as_str())
                    .map(|f| f.trim_start_matches('/'))
                    .filter(|f| !f.is_empty())
                    .unwrap_or("request")
                    .to_owned();
                let message = first
                    .and_then(|e| e.get("message"))
                    .or_else(|| body.get("detail"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("conflicts with an existing passport")
                    .to_owned();
                Err(VaultClientError::Conflict { field, message })
            }
            s if s == reqwest::StatusCode::TOO_MANY_REQUESTS => Err(VaultClientError::RateLimit),
            s if s.is_server_error() => Err(VaultClientError::ServerError(s.as_u16())),
            s => Err(VaultClientError::Unexpected(s.as_u16())),
        }
    }

    /// POST a bounded batch of passport creation requests to the vault.
    ///
    /// `idempotency_key` must remain unchanged across retries of this body.
    pub async fn create_passports(
        &self,
        req: &CreatePassportBatchRequest,
        auth_token: &str,
        idempotency_key: &str,
    ) -> Result<serde_json::Value, VaultClientError> {
        let url = format!("{}/api/v1/dpp/batch", self.base_url);
        let resp = self
            .client
            .post(&url)
            .header("Authorization", format!("Bearer {auth_token}"))
            .header("Idempotency-Key", idempotency_key)
            .json(req)
            .send()
            .await
            .map_err(|e| VaultClientError::Network(e.to_string()))?;

        let status = resp.status();
        match status {
            s if s.is_success() => resp
                .json::<serde_json::Value>()
                .await
                .map_err(|e| VaultClientError::Parse(e.to_string())),
            s if s == reqwest::StatusCode::UNAUTHORIZED || s == reqwest::StatusCode::FORBIDDEN => {
                Err(VaultClientError::Unauthorised)
            }
            s if s == reqwest::StatusCode::UNPROCESSABLE_ENTITY => {
                let body = resp
                    .json::<serde_json::Value>()
                    .await
                    .unwrap_or(serde_json::json!({"detail": "validation failed"}));
                let msg = body
                    .get("detail")
                    .or_else(|| body.get("title"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("validation failed")
                    .to_owned();
                Err(VaultClientError::Validation(msg))
            }
            s if s == reqwest::StatusCode::CONFLICT => {
                let body = resp.json::<serde_json::Value>().await.unwrap_or_default();
                let first = body.get("errors").and_then(|e| e.get(0));
                let field = first
                    .and_then(|e| e.get("field"))
                    .and_then(|v| v.as_str())
                    .map(|f| f.trim_start_matches('/'))
                    .filter(|f| !f.is_empty())
                    .unwrap_or("request")
                    .to_owned();
                let message = first
                    .and_then(|e| e.get("message"))
                    .or_else(|| body.get("detail"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("conflicts with an existing passport")
                    .to_owned();
                Err(VaultClientError::Conflict { field, message })
            }
            s if s == reqwest::StatusCode::TOO_MANY_REQUESTS => Err(VaultClientError::RateLimit),
            s if s.is_server_error() => Err(VaultClientError::ServerError(s.as_u16())),
            s => Err(VaultClientError::Unexpected(s.as_u16())),
        }
    }

    /// PUT a merge-patch to an existing (draft) passport — the delta
    /// matcher's `update_draft` action. Same status-code mapping as
    /// `create_passport`; the vault's `PUT` returns `200`, not `201`, but
    /// both are covered by `is_success()`.
    pub async fn update_passport(
        &self,
        id: &str,
        req: &CreatePassportRequest,
        auth_token: &str,
    ) -> Result<serde_json::Value, VaultClientError> {
        let url = format!("{}/api/v1/dpp/{id}", self.base_url);

        let resp = self
            .client
            .put(&url)
            .header("Authorization", format!("Bearer {auth_token}"))
            .json(req)
            .send()
            .await
            .map_err(|e| VaultClientError::Network(e.to_string()))?;

        let status = resp.status();

        match status {
            s if s.is_success() => {
                let body = resp
                    .json::<serde_json::Value>()
                    .await
                    .map_err(|e| VaultClientError::Parse(e.to_string()))?;
                Ok(body)
            }
            s if s == reqwest::StatusCode::UNAUTHORIZED => Err(VaultClientError::Unauthorised),
            s if s == reqwest::StatusCode::FORBIDDEN => Err(VaultClientError::Unauthorised),
            s if s == reqwest::StatusCode::UNPROCESSABLE_ENTITY => {
                let body = resp
                    .json::<serde_json::Value>()
                    .await
                    .unwrap_or(serde_json::json!({"detail": "validation failed"}));
                let msg = body
                    .get("detail")
                    .or_else(|| body.get("title"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("validation failed")
                    .to_owned();
                Err(VaultClientError::Validation(msg))
            }
            s if s == reqwest::StatusCode::TOO_MANY_REQUESTS => Err(VaultClientError::RateLimit),
            s if s.is_server_error() => Err(VaultClientError::ServerError(s.as_u16())),
            s => Err(VaultClientError::Unexpected(s.as_u16())),
        }
    }

    /// Look up a passport by exact compound identity (product group, identifier, batch).
    /// `Ok(None)` means no passport matches — not an error.
    pub async fn find_by_identity(
        &self,
        identity: &ProductIdentity,
        auth_token: &str,
    ) -> Result<Option<serde_json::Value>, VaultClientError> {
        let product_group = serde_json::to_value(&identity.product_group)
            .ok()
            .and_then(|v| v.as_str().map(str::to_owned))
            .unwrap_or_default();
        let mut params = vec![
            ("productGroup", product_group),
            ("identifier", identity.identifier.clone()),
        ];
        if let Some(ref batch_id) = identity.batch_id {
            params.push(("batchId", batch_id.clone()));
        }

        let url = format!("{}/api/v1/dpp/by-identity", self.base_url);
        let resp = self
            .client
            .get(&url)
            .query(&params)
            .bearer_auth(auth_token)
            .send()
            .await
            .map_err(|e| VaultClientError::Network(e.to_string()))?;

        match resp.status() {
            s if s.is_success() => {
                let body = resp
                    .json::<serde_json::Value>()
                    .await
                    .map_err(|e| VaultClientError::Parse(e.to_string()))?;
                Ok(Some(body))
            }
            reqwest::StatusCode::NOT_FOUND => Ok(None),
            s if s == reqwest::StatusCode::UNAUTHORIZED || s == reqwest::StatusCode::FORBIDDEN => {
                Err(VaultClientError::Unauthorised)
            }
            s if s.is_server_error() => Err(VaultClientError::ServerError(s.as_u16())),
            s => Err(VaultClientError::Unexpected(s.as_u16())),
        }
    }
}

// ─── Error type ───────────────────────────────────────────────────────────────

/// Errors returned by `VaultHttpClient` calls.
#[derive(Debug, Clone)]
pub enum VaultClientError {
    Network(String),
    Parse(String),
    Validation(String),
    /// A `409`: the row conflicts with a passport that already exists. `field`
    /// is the column the vault named, without its leading `/`.
    Conflict {
        field: String,
        message: String,
    },
    Unauthorised,
    RateLimit,
    ServerError(u16),
    Unexpected(u16),
}

impl fmt::Display for VaultClientError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Network(e) => write!(f, "network error: {e}"),
            Self::Parse(e) => write!(f, "response parse error: {e}"),
            Self::Validation(e) => write!(f, "vault validation error: {e}"),
            Self::Conflict { field, message } => write!(f, "vault conflict on {field}: {message}"),
            Self::Unauthorised => write!(f, "vault returned 401/403 — check auth token"),
            Self::RateLimit => write!(f, "vault rate limit (429) — all retries exhausted"),
            Self::ServerError(c) => write!(f, "vault server error: HTTP {c}"),
            Self::Unexpected(c) => write!(f, "unexpected vault response: HTTP {c}"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{
        Json, Router,
        extract::State,
        http::StatusCode,
        response::{IntoResponse, Response},
        routing::{get, post},
    };
    use dpp_domain::passport::ManufacturerInfo;
    use std::sync::Arc;

    struct MockResponse {
        status: StatusCode,
        body: serde_json::Value,
    }

    async fn respond(State(mock): State<Arc<MockResponse>>) -> Response {
        (mock.status, Json(mock.body.clone())).into_response()
    }

    /// Spawns a mock vault server that answers `GET /api/v1/dpps` and
    /// `POST /api/v1/dpp` with the same canned `(status, body)` — neither
    /// `verify_token` nor `create_passport` retries, so one canned response
    /// per test is enough.
    async fn spawn_mock(status: StatusCode, body: serde_json::Value) -> String {
        let mock = Arc::new(MockResponse { status, body });
        let app = Router::new()
            .route("/api/v1/dpps", get(respond))
            .route("/api/v1/dpp", post(respond))
            .route("/api/v1/dpp/batch", post(respond))
            .route("/api/v1/whoami", get(respond))
            .with_state(mock);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        format!("http://{addr}")
    }

    fn sample_request() -> CreatePassportRequest {
        CreatePassportRequest {
            product_name: "Test Widget".into(),
            product_group: None,
            life_status: None,
            // A row cannot state the law that makes the operator answerable, so the node's own
            // statement applies.
            responsibility: None,
            personal_data: Default::default(),
            supersedes_id: None,
            manufacturer: ManufacturerInfo {
                name: "Acme".into(),
                address: "1 Main St".into(),
                registered_trade_name: None,
                electronic_address: None,
                country: None,
                did_web_url: None,
            },
            materials: None,
            co2e_per_unit: None,
            repairability_score: None,
            product_group_data: None,
            batch_id: None,
            schema_version: None,
            placed_on_market_date: None,
            commodity_code: None,
            derived_from: Vec::new(),
            component_refs: Vec::new(),
            carrier_serial: None,
        }
    }

    #[tokio::test]
    async fn verify_token_empty_token_is_false_without_a_network_call() {
        // base_url is never contacted — the empty-token check short-circuits first.
        let client = VaultHttpClient::new("http://127.0.0.1:1");
        assert!(!client.verify_token("").await);
    }

    #[tokio::test]
    async fn verify_token_true_on_2xx() {
        let base_url = spawn_mock(StatusCode::OK, serde_json::json!({"items": []})).await;
        let client = VaultHttpClient::new(&base_url);
        assert!(client.verify_token("some-token").await);
    }

    #[tokio::test]
    async fn caller_scope_is_the_scope_the_vault_grants() {
        let body = serde_json::json!({"userId": "api-key", "scope": "read"});
        let base_url = spawn_mock(StatusCode::OK, body).await;
        let client = VaultHttpClient::new(&base_url);
        assert_eq!(client.caller_scope("t").await, Some(ApiKeyScope::Read));
    }

    #[tokio::test]
    async fn caller_scope_is_none_when_the_vault_refuses_the_token() {
        let base_url = spawn_mock(StatusCode::UNAUTHORIZED, serde_json::json!({})).await;
        let client = VaultHttpClient::new(&base_url);
        assert_eq!(client.caller_scope("bad-token").await, None);
    }

    #[tokio::test]
    async fn verify_token_false_on_401() {
        let base_url = spawn_mock(StatusCode::UNAUTHORIZED, serde_json::json!({})).await;
        let client = VaultHttpClient::new(&base_url);
        assert!(!client.verify_token("bad-token").await);
    }

    #[tokio::test]
    async fn verify_token_false_when_vault_unreachable() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        drop(listener); // nothing listens now
        let client = VaultHttpClient::new(&format!("http://{addr}"));
        assert!(!client.verify_token("some-token").await);
    }

    #[tokio::test]
    async fn create_passport_success_returns_body() {
        let base_url = spawn_mock(StatusCode::CREATED, serde_json::json!({"id": "pp-123"})).await;
        let client = VaultHttpClient::new(&base_url);
        let body = client
            .create_passport(&sample_request(), "tok")
            .await
            .expect("should succeed");
        assert_eq!(body["id"], "pp-123");
    }

    #[tokio::test]
    async fn create_passports_returns_batch_results() {
        let body = serde_json::json!({
            "results": [{
                "index": 0,
                "status": "created",
                "passportId": "pp-123"
            }]
        });
        let base_url = spawn_mock(StatusCode::OK, body).await;
        let client = VaultHttpClient::new(&base_url);
        let batch = CreatePassportBatchRequest {
            items: vec![sample_request()],
        };

        let response = client
            .create_passports(&batch, "tok", "batch-key")
            .await
            .expect("batch create succeeds");

        assert_eq!(response["results"][0]["passportId"], "pp-123");
    }

    #[tokio::test]
    async fn create_passport_401_is_unauthorised() {
        let base_url = spawn_mock(StatusCode::UNAUTHORIZED, serde_json::json!({})).await;
        let client = VaultHttpClient::new(&base_url);
        let err = client
            .create_passport(&sample_request(), "tok")
            .await
            .unwrap_err();
        assert!(matches!(err, VaultClientError::Unauthorised));
    }

    #[tokio::test]
    async fn create_passport_403_is_unauthorised() {
        let base_url = spawn_mock(StatusCode::FORBIDDEN, serde_json::json!({})).await;
        let client = VaultHttpClient::new(&base_url);
        let err = client
            .create_passport(&sample_request(), "tok")
            .await
            .unwrap_err();
        assert!(matches!(err, VaultClientError::Unauthorised));
    }

    #[tokio::test]
    async fn create_passport_422_extracts_detail() {
        let base_url = spawn_mock(
            StatusCode::UNPROCESSABLE_ENTITY,
            serde_json::json!({"detail": "bad gtin"}),
        )
        .await;
        let client = VaultHttpClient::new(&base_url);
        let err = client
            .create_passport(&sample_request(), "tok")
            .await
            .unwrap_err();
        match err {
            VaultClientError::Validation(msg) => assert_eq!(msg, "bad gtin"),
            other => panic!("expected Validation, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn create_passport_422_falls_back_to_title_when_no_detail() {
        let base_url = spawn_mock(
            StatusCode::UNPROCESSABLE_ENTITY,
            serde_json::json!({"title": "Unprocessable Entity"}),
        )
        .await;
        let client = VaultHttpClient::new(&base_url);
        let err = client
            .create_passport(&sample_request(), "tok")
            .await
            .unwrap_err();
        match err {
            VaultClientError::Validation(msg) => assert_eq!(msg, "Unprocessable Entity"),
            other => panic!("expected Validation, got {other:?}"),
        }
    }

    /// The vault's `409` names the field it refused, so the row error can name
    /// the column rather than reporting an unexpected status.
    #[tokio::test]
    async fn create_passport_409_names_the_field_the_vault_refused() {
        let base_url = spawn_mock(
            StatusCode::CONFLICT,
            serde_json::json!({
                "detail": "/carrierSerial: taken",
                "errors": [{ "field": "/carrierSerial", "message": "taken" }]
            }),
        )
        .await;
        let client = VaultHttpClient::new(&base_url);
        let err = client
            .create_passport(&sample_request(), "tok")
            .await
            .unwrap_err();
        match err {
            VaultClientError::Conflict { field, message } => {
                assert_eq!(field, "carrierSerial");
                assert_eq!(message, "taken");
            }
            other => panic!("expected Conflict, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn create_passport_429_is_rate_limit() {
        let base_url = spawn_mock(StatusCode::TOO_MANY_REQUESTS, serde_json::json!({})).await;
        let client = VaultHttpClient::new(&base_url);
        let err = client
            .create_passport(&sample_request(), "tok")
            .await
            .unwrap_err();
        assert!(matches!(err, VaultClientError::RateLimit));
    }

    #[tokio::test]
    async fn create_passport_5xx_is_server_error() {
        let base_url = spawn_mock(StatusCode::INTERNAL_SERVER_ERROR, serde_json::json!({})).await;
        let client = VaultHttpClient::new(&base_url);
        let err = client
            .create_passport(&sample_request(), "tok")
            .await
            .unwrap_err();
        assert!(matches!(err, VaultClientError::ServerError(500)));
    }

    #[tokio::test]
    async fn create_passport_unrecognised_status_is_unexpected() {
        let base_url = spawn_mock(StatusCode::IM_A_TEAPOT, serde_json::json!({})).await;
        let client = VaultHttpClient::new(&base_url);
        let err = client
            .create_passport(&sample_request(), "tok")
            .await
            .unwrap_err();
        assert!(matches!(err, VaultClientError::Unexpected(418)));
    }
}
