//! HTTP adapter implementing `RegistrySyncPort` for the EU Central DPP Registry.
//!
//! # Authentication
//!
//! The EU registry requires OAuth2 client-credentials tokens. The adapter
//! acquires and caches tokens automatically, refreshing when they expire.
//!
//! # Retry policy
//!
//! Transient failures (5xx, timeouts, connection errors) are retried with
//! exponential backoff (3 attempts, 1s → 2s → 4s). Non-retryable errors
//! (4xx except 429) fail immediately.
//!
//! # Idempotency
//!
//! Every registration carries the request's own key in the registry's
//! `Idempotency-Key` header, so a submission that reached the registry and whose
//! answer was lost is recognised when it is sent again. The registry answers
//! that replay with a 409 naming the key, which is **not** a failure: it means
//! the submission exists, and the adapter reports it as pending so the drain
//! polls for the verdict instead of posting it a third time.
//!
//! A transfer notification carries the transfer's own identifier in the same
//! header. It is what makes sending one again after an answer the node could not
//! settle on (still processing, or a state it has no name for) the same
//! notification rather than a second, and a 409 naming the key is read the same
//! way: the registry already holds it.
//!
//! # Unreachable registry
//!
//! If the registry is unreachable (connection refused, DNS failure) the adapter
//! returns an error. It does **not** fabricate a synthetic success: the
//! transactional outbox (`dpp-types::RegistrySyncOutbox`) already
//! guarantees no registration is lost — an unreachable registry simply leaves
//! the outbox row `pending`, visibly, to be retried with backoff. Faking a
//! `Pending` here would let the drain mark an unregistered passport
//! "registered", which is exactly the ghost-as-real dishonesty the honesty
//! invariant forbids.

use std::collections::HashMap;
use std::future::Future;
use std::sync::Arc;

use dpp_common::event_codes;
use dpp_domain::error::DppError;
use dpp_registry::{
    MAX_PASSPORTS_PER_SUBMISSION, Page, RegistryTask, RegistryTaskItem, TASK_ITEMS_PATH_TEMPLATE,
    TASK_PATH_TEMPLATE,
};
use reqwest::Client;
use tokio::sync::{Mutex, RwLock};

use super::config::EuRegistrySyncConfig;
use super::dashboard::FinishedTask;
use super::mapping::url_for;
use super::token::CachedToken;

/// How many finished tasks are kept. A bound, not a tuning knob: it
/// exists so the cache cannot grow with the registry's history.
const FINISHED_TASKS_KEPT: usize = 2_048;

/// HTTP adapter for the EU Central DPP Registry.
///
/// Implements `RegistrySyncPort` (see the `super::mapping` module) by making REST calls
/// to the EU registry API, mapping between domain port types and bridge wire
/// types.
pub struct EuRegistrySync {
    pub(super) client: Client,
    pub(super) config: EuRegistrySyncConfig,
    token_cache: Arc<RwLock<Option<CachedToken>>>,
    /// The tasks the registry has finished with, by task identifier.
    ///
    /// A finished task does not change, so reading one again can only cost a request.
    /// Looking for a submission whose handle was lost reads every finished task's items,
    /// every pass, until it finds the passport; this is what keeps that to the tasks that
    /// are new. An unfinished task is never put here, because it does change.
    finished_tasks: Mutex<HashMap<String, Arc<FinishedTask>>>,
}

impl EuRegistrySync {
    /// Create a new adapter with the given configuration.
    pub fn new(config: EuRegistrySyncConfig) -> Result<Self, DppError> {
        let client = Client::builder()
            .timeout(config.request_timeout)
            .build()
            .map_err(|e| DppError::Internal(format!("HTTP client build failed: {e}")))?;

        Ok(Self {
            client,
            config,
            token_cache: Arc::new(RwLock::new(None)),
            finished_tasks: Mutex::new(HashMap::new()),
        })
    }

    /// One of the operator's tasks, or `None` where the registry has none by that identifier.
    ///
    /// The registry answers only the organisation a task belongs to, so `None` also covers a
    /// task of someone else's.
    pub(super) async fn task(&self, task_id: &str) -> Result<Option<RegistryTask>, DppError> {
        let url = url_for(
            &self.config.endpoint.dashboard_base_url,
            TASK_PATH_TEMPLATE,
            task_id,
        )?;
        match self.with_retry(|| self.get_json(&url, &[], "task")).await {
            Ok(task) => Ok(Some(task)),
            Err(RetryableError::NotFound(_)) => Ok(None),
            Err(e) => Err(e.into_dpp_error()),
        }
    }

    /// A finished task this adapter has already read, if it has.
    pub(super) async fn cached_task(&self, task_id: &str) -> Option<Arc<FinishedTask>> {
        self.finished_tasks.lock().await.get(task_id).cloned()
    }

    /// A task the registry has finished with, together with its items. It is kept once it is
    /// [complete](FinishedTask::is_complete).
    ///
    /// Only for a finished task. The caller checks that, because the items read while the
    /// task is still running are not the ones it will have.
    pub(super) async fn finished_task(
        &self,
        task: RegistryTask,
    ) -> Result<Arc<FinishedTask>, DppError> {
        let url = url_for(
            &self.config.endpoint.dashboard_base_url,
            TASK_ITEMS_PATH_TEMPLATE,
            &task.task_id,
        )?;
        // A submission has at most this many items, and the registry gives as many on a page.
        let query = [
            ("page", "0".to_owned()),
            ("size", MAX_PASSPORTS_PER_SUBMISSION.to_string()),
        ];
        let items: Page<RegistryTaskItem> = self
            .with_retry(|| self.get_json(&url, &query, "task items"))
            .await
            .map_err(RetryableError::into_dpp_error)?;
        let finished = Arc::new(FinishedTask {
            task,
            items: items.content,
        });
        if finished.is_complete() {
            let mut kept = self.finished_tasks.lock().await;
            if kept.len() >= FINISHED_TASKS_KEPT {
                kept.clear();
            }
            kept.insert(finished.task.task_id.clone(), Arc::clone(&finished));
        }
        Ok(finished)
    }

    /// Acquire an OAuth2 access token, using the cache when possible.
    pub(super) async fn get_token(&self) -> Result<String, DppError> {
        use super::token::TokenResponse;

        // Fast path: check cache with read lock.
        {
            let cache = self.token_cache.read().await;
            if let Some(ref cached) = *cache
                && !cached.is_expired()
            {
                return Ok(cached.access_token.clone());
            }
        }

        // Slow path: acquire write lock and fetch a new token.
        let mut cache = self.token_cache.write().await;

        // Double-check — another task may have refreshed while we waited.
        if let Some(ref cached) = *cache
            && !cached.is_expired()
        {
            return Ok(cached.access_token.clone());
        }

        let token_endpoint = self
            .config
            .endpoint
            .token_endpoint
            .as_deref()
            .ok_or_else(|| {
                DppError::Internal("registry endpoint has no token_endpoint configured".into())
            })?;

        let resp = self
            .client
            .post(token_endpoint)
            .form(&[
                ("grant_type", "client_credentials"),
                ("client_id", &self.config.client_id),
                ("client_secret", &self.config.client_secret),
            ])
            .send()
            .await
            .map_err(|e| DppError::Internal(format!("token request failed: {e}")))?;

        if !resp.status().is_success() {
            let status = resp.status().as_u16();
            let body = resp.text().await.unwrap_or_default();
            return Err(DppError::Internal(format!(
                "token endpoint returned {status}: {body}"
            )));
        }

        let token_resp: TokenResponse = resp
            .json()
            .await
            .map_err(|e| DppError::Internal(format!("failed to parse token response: {e}")))?;

        let cached = CachedToken {
            access_token: token_resp.access_token.clone(),
            expires_at: std::time::Instant::now()
                + std::time::Duration::from_secs(token_resp.expires_in),
        };

        let access_token = cached.access_token.clone();
        *cache = Some(cached);

        Ok(access_token)
    }

    /// One authenticated `GET` of `url`, read as JSON.
    ///
    /// A single attempt, classified for [`Self::with_retry`]: connection
    /// failures are `Unreachable`, `429` and `5xx` are retryable, and anything
    /// else that is not a success, a body this node cannot read included, is
    /// fatal. `what` names the call in the messages.
    pub(super) async fn get_json<T: serde::de::DeserializeOwned>(
        &self,
        url: &str,
        query: &[(&str, String)],
        what: &str,
    ) -> Result<T, RetryableError> {
        let token = self
            .get_token()
            .await
            .map_err(|e| RetryableError::Fatal(format!("token acquisition failed: {e}")))?;

        let resp = self
            .client
            .get(url)
            .query(query)
            .bearer_auth(&token)
            .send()
            .await
            .map_err(|e| {
                if e.is_connect() || e.is_timeout() {
                    RetryableError::Unreachable(e.to_string())
                } else {
                    RetryableError::Retryable(e.to_string())
                }
            })?;

        let status = resp.status().as_u16();
        if status == 429 {
            return Err(RetryableError::Retryable("rate limited (429)".into()));
        }
        if (500..600).contains(&status) {
            let body = resp.text().await.unwrap_or_default();
            return Err(RetryableError::Retryable(format!(
                "server error {status}: {}",
                super::mapping::refusal_text(&body)
            )));
        }
        if !resp.status().is_success() {
            let body = resp.text().await.unwrap_or_default();
            let message = format!(
                "{what} failed {status}: {}",
                super::mapping::refusal_text(&body)
            );
            return Err(if status == 404 {
                RetryableError::NotFound(message)
            } else {
                RetryableError::Fatal(message)
            });
        }

        resp.json()
            .await
            .map_err(|e| RetryableError::Fatal(format!("invalid {what} response: {e}")))
    }

    /// Execute an HTTP request with retry logic.
    ///
    /// Retries on 5xx, 429, timeouts, and connection errors.
    /// Returns immediately on 2xx, 4xx (except 429).
    /// Returns the original `RetryableError` variant so callers can
    /// distinguish `Unreachable` from `Fatal` for fallback decisions.
    pub(super) async fn with_retry<F, Fut, T>(&self, operation: F) -> Result<T, RetryableError>
    where
        F: Fn() -> Fut,
        Fut: Future<Output = Result<T, RetryableError>>,
    {
        let mut attempt = 0;
        loop {
            match operation().await {
                Ok(v) => return Ok(v),
                Err(RetryableError::Retryable(msg)) => {
                    attempt += 1;
                    if attempt >= self.config.max_retries {
                        tracing::warn!(
                            code = event_codes::REGISTRY_SYNC_FAILED,
                            attempt,
                            error = %msg,
                            "EU registry request failed after max retries"
                        );
                        return Err(RetryableError::Retryable(format!(
                            "EU registry request failed after {attempt} attempts: {msg}"
                        )));
                    }
                    let delay = self.config.retry_base_delay * 2u32.pow(attempt - 1);
                    tracing::warn!(
                        code = event_codes::REGISTRY_SYNC_FAILED,
                        attempt,
                        max = self.config.max_retries,
                        delay_ms = delay.as_millis() as u64,
                        error = %msg,
                        "retrying EU registry request"
                    );
                    tokio::time::sleep(delay).await;
                }
                Err(RetryableError::Unreachable(msg)) => {
                    tracing::warn!(
                        code = event_codes::REGISTRY_SYNC_FAILED,
                        error = %msg,
                        "EU registry unreachable"
                    );
                    return Err(RetryableError::Unreachable(msg));
                }
                Err(e @ (RetryableError::Fatal(_) | RetryableError::NotFound(_))) => {
                    return Err(e);
                }
            }
        }
    }
}

/// Internal error type for retry classification.
pub(super) enum RetryableError {
    /// Transient — can be retried (5xx, 429, timeout).
    Retryable(String),
    /// Registry is unreachable (DNS failure, connection refused).
    Unreachable(String),
    /// The registry has nothing by the identifier asked for (404).
    NotFound(String),
    /// Any other client error (4xx except 429), which a retry does not change.
    Fatal(String),
}

impl RetryableError {
    pub(super) fn into_dpp_error(self) -> DppError {
        match self {
            Self::Retryable(m) => DppError::Internal(format!("EU registry transient failure: {m}")),
            Self::Unreachable(m) => DppError::Internal(format!("EU registry unreachable: {m}")),
            Self::NotFound(m) | Self::Fatal(m) => DppError::Internal(m),
        }
    }
}
