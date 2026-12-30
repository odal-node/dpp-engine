//! `ApiKeyService` — lifecycle management for operator API keys.

use std::sync::Arc;

use base64::Engine as _;
use chrono::{DateTime, Utc};
use rand::Rng;
use sha2::{Digest, Sha256};
use uuid::Uuid;

use dpp_domain::error::DppError;
use dpp_types::api_key::{
    ApiKey, ApiKeyRecord, ApiKeyRepository, ApiKeyScope, CreatedApiKeyResponse,
};

pub(crate) const KEY_PREFIX: &str = "odal_sk_";
const KEY_ENTROPY_BYTES: usize = 24;

/// Number of leading characters of a secret stored as its lookup prefix.
/// Must be identical on the storage side (here) and the lookup side
/// (`ApiKeyAuthProvider`) — otherwise the exact-match prefix query never hits.
const KEY_PREFIX_LEN: usize = KEY_PREFIX.len() + 4;

/// Derive the indexed lookup prefix from a full API-key secret.
///
/// Both key creation and authentication MUST use this function so the stored
/// prefix and the query prefix always have the same length.
pub fn lookup_prefix(secret: &str) -> String {
    secret.chars().take(KEY_PREFIX_LEN).collect()
}

/// Application service for API key lifecycle: create, list, and revoke.
///
/// Only the SHA-256 hash of each secret is stored — the plaintext is returned
/// once at creation time and never held again.
pub struct ApiKeyService {
    pub repo: Arc<dyn ApiKeyRepository>,
}

impl ApiKeyService {
    /// Construct with the given repository adapter.
    pub fn new(repo: Arc<dyn ApiKeyRepository>) -> Self {
        Self { repo }
    }

    /// Return all active (non-revoked) API keys without secrets.
    pub async fn list(&self) -> Result<Vec<ApiKey>, DppError> {
        self.repo.list_active().await
    }

    /// Generate and persist a new API key, returning the plaintext secret.
    ///
    /// The `secret` field in [`CreatedApiKeyResponse`] is the **only** opportunity to
    /// retrieve the plaintext — it is not stored and cannot be recovered.
    ///
    /// # Errors
    ///
    /// Returns `DppError::Validation` if `name` is blank.
    pub async fn create(
        &self,
        name: &str,
        scope: ApiKeyScope,
        expires_at: Option<DateTime<Utc>>,
    ) -> Result<CreatedApiKeyResponse, DppError> {
        let name = name.trim();
        if name.is_empty() {
            return Err(DppError::Validation("API key name is required".into()));
        }

        let secret = generate_secret();
        let key_hash = hex::encode(Sha256::digest(secret.as_bytes()));
        let key_prefix = lookup_prefix(&secret);

        let key = ApiKey {
            id: Uuid::now_v7(),
            name: name.to_owned(),
            key_prefix,
            is_active: true,
            scope,
            created_at: Utc::now(),
            last_used_at: None,
            expires_at,
        };

        let stored = self
            .repo
            .create(ApiKeyRecord {
                key: key.clone(),
                key_hash,
            })
            .await?;

        Ok(CreatedApiKeyResponse {
            key: stored,
            secret,
        })
    }

    /// Revoke a key by id.
    ///
    /// # Errors
    ///
    /// Returns `DppError::NotFound` if `id` does not match an active key.
    pub async fn revoke(&self, id: Uuid) -> Result<(), DppError> {
        let revoked = self.repo.revoke(id).await?;
        if !revoked {
            return Err(DppError::NotFound(id.to_string()));
        }
        Ok(())
    }
}

pub(crate) fn generate_secret() -> String {
    let mut buf = [0u8; KEY_ENTROPY_BYTES];
    rand::rand_core::UnwrapErr(rand::rngs::SysRng).fill_bytes(&mut buf);
    let random = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(buf);
    format!("{KEY_PREFIX}{random}")
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use async_trait::async_trait;
    use chrono::{Duration, Utc};
    use dpp_domain::DppError;
    use dpp_types::api_key::{
        ApiKey, ApiKeyRecord, ApiKeyRepository, ApiKeyScope, CreatedApiKeyResponse,
    };
    use sha2::Digest as _;
    use uuid::Uuid;

    use super::{ApiKeyService, generate_secret, lookup_prefix};

    #[derive(Default)]
    struct MemoryApiKeys {
        listed: Mutex<Vec<ApiKey>>,
        created: Mutex<Option<ApiKeyRecord>>,
        revoke_result: bool,
    }

    #[async_trait]
    impl ApiKeyRepository for MemoryApiKeys {
        async fn list_active(&self) -> Result<Vec<ApiKey>, DppError> {
            Ok(self.listed.lock().unwrap().clone())
        }

        async fn find_active_by_prefix(&self, _: &str) -> Result<Option<ApiKeyRecord>, DppError> {
            Ok(None)
        }

        async fn find_any_by_prefix(&self, _: &str) -> Result<Option<ApiKey>, DppError> {
            Ok(None)
        }

        async fn create(&self, record: ApiKeyRecord) -> Result<ApiKey, DppError> {
            let key = record.key.clone();
            *self.created.lock().unwrap() = Some(record);
            Ok(key)
        }

        async fn revoke(&self, _: Uuid) -> Result<bool, DppError> {
            Ok(self.revoke_result)
        }

        async fn touch_last_used(&self, _: Uuid, _: Duration) -> Result<(), DppError> {
            Ok(())
        }
    }

    fn key(id: Uuid) -> ApiKey {
        ApiKey {
            id,
            name: "CI pipeline".into(),
            key_prefix: lookup_prefix(&generate_secret()),
            is_active: true,
            scope: ApiKeyScope::Read,
            created_at: Utc::now(),
            last_used_at: None,
            expires_at: None,
        }
    }

    fn service(repo: &Arc<MemoryApiKeys>) -> ApiKeyService {
        ApiKeyService::new(Arc::clone(repo) as Arc<dyn ApiKeyRepository>)
    }

    #[test]
    fn lookup_prefix_takes_the_configured_leading_characters() {
        let secret = generate_secret();
        assert_eq!(lookup_prefix(&secret), secret[.."odal_sk_".len() + 4]);
    }

    #[test]
    fn generated_secret_has_the_prefix_and_full_entropy_encoding() {
        let secret = generate_secret();

        assert!(secret.starts_with("odal_sk_"));
        assert_eq!(secret.len(), "odal_sk_".len() + 32);
        assert!(!secret.contains('='));
    }

    #[tokio::test]
    async fn create_returns_the_secret_once_and_persists_only_its_hash() {
        let repo = Arc::new(MemoryApiKeys::default());
        let service = service(&repo);

        let response: CreatedApiKeyResponse = service
            .create("  release bot  ", ApiKeyScope::Write, None)
            .await
            .expect("a named key can be created");

        assert_eq!(response.key.name, "release bot");
        assert_eq!(response.key.scope, ApiKeyScope::Write);
        assert_eq!(response.key.key_prefix, lookup_prefix(&response.secret));
        assert!(response.secret.starts_with("odal_sk_"));
        assert_eq!(response.secret.len(), "odal_sk_".len() + 32);

        let created = repo.created.lock().unwrap();
        let record = created.as_ref().expect("the repository received the key");
        assert_ne!(record.key_hash, response.secret);
        assert_eq!(
            record.key_hash,
            hex::encode(sha2::Sha256::digest(response.secret.as_bytes()))
        );
    }

    #[tokio::test]
    async fn list_returns_repository_keys_and_revoke_requires_an_active_match() {
        let id = Uuid::now_v7();
        let repo = Arc::new(MemoryApiKeys {
            listed: Mutex::new(vec![key(id)]),
            ..MemoryApiKeys::default()
        });
        let service = service(&repo);

        let listed = service.list().await.expect("the list succeeds");
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].id, id);

        assert!(service.revoke(id).await.is_err());

        let repo = Arc::new(MemoryApiKeys {
            revoke_result: true,
            ..MemoryApiKeys::default()
        });
        let configured = ApiKeyService::new(Arc::clone(&repo) as Arc<dyn ApiKeyRepository>);
        assert!(configured.revoke(id).await.is_ok());
    }
}
