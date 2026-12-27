//! API key types and repository port.

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use dpp_domain::DppError;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Authorization scope granted to an API key.
///
/// Before scopes, every key was implicitly full-admin: a single leaked key could
/// mint further keys (persistence) and revoke the operator's own keys (lockout).
/// Scopes give operators a least-privilege path for integration/partner keys.
///
/// - `Read`  — read-only access (GET passport/operator/key listings).
/// - `Write` — passport lifecycle (create/update/publish/suspend/retire) but
///   NOT key management or operator-config mutation.
/// - `Admin` — everything, including `/api-keys` and operator-config `PATCH`.
///
/// The `#[default]` is `Admin`: creating a key without specifying a scope (the
/// bootstrap key, or an omitted `scope` in a create request) is fully capable.
/// A NULL/empty `scopes` *column*, by contrast, fails closed to `Read` (see
/// [`ApiKeyScope::from_scopes`]) — only an explicit `admin` grants admin.
/// Issue `Write`/`Read` keys to integrations.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ApiKeyScope {
    Read,
    Write,
    #[default]
    Admin,
}

impl ApiKeyScope {
    /// Whether this scope authorizes administrative actions: API-key management
    /// (`/api-keys` create/list/revoke) and operator-config mutation.
    #[must_use]
    pub fn is_admin(self) -> bool {
        matches!(self, ApiKeyScope::Admin)
    }

    /// Whether this scope authorizes passport writes (create/update/lifecycle).
    #[must_use]
    pub fn can_write(self) -> bool {
        matches!(self, ApiKeyScope::Write | ApiKeyScope::Admin)
    }

    /// Stable lowercase token used for the `scopes` DB column.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            ApiKeyScope::Read => "read",
            ApiKeyScope::Write => "write",
            ApiKeyScope::Admin => "admin",
        }
    }

    /// Collapse the DB `scopes TEXT[]` array into the effective (highest) scope.
    ///
    /// **Fails closed:** an empty/NULL array or any unrecognized scope string
    /// maps to the least-privilege `Read`, never `Admin`. The service always
    /// writes an explicit single-element scope, so a NULL/empty column only
    /// arises from a legacy pre-scope row or a manual edit — neither of which
    /// should silently grant admin. Reading the highest recognized privilege
    /// present keeps this robust to manual multi-element edits.
    #[must_use]
    pub fn from_scopes(scopes: &[String]) -> Self {
        if scopes.iter().any(|s| s == "admin") {
            ApiKeyScope::Admin
        } else if scopes.iter().any(|s| s == "write") {
            ApiKeyScope::Write
        } else {
            ApiKeyScope::Read
        }
    }
}

/// API key metadata as returned by list/get endpoints.
///
/// The plaintext secret is never stored or retrievable after creation;
/// only the prefix (for display/lookup) and a SHA-256 hash (for auth) are kept.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ApiKey {
    /// Unique identifier for this key.
    pub id: Uuid,
    /// Human-readable name assigned at creation (e.g. `"CI pipeline"`).
    pub name: String,
    /// First 8 characters of the key secret, stored in plain-text for display/lookup.
    pub key_prefix: String,
    /// Whether the key can currently be used for authentication.
    pub is_active: bool,
    /// Authorization scope. Defaults to `Admin` for pre-scope keys.
    #[serde(default)]
    pub scope: ApiKeyScope,
    /// When the key was issued.
    pub created_at: DateTime<Utc>,
    /// Last successful authentication with this key.
    pub last_used_at: Option<DateTime<Utc>>,
    /// Optional hard expiry after which the key is rejected regardless of `is_active`.
    pub expires_at: Option<DateTime<Utc>>,
}

/// Internal record pairing the public `ApiKey` metadata with its stored hash.
///
/// The hash is the SHA-256 of the full key secret; the secret itself is never
/// stored or retrievable. This type only crosses the DAL boundary — it is never
/// serialised to an API response.
pub struct ApiKeyRecord {
    pub key: ApiKey,
    /// SHA-256 hex of the full key secret.
    pub key_hash: String,
}

/// Response returned when a new key is created — includes the one-time plaintext secret.
///
/// `Serialize` is intentional and must stay: this is the one response that
/// carries the plaintext key, and the caller cannot get it again. `Debug` is
/// implemented by hand, because printing the same value into a log is not the
/// same thing at all — it turns a shown-once secret into a stored-forever one.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CreatedApiKeyResponse {
    /// Key metadata (same shape as what future GET requests return).
    pub key: ApiKey,
    /// The full plaintext key secret. Shown once; store it securely.
    pub secret: String,
}

impl std::fmt::Debug for CreatedApiKeyResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CreatedApiKeyResponse")
            .field("key", &self.key)
            .field("secret", &"[redacted]")
            .finish()
    }
}

/// Request body for `POST /api/v1/api-keys`.
#[derive(Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CreateApiKeyRequest {
    /// Human-readable name for the key (e.g. `"CI pipeline"`, `"Mobile app"`).
    pub name: String,
    /// Optional hard expiry date. `None` = never expires.
    pub expires_at: Option<DateTime<Utc>>,
    /// Scope to grant. Omitted = `Admin` (backward compatible). Set
    /// `"write"` or `"read"` for least-privilege integration keys.
    #[serde(default)]
    pub scope: Option<ApiKeyScope>,
}

/// Port trait for API key persistence.
#[async_trait]
pub trait ApiKeyRepository: Send + Sync {
    /// List all active (non-revoked, non-expired) keys.
    async fn list_active(&self) -> Result<Vec<ApiKey>, DppError>;

    /// Look up an active key by its prefix for auth. Returns `None` if no active
    /// key with this prefix exists (expired or revoked keys are excluded).
    async fn find_active_by_prefix(&self, prefix: &str) -> Result<Option<ApiKeyRecord>, DppError>;

    /// Look up a key by prefix regardless of active/expiry status.
    ///
    /// Used only as a diagnostic fallback to distinguish expired vs revoked vs unknown.
    async fn find_any_by_prefix(&self, prefix: &str) -> Result<Option<ApiKey>, DppError>;

    /// Persist a newly-created key record.
    async fn create(&self, record: ApiKeyRecord) -> Result<ApiKey, DppError>;

    /// Revoke a key by id. Returns `true` if the key existed and was revoked.
    async fn revoke(&self, id: Uuid) -> Result<bool, DppError>;

    /// Record that `id` was just used to authenticate, at most once per
    /// `not_within`.
    ///
    /// `last_used_at` is the signal an operator revokes a stale key on, and it
    /// was returned by the API while nothing ever wrote it — the column was read
    /// in three queries, set to `None` at every construction site, and the only
    /// `UPDATE` on the table deactivates a key.
    ///
    /// Throttled because this is the authentication hot path: every request with
    /// a Bearer key would otherwise take a row write. "When was this last used"
    /// does not need second precision to answer "is anyone still using it", so
    /// the write is skipped while the stored value is already recent.
    ///
    /// Best-effort by contract: an implementation that fails here must not fail
    /// the request. Authentication has already succeeded at the point it is
    /// called, and refusing a valid credential because a bookkeeping write
    /// failed would trade a real capability for a diagnostic one.
    async fn touch_last_used(&self, id: Uuid, not_within: chrono::Duration)
    -> Result<(), DppError>;
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scopes(vals: &[&str]) -> Vec<String> {
        vals.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn from_scopes_fails_closed_to_read() {
        // Empty/NULL, unrecognized, and wrong-case values must all fail closed.
        assert_eq!(ApiKeyScope::from_scopes(&[]), ApiKeyScope::Read);
        assert_eq!(
            ApiKeyScope::from_scopes(&scopes(&["superuser"])),
            ApiKeyScope::Read
        );
        assert_eq!(
            ApiKeyScope::from_scopes(&scopes(&["ADMIN"])), // not the literal "admin"
            ApiKeyScope::Read
        );
    }

    /// What each scope may do, and that its stored name reads back as the same scope.
    #[test]
    fn each_scope_grants_what_it_says_and_no_more() {
        for (scope, name, writes, administers) in [
            (ApiKeyScope::Read, "read", false, false),
            (ApiKeyScope::Write, "write", true, false),
            (ApiKeyScope::Admin, "admin", true, true),
        ] {
            assert_eq!(scope.can_write(), writes, "{name}");
            assert_eq!(scope.is_admin(), administers, "{name}");
            assert_eq!(scope.as_str(), name);
            assert_eq!(ApiKeyScope::from_scopes(&scopes(&[name])), scope);
            assert_eq!(serde_json::to_value(scope).unwrap(), name);
        }
    }

    #[test]
    fn from_scopes_recognizes_known_values_highest_wins() {
        assert_eq!(
            ApiKeyScope::from_scopes(&scopes(&["read"])),
            ApiKeyScope::Read
        );
        assert_eq!(
            ApiKeyScope::from_scopes(&scopes(&["write"])),
            ApiKeyScope::Write
        );
        assert_eq!(
            ApiKeyScope::from_scopes(&scopes(&["admin"])),
            ApiKeyScope::Admin
        );
        // Highest recognized privilege present wins.
        assert_eq!(
            ApiKeyScope::from_scopes(&scopes(&["read", "admin"])),
            ApiKeyScope::Admin
        );
        assert_eq!(
            ApiKeyScope::from_scopes(&scopes(&["read", "write"])),
            ApiKeyScope::Write
        );
    }

    /// The plaintext key is shown once, in the create response. `Debug` must not
    /// turn that into a permanent copy in the logs — while `Serialize`, which is
    /// how the caller legitimately receives it, must keep working.
    #[test]
    fn new_api_key_debug_redacts_but_serialize_does_not() {
        let new_key = CreatedApiKeyResponse {
            key: ApiKey {
                id: Uuid::now_v7(),
                name: "CI pipeline".into(),
                key_prefix: "odal_sk_abcd".into(),
                is_active: true,
                scope: ApiKeyScope::Read,
                created_at: Utc::now(),
                last_used_at: None,
                expires_at: None,
            },
            secret: "odal_sk_plaintext_must_not_leak".into(),
        };

        let rendered = format!("{new_key:?}");
        assert!(
            !rendered.contains("odal_sk_plaintext_must_not_leak"),
            "Debug leaked the plaintext key: {rendered}"
        );
        assert!(rendered.contains("CI pipeline"), "{rendered}");

        // The wire response is unchanged — this is the one place the secret is
        // meant to travel, and redacting it there would break key creation.
        let json = serde_json::to_value(&new_key).expect("serialises");
        assert_eq!(json["secret"], "odal_sk_plaintext_must_not_leak");
    }
}
