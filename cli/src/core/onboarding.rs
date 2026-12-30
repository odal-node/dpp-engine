//! Operator onboarding actions: bootstrap, node state, and API-key/operator management.

use anyhow::{Context, Result, bail};
use reqwest::StatusCode;
use serde_json::json;

use super::types::{
    ApiKeyEntry, BootstrapParams, BootstrapResult, KeyCreateParams, KeyCreateResult,
    KeyRevokeParams, NodeState, OperatorUpdateParams, SigningKeyRotateParams, SigningKeyRotation,
    WhoAmI,
};
use crate::{
    config::Config,
    http::{OdalClient, describe_error, idempotency_key},
};
use uuid::Uuid;

/// What `odal key create` says when the node confirms the key's secret was already
/// delivered to an earlier attempt.
const KEY_CREATE_REPLAYED: &str = "This key was already created by an earlier attempt with the same `--idempotency-key`, \
     and its secret cannot be shown again. Run `odal key list`, revoke the orphaned key \
     with `odal key revoke <id>`, then create it again with `odal key create` and a new \
     `--idempotency-key`.";

/// What `odal bootstrap` says in the same case. The orphaned key is still active,
/// so the node reads as bootstrapped and `--force` is what mints another key. That
/// key takes a new name, and it is saved to this profile, so no API key is needed
/// to run the command: only the admin credential. `key_name` is the key that was
/// orphaned, which is `cli-bootstrap` for a first bootstrap and a suffixed name for
/// a forced one, so the key named for revoking is the one whose secret was lost.
fn bootstrap_replayed(key_name: &str) -> String {
    format!(
        "The first API key was already created by an earlier bootstrap with the same \
         `--idempotency-key`, and its secret cannot be shown again. Run `odal bootstrap --force` \
         with a new `--idempotency-key`, or none: it mints another key under a new name and saves \
         it to this profile, using the admin credential. Then run `odal key list` and \
         `odal key revoke <id>` to retire the orphaned `{key_name}` key."
    )
}

/// The name `action_bootstrap` gives the key it mints. A bootstrap without
/// `--force` keeps `cli-bootstrap`. One with it mints an additional key, which
/// needs a name no earlier key holds: key names are unique and a revoked key keeps
/// its name. The suffix comes from `--idempotency-key` when one was given, so a
/// keyed retry sends the same name, and from a time-ordered id when none was.
///
/// `additional` is the `--force` flag as typed, never what the node reports. The
/// name is part of the body the node fingerprints, and the node's state changes
/// once the first request lands: a name that followed it would differ on the retry
/// of a request whose response was lost.
pub fn bootstrap_key_name(additional: bool) -> String {
    if !additional {
        return "cli-bootstrap".to_owned();
    }
    let suffix = match idempotency_key() {
        Some(key) => Uuid::new_v5(
            &Uuid::NAMESPACE_OID,
            format!("odal-cli-bootstrap:{key}").as_bytes(),
        ),
        None => Uuid::now_v7(),
    };
    format!("cli-bootstrap-{suffix}")
}

fn parse_api_key_secret(response: &serde_json::Value, replayed: &str) -> Result<String> {
    if response
        .get("secretAlreadyDelivered")
        .and_then(serde_json::Value::as_bool)
        == Some(true)
    {
        bail!("{replayed}");
    }
    response
        .get("secret")
        .and_then(|secret| secret.as_str())
        .context("response did not include a plaintext secret")
        .map(str::to_owned)
}

/// The node answered a state read with a failure status. Kept as a type so a
/// caller can tell a credential the node turned down from a node that did not
/// answer at all.
#[derive(Debug)]
pub struct NodeStateRejected {
    pub status: StatusCode,
    detail: String,
}

impl std::fmt::Display for NodeStateRejected {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "failed to read node state: {}", self.detail)
    }
}

impl std::error::Error for NodeStateRejected {}

/// Read the node's setup state — whether it has been claimed (≥1 API key) and
/// whether the operator identity is complete. Used to keep bootstrap idempotent.
/// Works with either an API-key client or a local-admin client.
pub async fn action_node_state(client: &OdalClient, cfg: &Config) -> Result<NodeState> {
    let url = format!("{}/api/v1/node/state", cfg.vault_url);
    let (status, body) = client.get(&url).await?;
    if !status.is_success() {
        return Err(NodeStateRejected {
            status,
            detail: describe_error(status, &body),
        }
        .into());
    }
    let v: serde_json::Value =
        serde_json::from_str(&body).context("could not parse node state response")?;
    Ok(NodeState {
        bootstrapped: v
            .get("bootstrapped")
            .and_then(|b| b.as_bool())
            .unwrap_or(false),
        operator_complete: v
            .get("operatorComplete")
            .and_then(|b| b.as_bool())
            .unwrap_or(false),
        // `profile`, `trustMode` and `rulesetVersion` are omitted entirely by a
        // node that resolves no trust ports. Absent means "not reported", which
        // is deliberately not the same as "nothing is a ghost".
        profile: v.get("profile").and_then(|p| p.as_str()).map(str::to_owned),
        trust_mode: v
            .get("trustMode")
            .and_then(|t| t.as_object())
            .map(|map| {
                map.iter()
                    .filter_map(|(port, mode)| Some((port.clone(), mode.as_str()?.to_owned())))
                    .collect()
            })
            .unwrap_or_default(),
        ruleset_version: v
            .get("rulesetVersion")
            .and_then(|r| r.as_str())
            .map(str::to_owned),
    })
}

/// `GET /api/v1/whoami` — what the presented credential actually is.
///
/// The only route a `read`-scoped key can use to learn it is read-only:
/// `key list` requires `admin`, so without this a least-privilege credential
/// discovers its own limits by having a write rejected.
pub async fn action_whoami(client: &OdalClient, cfg: &Config) -> Result<WhoAmI> {
    let url = format!("{}/api/v1/whoami", cfg.vault_url);
    let (status, body) = client.get(&url).await?;
    if !status.is_success() {
        bail!("failed to read whoami: {}", describe_error(status, &body));
    }
    let v: serde_json::Value =
        serde_json::from_str(&body).context("could not parse whoami response")?;
    Ok(WhoAmI {
        user_id: v
            .get("userId")
            .and_then(|s| s.as_str())
            .unwrap_or("unknown")
            .to_owned(),
        scope: v
            .get("scope")
            .and_then(|s| s.as_str())
            .unwrap_or("unknown")
            .to_owned(),
        key_id: v.get("keyId").and_then(|s| s.as_str()).map(str::to_owned),
    })
}

/// Optionally patch operator identity (only the fields provided) and mint the
/// first API key. The caller is responsible for resolving admin credentials,
/// gathering fields, and guarding against re-bootstrapping a claimed node.
/// Returns the plaintext API key — the caller persists it to config.
pub async fn action_bootstrap(
    params: &BootstrapParams,
    admin_client: &OdalClient,
    cfg: &Config,
    key_name: &str,
) -> Result<BootstrapResult> {
    let mut patch = json!({});
    if let Some(v) = &params.legal_name {
        patch["legalName"] = json!(v);
    }
    if let Some(v) = &params.country {
        patch["country"] = json!(v);
    }
    if let Some(v) = &params.address {
        patch["address"] = json!(v);
    }
    if let Some(v) = &params.contact_email {
        patch["contactEmail"] = json!(v);
    }
    if let Some(d) = &params.did_web_url {
        patch["didWebUrl"] = json!(d);
    }

    // Only PATCH the operator if at least one identity field was supplied —
    // bootstrap's required job is just minting the first key.
    if patch.as_object().is_some_and(|o| !o.is_empty()) {
        let op_url = format!("{}/api/v1/operator", cfg.vault_url);
        let (status, body) = admin_client.patch_json(&op_url, &patch).await?;
        if !status.is_success() {
            bail!(
                "operator setup failed against {op_url}: {}",
                describe_error(status, &body)
            );
        }
    }

    let key_url = format!("{}/api/v1/api-keys", cfg.vault_url);
    let (status, body) = admin_client
        .post_json_creating(&key_url, &json!({ "name": key_name }))
        .await?;
    if !status.is_success() {
        bail!("API key creation failed: {}", describe_error(status, &body));
    }

    let parsed: serde_json::Value =
        serde_json::from_str(&body).context("could not parse api-key response")?;
    let secret = parse_api_key_secret(&parsed, &bootstrap_replayed(key_name))?;

    Ok(BootstrapResult { api_key: secret })
}

/// Fetch the current operator configuration from the vault.
pub async fn action_operator_show(client: &OdalClient, cfg: &Config) -> Result<serde_json::Value> {
    let url = format!("{}/api/v1/operator", cfg.vault_url);
    let (status, body) = client.get(&url).await?;
    if !status.is_success() {
        bail!(
            "failed to fetch operator config: {}",
            describe_error(status, &body)
        );
    }
    Ok(serde_json::from_str(&body).unwrap_or(serde_json::Value::String(body)))
}

/// Merge-patch operator fields. Returns `Ok(())` on success.
/// The caller validates that at least one field is set before calling.
pub async fn action_operator_set(
    params: &OperatorUpdateParams,
    client: &OdalClient,
    cfg: &Config,
) -> Result<()> {
    let mut patch = json!({});
    if let Some(v) = &params.legal_name {
        patch["legalName"] = json!(v);
    }
    if let Some(v) = &params.trade_name {
        patch["tradeName"] = json!(v);
    }
    if let Some(v) = &params.address {
        patch["address"] = json!(v);
    }
    if let Some(v) = &params.country {
        patch["country"] = json!(v);
    }
    if let Some(v) = &params.contact_email {
        patch["contactEmail"] = json!(v);
    }
    if let Some(v) = &params.did_web_url {
        patch["didWebUrl"] = json!(v);
    }
    if let Some(v) = params.retention_policy_days {
        patch["retentionPolicyDays"] = json!(v);
    }
    if let Some(v) = &params.responsibility {
        patch["responsibility"] = serde_json::to_value(v)?;
    }

    let url = format!("{}/api/v1/operator", cfg.vault_url);
    let (status, body) = client.patch_json(&url, &patch).await?;
    if !status.is_success() {
        bail!("operator update failed: {}", describe_error(status, &body));
    }
    Ok(())
}

/// Create a new API key and return the plaintext secret (shown once).
pub async fn action_key_create(
    params: &KeyCreateParams,
    client: &OdalClient,
    cfg: &Config,
) -> Result<KeyCreateResult> {
    let url = format!("{}/api/v1/api-keys", cfg.vault_url);
    let (status, body) = client
        .post_json_creating(&url, &json!({ "name": params.name, "scope": params.scope }))
        .await?;
    if !status.is_success() {
        bail!("key creation failed: {}", describe_error(status, &body));
    }
    let parsed: serde_json::Value =
        serde_json::from_str(&body).context("could not parse response")?;
    let secret = parse_api_key_secret(&parsed, KEY_CREATE_REPLAYED)?;
    Ok(KeyCreateResult {
        secret,
        name: params.name.clone(),
        scope: params.scope.clone(),
    })
}

/// List API keys (prefix only; secrets are never returned by the vault).
pub async fn action_key_list(client: &OdalClient, cfg: &Config) -> Result<Vec<ApiKeyEntry>> {
    let url = format!("{}/api/v1/api-keys", cfg.vault_url);
    let (status, body) = client.get(&url).await?;
    if !status.is_success() {
        bail!("failed to list keys: {}", describe_error(status, &body));
    }
    let arr: Vec<serde_json::Value> = serde_json::from_str(&body)
        .unwrap_or(serde_json::Value::Null)
        .as_array()
        .cloned()
        .unwrap_or_default();

    Ok(arr
        .iter()
        .map(|k| ApiKeyEntry {
            id: k
                .get("id")
                .and_then(|v| v.as_str())
                .unwrap_or("-")
                .to_owned(),
            name: k
                .get("name")
                .and_then(|v| v.as_str())
                .unwrap_or("-")
                .to_owned(),
            prefix: k
                .get("keyPrefix")
                .and_then(|v| v.as_str())
                .unwrap_or("-")
                .to_owned(),
            is_active: k.get("isActive").and_then(|v| v.as_bool()).unwrap_or(false),
        })
        .collect())
}

/// Rotate the key the node signs with. Not an API key: those are `/api-keys`.
///
/// Sent as a keyed request, so a retry of one invocation under `--idempotency-key`
/// gets the first answer and not a second rotation.
pub async fn action_signing_key_rotate(
    params: &SigningKeyRotateParams,
    client: &OdalClient,
    cfg: &Config,
) -> Result<SigningKeyRotation> {
    if params.compromised && params.algorithm.is_some() {
        bail!("a compromise rotation keeps the current algorithm; omit --algorithm");
    }
    let url = format!("{}/api/v1/signing-key/rotate", cfg.vault_url);
    let request = match (&params.algorithm, params.compromised) {
        (Some(algorithm), false) => json!({ "algorithm": algorithm }),
        (None, true) => json!({ "compromised": true }),
        (None, false) => json!({}),
        (Some(_), true) => unreachable!("checked above"),
    };
    // No answer is not a refusal. Unless the connection was never made, the node may
    // have rotated before the answer was lost, and a second run without the first
    // one's key rotates again.
    let (status, body) = client
        .post_json_creating(&url, &request)
        .await
        .map_err(|e| {
            if !crate::http::may_have_reached_the_node(&e) {
                return e;
            }
            let next = if crate::http::idempotency_key_given() {
                "Run the same command with the same --idempotency-key within 24 hours: the \
                 node answers it with the first answer and does not rotate twice. Past 24 \
                 hours, check the node's DID document first: the node no longer holds the key"
            } else {
                "Check the node's DID document before running this again: another run \
                 rotates again"
            };
            e.context(format!(
                "no answer came back, so the signing key may have been rotated. {next}"
            ))
        })?;
    if !status.is_success() {
        bail!(
            "signing key rotation failed: {}",
            describe_error(status, &body)
        );
    }
    // The node has rotated by now. An answer this cannot read must not read as a
    // refusal, or the operator reruns the command and rotates twice.
    let unreadable = "the node answered, but not in a form this CLI reads. The signing key may \
                      have been rotated: check the node's DID document before running this again";
    let parsed: serde_json::Value = serde_json::from_str(&body).context(unreadable)?;
    let text = |field: &str| -> Result<String> {
        parsed
            .get(field)
            .and_then(|v| v.as_str())
            .map(str::to_owned)
            .with_context(|| format!("the node's answer has no `{field}`. {unreadable}"))
    };
    Ok(SigningKeyRotation {
        key_id: text("keyId")?,
        algorithm: text("algorithm")?,
        previous_key_id: text("previousKeyId")?,
        previous_algorithm: text("previousAlgorithm")?,
        compromised: params.compromised,
        key_store_holds_ec_key: parsed
            .get("keyStoreHoldsEcKey")
            .and_then(|v| v.as_bool())
            .with_context(|| {
                format!("the node's answer has no `keyStoreHoldsEcKey`. {unreadable}")
            })?,
    })
}

/// Revoke an API key by id.
pub async fn action_key_revoke(
    params: &KeyRevokeParams,
    client: &OdalClient,
    cfg: &Config,
) -> Result<()> {
    let url = format!("{}/api/v1/api-keys/{}", cfg.vault_url, params.id);
    let (status, body) = client.delete(&url).await?;
    if !status.is_success() {
        bail!("revoke failed: {}", describe_error(status, &body));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{
        KEY_CREATE_REPLAYED, bootstrap_key_name, bootstrap_replayed, parse_api_key_secret,
    };
    use serde_json::json;

    #[test]
    fn api_key_secret_is_parsed() {
        let key = crate::test_support::new_api_key();
        assert_eq!(
            parse_api_key_secret(&json!({ "secret": key }), KEY_CREATE_REPLAYED).unwrap(),
            key
        );
    }

    #[test]
    fn replayed_api_key_secret_explains_recovery() {
        let error = parse_api_key_secret(
            &json!({
                "secretAlreadyDelivered": true,
                "secret": "must-not-be-used",
            }),
            KEY_CREATE_REPLAYED,
        )
        .expect_err("a replay never returns a plaintext secret");
        let message = format!("{error:#}");
        assert!(message.contains("already"), "{message}");
        assert!(message.contains("odal key list"), "{message}");
        assert!(message.contains("odal key revoke"), "{message}");
        assert!(message.contains("odal key create"), "{message}");
    }

    /// The orphaned key is active, so `--force` is the way to mint another, and it
    /// needs no API key: the message must name it and not the admin-credential curl.
    #[test]
    fn a_replayed_bootstrap_says_how_to_mint_another_key() {
        let error = parse_api_key_secret(
            &json!({"secretAlreadyDelivered": true}),
            &bootstrap_replayed("cli-bootstrap"),
        )
        .expect_err("a replay never returns a plaintext secret");
        let message = format!("{error:#}");
        assert!(message.contains("odal bootstrap --force"), "{message}");
        assert!(message.contains("odal key revoke"), "{message}");
        assert!(!message.contains("odal key create"), "{message}");
        assert!(!message.contains("curl"), "{message}");
    }

    /// A forced bootstrap that loses its response orphans a suffixed key. Naming
    /// `cli-bootstrap` there would send the operator to revoke the working first key
    /// and leave the orphan active.
    #[test]
    fn a_replayed_bootstrap_names_the_key_that_was_orphaned() {
        let orphan = "cli-bootstrap-0198f000-0000-7000-8000-0000000000cc";
        let message = bootstrap_replayed(orphan);
        assert!(message.contains(&format!("`{orphan}`")), "{message}");
        assert!(!message.contains("`cli-bootstrap` key"), "{message}");
        assert!(bootstrap_replayed("cli-bootstrap").contains("`cli-bootstrap` key"));
    }

    #[test]
    fn the_first_bootstrap_key_keeps_its_name() {
        assert_eq!(bootstrap_key_name(false), "cli-bootstrap");
    }

    #[test]
    fn an_additional_bootstrap_key_gets_a_name_of_its_own() {
        let name = bootstrap_key_name(true);
        assert!(name.starts_with("cli-bootstrap-"), "{name}");
        assert_ne!(name, "cli-bootstrap");
    }

    #[test]
    fn missing_api_key_secret_is_an_error() {
        assert!(parse_api_key_secret(&json!({}), KEY_CREATE_REPLAYED).is_err());
    }
}
