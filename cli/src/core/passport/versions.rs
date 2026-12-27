//! Versions: a passport as it stood before each change.

use anyhow::{Context, Result};
use serde_json::Value;

use crate::{
    config::Config,
    http::{OdalClient, describe_error},
};

/// The archived versions of a passport, oldest first, or with `as_of` the one that
/// was current at that instant. None at all for a passport that never changed.
pub async fn action_versions(
    id: &str,
    as_of: Option<&str>,
    client: &OdalClient,
    cfg: &Config,
) -> Result<Vec<Value>> {
    let mut url = format!("{}/api/v1/dpp/{id}/versions", cfg.vault_url);
    if let Some(instant) = as_of {
        let mut query = url::form_urlencoded::Serializer::new(String::new());
        query.append_pair("asOf", instant);
        url = format!("{url}?{}", query.finish());
    }
    let (status, body) = client.get(&url).await?;
    if !status.is_success() {
        anyhow::bail!(
            "reading the versions failed: {}",
            describe_error(status, &body)
        );
    }
    serde_json::from_str(&body).context("the node answered but its response was not JSON")
}
