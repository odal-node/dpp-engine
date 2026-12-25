//! The dated obligations the node's calendar holds.

use anyhow::{Context, Result};
use chrono::NaiveDate;
use serde_json::Value;

use crate::{
    config::Config,
    http::{OdalClient, describe_error},
};

/// The obligations that take effect from `from` to `to`, both days included, in date
/// order, with what a signed ruleset disagreed about, as the node answers it.
pub async fn action_obligations(
    from: NaiveDate,
    to: NaiveDate,
    client: &OdalClient,
    cfg: &Config,
) -> Result<Value> {
    let url = format!("{}/api/v1/obligations?from={from}&to={to}", cfg.vault_url);
    let (status, body) = client.get(&url).await?;
    if !status.is_success() {
        anyhow::bail!(
            "reading the obligations failed: {}",
            describe_error(status, &body)
        );
    }
    serde_json::from_str(&body).context("the node answered but its response was not JSON")
}
