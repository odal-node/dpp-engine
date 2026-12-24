//! Create: one passport, as a draft.

use anyhow::{Context, Result};
use serde_json::Value;

use crate::{
    config::Config,
    http::{OdalClient, describe_error},
};

/// Create a draft from `body` and return its id.
pub async fn action_create(body: &Value, client: &OdalClient, cfg: &Config) -> Result<String> {
    let url = format!("{}/api/v1/dpp", cfg.vault_url);
    let (status, answer) = client.post_json_creating(&url, body).await?;
    if !status.is_success() {
        anyhow::bail!(
            "the draft was not created: {}",
            describe_error(status, &answer)
        );
    }
    serde_json::from_str::<Value>(&answer)
        .ok()
        .and_then(|draft| draft["id"].as_str().map(str::to_owned))
        .context("the node created the draft but did not name it. Find it in the list of drafts")
}
