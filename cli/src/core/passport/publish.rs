//! Publish: sign one draft, or every draft.

use anyhow::{Context, Result};
use serde_json::json;

use super::super::types::{PassportPublishResult, PublishParams, PublishSummary};
use super::list::every_passport;
use crate::{
    config::Config,
    http::{OdalClient, describe_error},
};

pub async fn action_publish(
    params: &PublishParams,
    client: &OdalClient,
    cfg: &Config,
) -> Result<PublishSummary> {
    match &params.id {
        Some(id) => publish_one(client, &cfg.vault_url, id).await,
        None => publish_all(client, &cfg.vault_url).await,
    }
}

async fn publish_one(client: &OdalClient, vault_url: &str, id: &str) -> Result<PublishSummary> {
    let url = format!("{vault_url}/api/v1/dpp/{id}/publish");
    let (status, body) = client
        .post_json(&url, &json!({}))
        .await
        .with_context(|| format!("Failed to publish passport {id}"))?;

    if status.is_success() {
        let resp: serde_json::Value = serde_json::from_str(&body).unwrap_or_default();
        let name = resp
            .get("productName")
            .and_then(|v| v.as_str())
            .unwrap_or("Unknown")
            .to_owned();
        let qr_url = resp
            .get("qrCodeUrl")
            .and_then(|v| v.as_str())
            .map(str::to_owned);
        Ok(PublishSummary {
            published: 1,
            failed: 0,
            errors: vec![],
            items: vec![PassportPublishResult {
                id: id.to_owned(),
                name,
                success: true,
                qr_url,
                error: None,
            }],
        })
    } else {
        let err = format!("Failed to publish {id}: {}", describe_error(status, &body));
        Ok(PublishSummary {
            published: 0,
            failed: 1,
            errors: vec![err.clone()],
            items: vec![PassportPublishResult {
                id: id.to_owned(),
                name: "Unknown".to_owned(),
                success: false,
                qr_url: None,
                error: Some(err),
            }],
        })
    }
}

async fn publish_all(client: &OdalClient, vault_url: &str) -> Result<PublishSummary> {
    // All of them before the first is published: a published passport leaves the
    // list of drafts, and the pages after it would move up past the ones not read.
    let drafts = every_passport(client, vault_url, Some("draft")).await?;

    let mut published = 0usize;
    let mut failed = 0usize;
    let mut errors: Vec<String> = Vec::new();
    let mut items: Vec<PassportPublishResult> = Vec::new();

    for dpp in &drafts {
        let id = dpp.get("id").and_then(|v| v.as_str()).unwrap_or("-");
        let name = dpp
            .get("productName")
            .and_then(|v| v.as_str())
            .unwrap_or("Unknown");
        let url = format!("{vault_url}/api/v1/dpp/{id}/publish");

        match client.post_json(&url, &json!({})).await {
            Ok((status, resp_body)) if status.is_success() => {
                let resp: serde_json::Value = serde_json::from_str(&resp_body).unwrap_or_default();
                let qr_url = resp
                    .get("qrCodeUrl")
                    .and_then(|v| v.as_str())
                    .map(str::to_owned);
                items.push(PassportPublishResult {
                    id: id.to_owned(),
                    name: name.to_owned(),
                    success: true,
                    qr_url,
                    error: None,
                });
                published += 1;
            }
            Ok((status, resp_body)) => {
                let described = describe_error(status, &resp_body);
                errors.push(format!("{name}: {described}"));
                items.push(PassportPublishResult {
                    id: id.to_owned(),
                    name: name.to_owned(),
                    success: false,
                    qr_url: None,
                    error: Some(described),
                });
                failed += 1;
            }
            Err(e) => {
                errors.push(format!("{name}: {e}"));
                items.push(PassportPublishResult {
                    id: id.to_owned(),
                    name: name.to_owned(),
                    success: false,
                    qr_url: None,
                    error: Some(e.to_string()),
                });
                failed += 1;
            }
        }
    }

    Ok(PublishSummary {
        published,
        failed,
        errors,
        items,
    })
}
