//! Personal data held for a passport, outside it, where it can be erased.
//!
//! A published passport is signed and copied, so nothing can be taken out of it. The
//! data is held in a record of its own and the passport states which one. The two are
//! separate writes on the node, and a record no passport names is one nobody finds
//! again, so storing here does both.

use anyhow::{Context, Result};
use dpp_domain::LawfulBasis;
use serde_json::{Value, json};

use super::passport::{action_get, action_update};
use crate::{
    config::Config,
    http::{OdalClient, describe_error, may_have_reached_the_node},
};

/// Hold `content` for `field` of the draft `id`, and state in the draft that it is
/// held, and on which basis. Returns the record's identifier.
pub async fn action_personal_data_add(
    id: &str,
    field: &str,
    content: &Value,
    basis: LawfulBasis,
    client: &OdalClient,
    cfg: &Config,
) -> Result<String> {
    let url = format!("{}/api/v1/dpp/{id}/personal-data", cfg.vault_url);
    let sent = client
        .post_json(&url, &json!({ "field": field, "content": content }))
        .await;
    let look = format!(
        "the node may hold the personal data all the same, in a record the draft does not name. \
         Look with `odal personal-data list {id}`, and erase it there before you try again"
    );
    let (status, body) = match sent {
        Err(e) if may_have_reached_the_node(&e) => return Err(e.context(look)),
        sent => sent?,
    };
    if !status.is_success() {
        let failed = anyhow::anyhow!(
            "holding the personal data failed: {}",
            describe_error(status, &body)
        );
        // The node stores first and then reads the record back for its answer.
        return Err(if status.is_server_error() {
            failed.context(look)
        } else {
            failed
        });
    }
    let record = serde_json::from_str::<Value>(&body)
        .ok()
        .and_then(|v| v["record"].as_str().map(str::to_owned))
        .context(
            "the node holds the personal data but did not name the record. List the passport's \
             records to find it",
        )?;

    let stated = async {
        // The statements are one member and are replaced together, so the others
        // go back with this one.
        let draft = action_get(id, client, cfg).await?;
        let mut statements = draft["personalData"]
            .as_object()
            .cloned()
            .unwrap_or_default();
        statements.insert(
            field.to_owned(),
            json!({ "held": "outside", "lawfulBasis": basis, "record": record }),
        );
        action_update(id, &json!({ "personalData": statements }), client, cfg).await
    };
    let Err(e) = stated.await else {
        return Ok(record);
    };
    // The answer can be lost after the draft was changed, and erasing cannot be undone.
    // So the draft is asked before anybody is told to erase what it may name.
    match action_get(id, client, cfg).await {
        Ok(draft) if draft["personalData"][field]["record"] == record => Ok(record),
        Ok(_) => Err(e.context(format!(
            "the personal data is held in record {record}, but the draft does not say so. Erase \
             the record with `odal personal-data erase {record}` and try again"
        ))),
        Err(_) => Err(e.context(format!(
            "the personal data is held in record {record}, and the node did not say whether the \
             draft names it. Look with `odal passport show {id} --json`: erase the record only \
             if `personalData` does not name it"
        ))),
    }
}

/// The records that are held for the passport and that it does not name, each with its
/// field.
///
/// The statements of a draft are replaced together. Of two people who add data to it at
/// the same moment, the later one takes the other's statement away, and neither write
/// fails. Whoever wrote last finds the other's record here.
pub async fn action_personal_data_unnamed(
    id: &str,
    client: &OdalClient,
    cfg: &Config,
) -> Result<Vec<(String, String)>> {
    let records = action_personal_data_list(id, client, cfg).await?;
    let draft = action_get(id, client, cfg).await?;
    let named = |record: &Value| {
        draft["personalData"]
            .as_object()
            .is_some_and(|stated| stated.values().any(|s| s["record"] == *record))
    };
    Ok(records
        .iter()
        .filter(|r| r["state"] != "erased" && !named(&r["record"]))
        .map(|r| {
            let text = |key: &str| r[key].as_str().unwrap_or("—").to_owned();
            (text("field"), text("record"))
        })
        .collect())
}

/// Every record held for the passport, present or erased, oldest first. Never their
/// content, which the node does not give out.
pub async fn action_personal_data_list(
    id: &str,
    client: &OdalClient,
    cfg: &Config,
) -> Result<Vec<Value>> {
    let url = format!("{}/api/v1/dpp/{id}/personal-data", cfg.vault_url);
    let (status, body) = client.get(&url).await?;
    if !status.is_success() {
        anyhow::bail!(
            "listing the records failed: {}",
            describe_error(status, &body)
        );
    }
    let answer: Value =
        serde_json::from_str(&body).context("the node answered but its response was not JSON")?;
    answer["records"]
        .as_array()
        .cloned()
        .context("the node answered without a list of records")
}

/// Erase a record's content for good. Returns the node's receipt.
pub async fn action_personal_data_erase(
    record: &str,
    client: &OdalClient,
    cfg: &Config,
) -> Result<Value> {
    let mut url = url::Url::parse(&format!("{}/api/v1/personal-data", cfg.vault_url))
        .context("the vault URL is not a URL")?;
    // As one segment, whatever it holds: it is typed by a person and sent with the
    // operator's credential, and a `/` in it would name another route.
    url.path_segments_mut()
        .map_err(|()| anyhow::anyhow!("the vault URL cannot hold a path"))?
        .push(record);
    let (status, body) = client.delete(url.as_str()).await?;
    if !status.is_success() {
        anyhow::bail!(
            "erasing the record failed: {}",
            describe_error(status, &body)
        );
    }
    serde_json::from_str(&body).context("the record is erased but the receipt was not JSON")
}
