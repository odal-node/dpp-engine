//! `odal passport show | update | versions` — one passport as a document: read it,
//! change it while it is a draft, and read it as it stood before.

use anyhow::{Context, Result};
use serde_json::Value;

use crate::{
    core::passport::{action_get, action_update, action_versions, worked_out_instead},
    stateless::render::{plain, render_passport_details},
};

pub async fn run_passport_show(id: &str, json: bool) -> Result<()> {
    let (client, cfg) = crate::http::load_client()?;
    let doc = action_get(id, &client, &cfg).await?;
    if json {
        println!("{}", serde_json::to_string_pretty(&doc)?);
    } else {
        render_passport_details(&doc);
    }
    Ok(())
}

pub async fn run_passport_update(id: &str, patch_file: &str) -> Result<()> {
    let text = std::fs::read_to_string(patch_file)
        .with_context(|| format!("Cannot read file: {patch_file}"))?;
    let patch: Value =
        serde_json::from_str(&text).with_context(|| format!("{patch_file} is not valid JSON"))?;
    let (client, cfg) = crate::http::load_client()?;
    let draft = action_update(id, &patch, &client, &cfg).await?;
    println!("Draft {id} saved.");
    let instead = worked_out_instead(&patch, &draft);
    if !instead.is_empty() {
        println!(
            "The node works out {} itself, so what the file says there was not used.",
            instead.join(", ")
        );
    }
    render_passport_details(&draft);
    Ok(())
}

pub async fn run_passport_versions(id: &str, as_of: Option<&str>, json: bool) -> Result<()> {
    let (client, cfg) = crate::http::load_client()?;
    let versions = action_versions(id, as_of, &client, &cfg).await?;
    if json {
        println!("{}", serde_json::to_string_pretty(&versions)?);
        return Ok(());
    }
    if versions.is_empty() {
        println!("This passport has never been changed, so it has no earlier version.");
        return Ok(());
    }
    println!("{:<32}  {:<12}  PRODUCT", "CURRENT UNTIL", "STATUS");
    for v in &versions {
        let text = |at: &str| plain(v.pointer(at).and_then(Value::as_str).unwrap_or("—"));
        println!(
            "{:<32}  {:<12}  {}",
            text("/supersededAt"),
            text("/doc/status"),
            text("/doc/productName"),
        );
    }
    println!("\nThe whole of one: odal passport versions {id} --as-of <instant> --json");
    Ok(())
}
