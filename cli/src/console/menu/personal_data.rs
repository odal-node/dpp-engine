//! Personal data held for one passport, outside it.

use anyhow::Result;
use console::style;
use serde_json::{Value, json};

use super::{IdRow, MenuItem, choose, confirm, hint, print_err, run, text, wire_names};
use crate::{
    commands::personal_data::{
        LAWFUL_BASES, lawful_basis, run_personal_data_erase, run_personal_data_list,
        say_what_is_unnamed,
    },
    config::Config,
    console::schema_form::personal_data_fields,
    core::{
        catalog::action_schema_show,
        personal_data::{action_personal_data_add, action_personal_data_list},
    },
    http::OdalClient,
    stateless::render::plain,
};

pub(super) async fn personal_data(doc: &Value, client: &OdalClient, cfg: &Config) -> Result<()> {
    let id = doc["id"].as_str().unwrap_or_default();
    let mut items = vec![MenuItem::new("List", "what is held, never the content")];
    if doc["status"] == "draft" {
        items.push(MenuItem::new(
            "Hold",
            "store something this draft must not contain",
        ));
    }
    items.extend([
        MenuItem::new("Erase", "remove a record's content for good"),
        MenuItem::new("← Back", ""),
    ]);
    while let Some(item) = choose("Personal data", items.clone())? {
        match item.label {
            "List" => {
                run(
                    &format!("odal personal-data list {id}"),
                    run_personal_data_list(id, false),
                )
                .await;
            }
            "Hold" => hold(id, doc, client, cfg).await?,
            "Erase" => erase(id, client, cfg).await?,
            _ => break,
        }
    }
    Ok(())
}

async fn hold(id: &str, doc: &Value, client: &OdalClient, cfg: &Config) -> Result<()> {
    let group = doc["productGroup"].as_str().unwrap_or_default();
    let schema = match action_schema_show(group, None, client, cfg).await {
        Ok(schema) => serde_json::from_str(&schema).unwrap_or_default(),
        Err(e) => {
            print_err(format!("{e:#}"));
            return Ok(());
        }
    };
    let fields = personal_data_fields(&schema);
    if fields.is_empty() {
        println!(
            "\n  {} No field of a {group} passport is for personal data.\n",
            style("ℹ").cyan()
        );
        return Ok(());
    }
    let Some(field) = choose("Which field is it about?", fields)? else {
        return Ok(());
    };
    let Some(content) = text("What is to be held:", "Nothing gives it out again")? else {
        return Ok(());
    };
    let Some(basis) = choose(
        "On which basis of GDPR Art. 6(1)?",
        wire_names(&LAWFUL_BASES),
    )?
    else {
        return Ok(());
    };
    match action_personal_data_add(
        id,
        &field,
        &json!(content),
        lawful_basis(&basis)?,
        client,
        cfg,
    )
    .await
    {
        Ok(record) => {
            println!("\n  {} Held in record {record}.", style("✓").green());
            println!("  The draft now names the record. It does not hold the data.");
            hint(&format!(
                "odal personal-data add {id} --field {field} --basis {basis} --file -"
            ));
            say_what_is_unnamed(id, client, cfg).await;
            println!();
        }
        Err(e) => print_err(format!("{e:#}")),
    }
    Ok(())
}

async fn erase(id: &str, client: &OdalClient, cfg: &Config) -> Result<()> {
    let records = match action_personal_data_list(id, client, cfg).await {
        Ok(records) => records,
        Err(e) => {
            print_err(format!("{e:#}"));
            return Ok(());
        }
    };
    let part = |r: &Value, key: &str| plain(r[key].as_str().unwrap_or("—"));
    let present: Vec<IdRow> = records
        .iter()
        .filter(|r| r["erasedAt"].is_null())
        .map(|r| IdRow {
            id: r["record"].as_str().unwrap_or_default().to_owned(),
            label: format!("{}  since {}", part(r, "field"), part(r, "storedAt")),
        })
        .collect();
    if present.is_empty() {
        println!("\n  {} There is nothing to erase.\n", style("ℹ").cyan());
        return Ok(());
    }
    let Some(record) = choose("Erase which one?", present)? else {
        return Ok(());
    };
    if confirm("Erase it for good?")? {
        run(
            &format!("odal personal-data erase {}", record.id),
            run_personal_data_erase(&record.id),
        )
        .await;
    }
    Ok(())
}
