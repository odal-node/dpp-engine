//! Rules menu: what the law asks of a product, when, and in which fields.

use anyhow::Result;
use console::style;

use super::{MenuItem, argument, choose, client_unchecked, print_err, run, save_as};
use crate::{
    commands::{
        catalog::{
            run_product_group_list, run_product_group_show, run_schema_list, run_schema_show,
            run_template,
        },
        obligations::run_obligations,
        schema::run_schema,
    },
    core::catalog::{action_product_group_list, action_schema_list},
};

const RULES: &[MenuItem] = &[
    MenuItem::new(
        "Coming obligations",
        "what takes effect in the next five years",
    ),
    MenuItem::new(
        "Product groups",
        "whether a product needs a passport, and from when",
    ),
    MenuItem::new("Schemas", "the fields of a product group"),
    MenuItem::new("Import template", "a CSV file to fill in"),
    MenuItem::new("Versions", "the rules and the build this node runs"),
    MenuItem::new("← Back", ""),
];

pub(super) async fn rules() -> Result<()> {
    while let Some(item) = choose("Rules — what would you like to see?", RULES.to_vec())? {
        match item.label {
            "Coming obligations" => {
                run("odal obligations", run_obligations(None, None, false)).await;
            }
            "Product groups" => product_groups().await?,
            "Schemas" => schemas().await?,
            "Import template" => template().await?,
            "Versions" => {
                run("odal schema check", run_schema()).await;
            }
            _ => break,
        }
    }
    Ok(())
}

async fn product_groups() -> Result<()> {
    if !run(
        "odal product-group list",
        run_product_group_list(false, false),
    )
    .await
    {
        return Ok(());
    }
    let (client, cfg) = client_unchecked()?;
    let groups: Vec<String> = match action_product_group_list(&client, &cfg).await {
        Ok(rows) => rows.into_iter().map(|row| row.product_group).collect(),
        Err(e) => {
            print_err(format!("{e:#}"));
            return Ok(());
        }
    };
    while let Some(group) = choose("Which one in detail? (Esc to go back)", groups.clone())? {
        run(
            &format!("odal product-group show {group}"),
            run_product_group_show(&group, false),
        )
        .await;
    }
    Ok(())
}

async fn schemas() -> Result<()> {
    if !run("odal schema list", run_schema_list(false)).await {
        return Ok(());
    }
    let (client, cfg) = client_unchecked()?;
    let groups = match action_schema_list(&client, &cfg).await {
        Ok(rows) => rows.into_iter().map(|row| row.product_group).collect(),
        Err(e) => {
            print_err(format!("{e:#}"));
            return Ok(());
        }
    };
    let Some(group) = choose("Save which schema? (Esc to go back)", groups)? else {
        return Ok(());
    };
    let Some(file) = save_as(&format!("{group}.schema.json"))? else {
        return Ok(());
    };
    run(
        &format!("odal schema show {group} -o {}", argument(&file)),
        run_schema_show(&group, None, Some(&file)),
    )
    .await;
    Ok(())
}

/// Save a template, and say what happens with it.
pub(super) async fn template() -> Result<()> {
    let (client, cfg) = client_unchecked()?;
    let groups = match action_schema_list(&client, &cfg).await {
        Ok(rows) => rows,
        Err(e) => {
            print_err(format!("{e:#}"));
            return Ok(());
        }
    };
    // What a battery has to state depends on its category, so the node serves a
    // template for each category and none for the group.
    let keys = groups
        .into_iter()
        .flat_map(|row| match row.product_group.as_str() {
            "battery" => ["battery-ev", "battery-lmt", "battery-industrial"]
                .map(str::to_owned)
                .to_vec(),
            _ => vec![row.product_group],
        })
        .collect();
    let Some(key) = choose("A template for what?", keys)? else {
        return Ok(());
    };
    let Some(file) = save_as(&format!("{key}.csv"))? else {
        return Ok(());
    };
    if run(
        &format!("odal template {key} -o {}", argument(&file)),
        run_template(&key, Some(&file)),
    )
    .await
    {
        println!(
            "  {} Put your products in place of the example rows, then choose Passports › Import.\n",
            style("→").dim()
        );
    }
    Ok(())
}
