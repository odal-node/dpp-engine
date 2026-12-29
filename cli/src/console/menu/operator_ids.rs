//! Operator identifiers menu (ESPR Art. 13 — EORI/VAT/LEI/DUNS): list, add,
//! set primary, remove.

use anyhow::Result;
use console::style;
use inquire::{Confirm, InquireError, Select, Text};

use crate::core::registry_identity::{
    OperatorIdCreateParams, action_operator_id_add, action_operator_id_list,
};

use super::super::validators::Required;
use super::{
    IdRow, MenuItem, ask, choose_or_removed, client, confirm, hint, print_err, run, skip_msg,
};
use crate::commands::{
    operator_id::{run_operator_id_remove, run_operator_id_set_primary},
    registry::run_operator_id_audit,
};

const OPERATOR_IDS: &[MenuItem] = &[
    MenuItem::new("List", "show operator identifiers (primary marked *)"),
    MenuItem::new("Add", "add an identifier (EORI/VAT/LEI/DUNS)"),
    MenuItem::new("Set primary", "choose which identifier new passports use"),
    MenuItem::new("History", "who added it, changed it or removed it"),
    MenuItem::new("Remove", "delete an identifier"),
    MenuItem::new("← Back", ""),
];

pub(super) async fn operator_ids_menu() -> Result<()> {
    loop {
        match Select::new(
            "Operator identifiers — what would you like to do?",
            OPERATOR_IDS.to_vec(),
        )
        .with_help_message("↑↓ to move · ⏎ select · Esc to go back")
        .prompt()
        {
            Ok(item) => match item.label {
                "List" => match client() {
                    Ok((client, cfg)) => match action_operator_id_list(&client, &cfg).await {
                        Ok(rows) if rows.is_empty() => {
                            println!(
                                "\n  {} No operator identifiers configured.\n",
                                style("ℹ").cyan()
                            );
                        }
                        Ok(rows) => {
                            println!();
                            for o in &rows {
                                let star = if o.is_primary {
                                    style(" *").green().to_string()
                                } else {
                                    String::new()
                                };
                                println!(
                                    "  {} {} {}{}",
                                    style(&o.id).dim(),
                                    o.scheme,
                                    o.value,
                                    star
                                );
                            }
                            hint("odal operator-id list");
                            println!();
                        }
                        Err(e) => print_err(e),
                    },
                    Err(e) => print_err(e),
                },
                "Add" => {
                    // The first one is what every publish needs: a primary.
                    let first = match client() {
                        Ok((client, cfg)) => action_operator_id_list(&client, &cfg)
                            .await
                            .is_ok_and(|rows| rows.is_empty()),
                        Err(_) => false,
                    };
                    if let Some(params) = prompt_operator_id(first)? {
                        match client() {
                            Ok((client, cfg)) => {
                                match action_operator_id_add(&params, &client, &cfg).await {
                                    Ok(o) => {
                                        println!(
                                            "\n  {} Added operator identifier {}.\n",
                                            style("✓").green(),
                                            o.id
                                        );
                                        hint("odal operator-id add --scheme … --value …");
                                    }
                                    Err(e) => print_err(e),
                                }
                            }
                            Err(e) => print_err(e),
                        }
                    }
                }
                "Set primary" => {
                    if let Some(id) = pick_operator_id("Make which identifier primary?").await? {
                        run(
                            &format!("odal operator-id set-primary {id}"),
                            run_operator_id_set_primary(&id),
                        )
                        .await;
                    }
                }
                "History" => {
                    if let Some(id) = pick_or_removed("Which identifier?").await? {
                        run(
                            &format!("odal operator-id audit {id}"),
                            run_operator_id_audit(&id),
                        )
                        .await;
                    }
                }
                "Remove" => {
                    if let Some(id) = pick_operator_id("Remove which identifier?").await?
                        && confirm("Remove this operator identifier?")?
                    {
                        run(
                            &format!("odal operator-id remove {id}"),
                            run_operator_id_remove(&id),
                        )
                        .await;
                    }
                }
                "← Back" => break,
                _ => {}
            },
            Err(InquireError::OperationCanceled | InquireError::OperationInterrupted) => break,
            Err(e) => return Err(e.into()),
        }
    }
    Ok(())
}

/// Prompt for a new operator identifier. `None` if the operator cancels.
fn prompt_operator_id(first: bool) -> Result<Option<OperatorIdCreateParams>> {
    let scheme = match ask(Select::new("Scheme:", vec!["vat", "lei", "eori", "duns"]).prompt())? {
        Some(s) => s.to_owned(),
        None => return Ok(None),
    };
    let value = match ask(Text::new("Identifier value:")
        .with_validator(Required("Identifier value"))
        .prompt())?
    {
        Some(s) => s.trim().to_owned(),
        None => return Ok(None),
    };
    let label = match ask(Text::new("Label (optional):")
        .with_help_message(skip_msg())
        .prompt())?
    {
        Some(s) if !s.trim().is_empty() => Some(s.trim().to_owned()),
        Some(_) => None,
        None => return Ok(None),
    };
    let Some(primary) = ask(Confirm::new("Make this the primary identifier?")
        .with_default(first)
        .with_help_message("New passports name the primary one")
        .prompt())?
    else {
        return Ok(None);
    };
    Ok(Some(OperatorIdCreateParams {
        scheme,
        value,
        label,
        primary,
    }))
}

/// List operator identifiers and let the operator pick one — returns the chosen id.
async fn pick_operator_id(prompt: &str) -> Result<Option<String>> {
    let Some(choices) = operator_ids().await? else {
        return Ok(None);
    };
    if choices.is_empty() {
        println!(
            "\n  {} No operator identifiers configured.\n",
            style("ℹ").cyan()
        );
        return Ok(None);
    }
    Ok(ask(Select::new(prompt, choices).prompt())?.map(|r| r.id))
}

/// As [`pick_operator_id`], for what goes on after an identifier was removed.
async fn pick_or_removed(prompt: &str) -> Result<Option<String>> {
    match operator_ids().await? {
        Some(choices) => choose_or_removed(prompt, choices),
        None => Ok(None),
    }
}

/// The identifiers new passports can use. `None` when the node does not say.
async fn operator_ids() -> Result<Option<Vec<IdRow>>> {
    let (client, cfg) = match client() {
        Ok(c) => c,
        Err(e) => {
            print_err(e);
            return Ok(None);
        }
    };
    let rows = match action_operator_id_list(&client, &cfg).await {
        Ok(r) => r,
        Err(e) => {
            print_err(e);
            return Ok(None);
        }
    };
    let choices = rows
        .iter()
        .map(|o| IdRow {
            id: o.id.clone(),
            label: format!(
                "{} {}{}",
                o.scheme,
                o.value,
                if o.is_primary { " *" } else { "" }
            ),
        })
        .collect();
    Ok(Some(choices))
}
