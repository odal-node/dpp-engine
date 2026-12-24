//! Facilities menu (ESPR Annex III): list, add, set default, remove.

use anyhow::Result;
use console::style;
use inquire::{Confirm, InquireError, Select, Text};

use crate::core::registry_identity::{
    FacilityCreateParams, action_facility_add, action_facility_list,
};

use super::super::validators::{Required, valid_optional_country};
use super::{
    IdRow, MenuItem, ask, choose_or_removed, client, confirm, hint, print_err, run, skip_msg,
};
use crate::commands::{
    facility::{run_facility_remove, run_facility_set_default},
    registry::run_facility_audit,
};

const FACILITIES: &[MenuItem] = &[
    MenuItem::new("List", "show configured facilities (default marked *)"),
    MenuItem::new("Add", "add a facility (e.g. a GLN)"),
    MenuItem::new("Set default", "choose which facility new passports use"),
    MenuItem::new("History", "who added it, changed it or removed it"),
    MenuItem::new("Remove", "delete a facility"),
    MenuItem::new("← Back", ""),
];

pub(super) async fn facilities_menu() -> Result<()> {
    loop {
        match Select::new(
            "Facilities — what would you like to do?",
            FACILITIES.to_vec(),
        )
        .with_help_message("↑↓ to move · ⏎ select · Esc to go back")
        .prompt()
        {
            Ok(item) => match item.label {
                "List" => match client() {
                    Ok((client, cfg)) => match action_facility_list(&client, &cfg).await {
                        Ok(rows) if rows.is_empty() => {
                            println!("\n  {} No facilities configured.\n", style("ℹ").cyan());
                        }
                        Ok(rows) => {
                            println!();
                            for f in &rows {
                                let star = if f.is_default {
                                    style(" *").green().to_string()
                                } else {
                                    String::new()
                                };
                                println!(
                                    "  {} {} {}  {}{}",
                                    style(&f.id).dim(),
                                    f.scheme,
                                    f.value,
                                    f.name,
                                    star
                                );
                            }
                            hint("odal facility list");
                            println!();
                        }
                        Err(e) => print_err(e),
                    },
                    Err(e) => print_err(e),
                },
                "Add" => {
                    // The first one is what every publish needs: a default.
                    let first = match client() {
                        Ok((client, cfg)) => action_facility_list(&client, &cfg)
                            .await
                            .is_ok_and(|rows| rows.is_empty()),
                        Err(_) => false,
                    };
                    if let Some(params) = prompt_facility(first)? {
                        match client() {
                            Ok((client, cfg)) => {
                                match action_facility_add(&params, &client, &cfg).await {
                                    Ok(f) => {
                                        println!(
                                            "\n  {} Added facility {}.\n",
                                            style("✓").green(),
                                            f.id
                                        );
                                        hint("odal facility add --name … --value … --country …");
                                    }
                                    Err(e) => print_err(e),
                                }
                            }
                            Err(e) => print_err(e),
                        }
                    }
                }
                "Set default" => {
                    if let Some(id) = pick_facility("Make which facility the default?").await? {
                        run(
                            &format!("odal facility set-default {id}"),
                            run_facility_set_default(&id),
                        )
                        .await;
                    }
                }
                "History" => {
                    if let Some(id) = pick_or_removed("Which facility?").await? {
                        run(
                            &format!("odal facility audit {id}"),
                            run_facility_audit(&id),
                        )
                        .await;
                    }
                }
                "Remove" => {
                    if let Some(id) = pick_facility("Remove which facility?").await?
                        && confirm("Remove this facility?")?
                    {
                        run(
                            &format!("odal facility remove {id}"),
                            run_facility_remove(&id),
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

/// Prompt for the fields of a new facility. `None` if the operator cancels.
fn prompt_facility(first: bool) -> Result<Option<FacilityCreateParams>> {
    let name = match ask(Text::new("Facility name:")
        .with_validator(Required("Facility name"))
        .prompt())?
    {
        Some(s) => s.trim().to_owned(),
        None => return Ok(None),
    };
    let scheme = match ask(Text::new("Identifier scheme:").with_default("gln").prompt())? {
        Some(s) => s.trim().to_owned(),
        None => return Ok(None),
    };
    let value = match ask(Text::new("Identifier value (e.g. 13-digit GLN):")
        .with_validator(Required("Identifier value"))
        .prompt())?
    {
        Some(s) => s.trim().to_owned(),
        None => return Ok(None),
    };
    let country = match ask(Text::new("Country (ISO 3166-1 alpha-2, e.g. DE):")
        .with_validator(valid_optional_country)
        .prompt())?
    {
        Some(s) => s.trim().to_ascii_uppercase(),
        None => return Ok(None),
    };
    let address = match ask(Text::new("Address (optional):")
        .with_help_message(skip_msg())
        .prompt())?
    {
        Some(s) if !s.trim().is_empty() => Some(s.trim().to_owned()),
        Some(_) => None,
        None => return Ok(None),
    };
    let Some(default) = ask(Confirm::new("Make this the default facility?")
        .with_default(first)
        .with_help_message("New passports name the default one")
        .prompt())?
    else {
        return Ok(None);
    };
    Ok(Some(FacilityCreateParams {
        name,
        scheme,
        value,
        country,
        address,
        default,
    }))
}

/// List facilities and let the operator pick one — returns the chosen id.
async fn pick_facility(prompt: &str) -> Result<Option<String>> {
    let Some(choices) = facilities().await? else {
        return Ok(None);
    };
    if choices.is_empty() {
        println!("\n  {} No facilities configured.\n", style("ℹ").cyan());
        return Ok(None);
    }
    Ok(ask(Select::new(prompt, choices).prompt())?.map(|r| r.id))
}

/// As [`pick_facility`], for what goes on after a facility was removed.
async fn pick_or_removed(prompt: &str) -> Result<Option<String>> {
    match facilities().await? {
        Some(choices) => choose_or_removed(prompt, choices),
        None => Ok(None),
    }
}

/// The facilities new passports can use. `None` when the node does not say.
async fn facilities() -> Result<Option<Vec<IdRow>>> {
    let (client, cfg) = match client() {
        Ok(c) => c,
        Err(e) => {
            print_err(e);
            return Ok(None);
        }
    };
    let rows = match action_facility_list(&client, &cfg).await {
        Ok(r) => r,
        Err(e) => {
            print_err(e);
            return Ok(None);
        }
    };
    let choices = rows
        .iter()
        .map(|f| IdRow {
            id: f.id.clone(),
            label: format!(
                "{} {}  {}{}",
                f.scheme,
                f.value,
                f.name,
                if f.is_default { " *" } else { "" }
            ),
        })
        .collect();
    Ok(Some(choices))
}
