//! Verify menu: check a stored dossier or an uploaded dossier file against
//! the node.

use anyhow::Result;
use chrono::Utc;
use inquire::{Select, Text};

use crate::{
    core::{snapshot::action_snapshot_verify, verify::action_verify},
    stateless::render::{render_snapshot_bound, render_verification_report},
};

use super::super::validators::valid_dossier_file;
use super::{MenuItem, ask, choose, client, hint, print_err, text};

pub(super) async fn verify() -> Result<()> {
    let items = vec![
        MenuItem::new("Check a dossier", "whether its signatures and history hold"),
        MenuItem::new(
            "Check a snapshot",
            "whether a copy served while the node is down is current",
        ),
        MenuItem::new("← Back", ""),
    ];
    while let Some(item) = choose("Dossiers — what would you like to do?", items.clone())? {
        match item.label {
            "Check a dossier" => check_dossier().await?,
            "Check a snapshot" => check_snapshot().await?,
            _ => break,
        }
    }
    Ok(())
}

async fn check_dossier() -> Result<()> {
    let target = match prompt_target().await? {
        Some(t) => t,
        None => return Ok(()),
    };

    println!();
    let report = match client() {
        Ok((client, cfg)) => action_verify(&target, &client, &cfg).await,
        Err(e) => Err(e),
    };
    match report {
        Ok(report) => {
            render_verification_report(&report, &target);
            hint(&format!("odal verify {target}"));
            println!();
        }
        Err(e) => print_err(format!("{e:#}")),
    }
    Ok(())
}

/// The key is asked for and not looked up: this is for when the node, which publishes
/// it, does not answer.
async fn check_snapshot() -> Result<()> {
    let Some(target) = text("Path or address of the snapshot:", "")? else {
        return Ok(());
    };
    let Some(trust) = text(
        "The operator's public key, or the address of its DID document:",
        "A JWK or a base64url key, or https://…",
    )?
    else {
        return Ok(());
    };
    let (key, did_url, flag) = if trust.starts_with("http") {
        (None, Some(trust.as_str()), "--did-url")
    } else {
        (Some(trust.as_str()), None, "--key")
    };
    println!();
    match action_snapshot_verify(&target, key, did_url, Utc::now()).await {
        Ok(bound) => render_snapshot_bound(&bound, &target),
        Err(e) => print_err(format!("{e:#}")),
    }
    hint(&format!("odal snapshot verify {target} {flag} …"));
    println!();
    Ok(())
}

/// Choose a stored dossier (by id) or a dossier file. Offers the native OS
/// file picker for the file path, falling back to a typed-path prompt if the
/// operator prefers it or no display is available (e.g. a headless/SSH
/// session) — same pattern as `Passports › Import`.
async fn prompt_target() -> Result<Option<String>> {
    match ask(Select::new(
        "Verify:",
        vec!["Stored dossier (enter id)", "Dossier file…"],
    )
    .with_help_message("↑↓ · ⏎ select · Esc to cancel")
    .prompt())?
    {
        Some("Stored dossier (enter id)") => prompt_dossier_id(),
        Some(_) => prompt_dossier_file_path().await,
        None => Ok(None),
    }
}

fn prompt_dossier_id() -> Result<Option<String>> {
    ask(Text::new("Stored dossier id:")
        .with_help_message("Esc to cancel")
        .prompt())
}

async fn prompt_dossier_file_path() -> Result<Option<String>> {
    match ask(
        Select::new("Choose the dossier file:", vec!["Browse…", "Type a path"])
            .with_help_message("↑↓ · ⏎ select · Esc to cancel")
            .prompt(),
    )? {
        Some("Browse…") => match super::super::file_picker::pick_dossier_file().await {
            Some(path) => {
                super::super::file_picker::remember_dossier_dir(&path);
                Ok(Some(path.to_string_lossy().into_owned()))
            }
            None => prompt_dossier_path_text(),
        },
        Some(_) => prompt_dossier_path_text(),
        None => Ok(None),
    }
}

fn prompt_dossier_path_text() -> Result<Option<String>> {
    ask(Text::new("Path to the evidence dossier JSON file:")
        .with_help_message("Esc to cancel")
        .with_validator(valid_dossier_file)
        .prompt())
}
