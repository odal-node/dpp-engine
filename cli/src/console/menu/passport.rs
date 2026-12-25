//! What can be done with one passport, by the state it is in.

use anyhow::Result;
use console::style;
use dpp_domain::{eol::DeactivationReason, status::PassportStatus, unsold_goods::DiscardReason};
use serde_json::Value;

use super::{
    MenuItem, choose, confirm, document, handover, hint, optional, personal_data, print_err, run,
    text, wire_names,
};
use crate::{
    commands::{
        evidence::run_evidence,
        inspect::{run_eol, run_lint, run_tree},
        lifecycle::{run_history, run_retire, run_supersede, run_suspend},
        publish::run_publish,
        registry::{run_registry, run_registry_abandon, run_registry_handle},
        seal::{run_seal_repair, run_seal_status},
        stats::run_passport_stats,
    },
    config::{Config, export_target},
    core::{
        passport::{action_export, action_get, action_versions},
        types::ExportParams,
        verify::action_verify,
    },
    http::OdalClient,
    stateless::render::{plain, render_passport_details, render_verification_report},
};

const BACK: MenuItem = MenuItem::new("← Back", "");

/// The actions a passport in `status` has. Core's state machine decides what the node
/// accepts; this is what it accepts, so no choice here is refused for the state alone.
/// A passport in a state this build does not know can only be looked at.
fn actions(status: Option<&PassportStatus>) -> Vec<MenuItem> {
    let mut items = vec![MenuItem::new("View details", "what the passport says")];
    let changes: &[MenuItem] = match status {
        Some(PassportStatus::Draft) => &[
            MenuItem::new("Edit", "change the draft in a form"),
            MenuItem::new("Check readiness", "what would stop it from being published"),
            MenuItem::new("Publish", "sign it and make it public"),
            MenuItem::new("Retire", "set this draft aside for good"),
        ],
        Some(PassportStatus::Published) => &[
            MenuItem::new("Correct", "publish a corrected passport in its place"),
            MenuItem::new("Hand over", "move the responsibility to another operator"),
            MenuItem::new("Suspend", "take it offline for now"),
            MenuItem::new("Replace", "by a new passport for the same product"),
            MenuItem::new("End of life", "recycled, destroyed, exported or lost"),
            MenuItem::new("Retire", "close it once its retention period is over"),
        ],
        Some(PassportStatus::Suspended) => &[
            MenuItem::new("Publish again", "put it back online"),
            MenuItem::new("End of life", "recycled, destroyed, exported or lost"),
            MenuItem::new("Retire", "close it once its retention period is over"),
        ],
        // Superseded, retired and deactivated passports are kept and never change.
        _ => &[],
    };
    items.extend_from_slice(changes);
    if status != Some(&PassportStatus::Draft) {
        items.extend([
            MenuItem::new("Evidence dossier", "a signed file that proves its history"),
            MenuItem::new("EU registry", "its registration"),
            MenuItem::new("Seal", "its electronic seal"),
        ]);
    }
    items.extend([
        MenuItem::new("Personal data", "held outside the passport"),
        MenuItem::new("Component tree", "check the passports of its parts"),
        MenuItem::new("Earlier versions", "how it stood before each change"),
        MenuItem::new("History", "who did what, and when"),
        MenuItem::new("Scan telemetry", "how often it was read"),
        BACK,
    ]);
    items
}

/// The menu of one passport, until the person goes back. After a correction it is the
/// menu of the corrected one.
pub(super) async fn passport(id: &str, client: &OdalClient, cfg: &Config) -> Result<()> {
    let mut id = id.to_owned();
    loop {
        // Read again each time: what was just done decides what comes next.
        let doc = match action_get(&id, client, cfg).await {
            Ok(doc) => doc,
            Err(e) => {
                print_err(format!("{e:#}"));
                return Ok(());
            }
        };
        let status = serde_json::from_value(doc["status"].clone()).ok();
        let shown = plain(doc["status"].as_str().unwrap_or_default());
        let name = plain(doc["productName"].as_str().unwrap_or("(unnamed)"));
        let Some(item) = choose(&format!("{name}  [{shown}]"), actions(status.as_ref()))? else {
            return Ok(());
        };
        if item.label == BACK.label {
            return Ok(());
        }
        if item.label == "Correct" {
            if let Some(successor) = document::correct(&doc, client, cfg).await? {
                id = successor;
            }
            continue;
        }
        act(item.label, &id, &name, &doc, client, cfg).await?;
    }
}

async fn act(
    action: &str,
    id: &str,
    name: &str,
    doc: &Value,
    client: &OdalClient,
    cfg: &Config,
) -> Result<()> {
    match action {
        "View details" => {
            println!();
            render_passport_details(doc);
            hint(&format!("odal passport show {id}"));
            println!();
        }
        "Edit" => document::edit(doc, client, cfg).await?,
        "Check readiness" => {
            run(&format!("odal passport lint {id}"), run_lint(id, false)).await;
        }
        "Publish" => {
            println!(
                "\n  {} Publishing signs the passport and makes it public. From then on it is corrected\n  \
                 by a new one and kept for the period the law asks for.\n",
                style("ℹ").cyan()
            );
            if confirm(&format!("Publish \"{name}\"?"))? {
                run(
                    &format!("odal passport publish {id}"),
                    run_publish(Some(id)),
                )
                .await;
            }
        }
        "Publish again" => {
            println!(
                "\n  {} If this passport was suspended because a signing key was stolen, publish its\n  \
                 corrected successor instead.\n",
                style("ℹ").cyan()
            );
            if confirm(&format!("Put \"{name}\" back online?"))? {
                run(
                    &format!("odal passport publish {id}"),
                    run_publish(Some(id)),
                )
                .await;
            }
        }
        "Suspend" => {
            println!(
                "\n  {} A scan answers that the passport is gone until you publish it again.\n",
                style("⚠").yellow()
            );
            if confirm(&format!("Suspend \"{name}\"?"))? {
                run(&format!("odal passport suspend {id}"), run_suspend(id)).await;
            }
        }
        "Retire" => {
            println!(
                "\n  {} This cannot be undone. A published passport stays readable; a draft is never\n  \
                 published.\n",
                style("⚠").red()
            );
            if confirm(&format!("Retire \"{name}\" for good?"))? {
                run(&format!("odal passport retire {id}"), run_retire(id)).await;
            }
        }
        "Hand over" => handover::handover(id, cfg, client).await?,
        "End of life" => end_of_life(id, name).await?,
        "Replace" => replace(doc, id, client, cfg).await?,
        "Evidence dossier" => dossier(id, client, cfg).await?,
        "EU registry" => registry(id).await?,
        "Seal" => seal(id).await?,
        "Personal data" => personal_data::personal_data(doc, client, cfg).await?,
        "Component tree" => {
            run(&format!("odal passport tree {id}"), run_tree(id, false)).await;
        }
        "Earlier versions" => earlier_versions(id, client, cfg).await?,
        "History" => {
            run(&format!("odal passport history {id}"), run_history(id)).await;
        }
        "Scan telemetry" => {
            run(
                &format!("odal passport stats {id}"),
                run_passport_stats(id, 30, false),
            )
            .await;
        }
        _ => {}
    }
    Ok(())
}

/// How a product can end, with what each means.
fn endings() -> Vec<super::IdRow> {
    [
        (DeactivationReason::Recycled, "its materials were recovered"),
        (
            DeactivationReason::Destroyed { derogation: None },
            "destroyed without recovering them",
        ),
        (DeactivationReason::Exported, "it left the Union"),
        (DeactivationReason::Lost, "nobody knows where it is"),
    ]
    .into_iter()
    .filter_map(|(reason, meaning)| {
        let id = serde_json::to_value(reason).ok()?["kind"]
            .as_str()?
            .to_owned();
        Some(super::IdRow {
            label: format!("{id:<11} {meaning}"),
            id,
        })
    })
    .collect()
}

async fn end_of_life(id: &str, name: &str) -> Result<()> {
    println!(
        "\n  {} This cannot be undone. The passport stays readable, because it outlives the product.\n",
        style("⚠").red()
    );
    let Some(reason) = choose("What happened to the product?", endings())? else {
        return Ok(());
    };
    let reason = reason.id;
    let (mut unsold, mut derogation, mut record) = (None, None, None);
    if reason == "destroyed" {
        // Asked in words, not as a yes or no that Enter answers: the ban on destroying
        // unsold products turns on it, and nothing in the passport says it.
        const UNSOLD: &str = "It was never sold";
        let Some(sold) = choose("Was it sold before?", vec!["It was sold", UNSOLD])? else {
            return Ok(());
        };
        unsold = Some(sold == UNSOLD);
        if sold == UNSOLD {
            const NONE: &str = "none applies";
            let mut points = vec![NONE.to_owned()];
            points.extend(wire_names(DiscardReason::ALL));
            println!(
                "\n  {} The Union bans destroying some unsold products (ESPR Art. 25). Delegated\n  \
                 Regulation (EU) 2026/296 Art. 2 lists the exceptions.\n",
                style("ℹ").cyan()
            );
            let Some(point) = choose("Which exception does it rely on?", points)? else {
                return Ok(());
            };
            derogation = Some(point).filter(|p| p != NONE);
            let Some(id) = optional("Id of the discard record that documents it:")? else {
                return Ok(());
            };
            record = id;
        }
    }
    let Some(notes) = optional("Note:")? else {
        return Ok(());
    };
    if confirm(&format!("Declare the end of life of \"{name}\"?"))? {
        run(
            &format!("odal passport eol {id} --reason {reason}"),
            run_eol(
                id,
                &reason,
                derogation.as_deref(),
                unsold,
                notes.as_deref(),
                record.as_deref(),
            ),
        )
        .await;
    }
    Ok(())
}

/// Two steps, because the replacement states which passport it replaces when it is
/// made, and it has to be published before the old one can point to it.
async fn replace(doc: &Value, id: &str, client: &OdalClient, cfg: &Config) -> Result<()> {
    println!(
        "\n  {} For a mistake in the content choose Correct. This is for what a correction keeps,\n  \
         such as the batch or the version of the schema: a new passport of the same product\n  \
         takes the place of this one.\n",
        style("ℹ").cyan()
    );
    let mut waiting = match replacements(id, client, cfg).await {
        Ok(waiting) => waiting,
        Err(e) => {
            print_err(format!("{e:#}"));
            return Ok(());
        }
    };
    if waiting.is_empty() {
        println!("  No published passport says that it replaces this one.\n");
        if !confirm("Make the replacement now?")? {
            return Ok(());
        }
        let Some(new) = document::create_replacement(doc, client, cfg).await? else {
            return Ok(());
        };
        println!("  Publish it, then go back to finish the replacement.\n");
        // Boxed, because the menu of one passport is what called this.
        Box::pin(passport(&new, client, cfg)).await?;
        waiting = match replacements(id, client, cfg).await {
            Ok(waiting) => waiting,
            Err(e) => {
                print_err(format!("{e:#}"));
                println!("  Nothing was replaced yet. Once {new} is published, this finishes it:");
                hint(&format!(
                    "odal passport supersede {id} --superseded-by {new}"
                ));
                println!();
                return Ok(());
            }
        };
        if waiting.is_empty() {
            println!(
                "\n  {} The replacement is not published yet, so nothing was replaced.\n",
                style("ℹ").cyan()
            );
            return Ok(());
        }
    }
    let Some(new) = choose("Which one replaces it?", waiting)? else {
        return Ok(());
    };
    let Some(reason) = optional("Why is it replaced?")? else {
        return Ok(());
    };
    if confirm("Replace it for good?")? {
        run(
            &format!("odal passport supersede {id} --superseded-by {}", new.id),
            run_supersede(id, &new.id, reason.as_deref(), false),
        )
        .await;
    }
    Ok(())
}

/// The published passports that say they replace `id`.
async fn replacements(id: &str, client: &OdalClient, cfg: &Config) -> Result<Vec<super::IdRow>> {
    let published = ExportParams {
        format: "json".to_owned(),
        status_filter: Some("active".to_owned()),
    };
    let all = action_export(&published, client, cfg).await?;
    let all: Vec<Value> = serde_json::from_str(&all.data)?;
    Ok(all
        .iter()
        .filter(|p| p["supersedesId"] == id)
        .map(|p| super::IdRow {
            id: p["id"].as_str().unwrap_or_default().to_owned(),
            label: plain(p["productName"].as_str().unwrap_or("(unnamed)")),
        })
        .collect())
}

async fn dossier(id: &str, client: &OdalClient, cfg: &Config) -> Result<()> {
    let name = format!("dossier-{id}.json");
    let there = export_target(&name)?;
    if there.exists() && !confirm(&format!("{} exists. Replace it?", there.display()))? {
        return Ok(());
    }
    let made = run(
        &format!("odal passport evidence {id} -o {name}"),
        run_evidence(id, Some(&name)),
    )
    .await;
    if made && confirm("Check the dossier now?")? {
        match action_verify(&name, client, cfg).await {
            Ok(report) => {
                println!();
                render_verification_report(&report, &name);
                hint(&format!("odal verify {name}"));
                println!();
            }
            Err(e) => print_err(format!("{e:#}")),
        }
    }
    Ok(())
}

async fn registry(id: &str) -> Result<()> {
    let items = vec![
        MenuItem::new("Status", "what the EU registry answered"),
        MenuItem::new("Record a handle", "the registry's number for a submission"),
        MenuItem::new("Give up", "stop a submission the registry never took"),
        BACK,
    ];
    while let Some(item) = choose("EU registry", items.clone())? {
        match item.label {
            "Status" => {
                run(
                    &format!("odal registry {id}"),
                    run_registry(Some(id), false),
                )
                .await;
            }
            "Record a handle" => {
                if let Some(handle) = text("The registry's correlation id:", "")? {
                    run(
                        &format!("odal registry handle {id} {handle}"),
                        run_registry_handle(id, &handle, false),
                    )
                    .await;
                }
            }
            "Give up" => {
                let Some(reason) = text("Why is it given up?", "")? else {
                    continue;
                };
                if confirm("Give up this submission?")? {
                    run(
                        &format!("odal registry abandon {id} --reason …"),
                        run_registry_abandon(id, &reason, false),
                    )
                    .await;
                }
            }
            _ => break,
        }
    }
    Ok(())
}

async fn seal(id: &str) -> Result<()> {
    let items = vec![
        MenuItem::new("Status", "whether it is sealed, and the seal verifies"),
        MenuItem::new("Repair", "ask for a new seal when this one is broken"),
        BACK,
    ];
    while let Some(item) = choose("Seal", items.clone())? {
        match item.label {
            "Status" => {
                run(
                    &format!("odal seal status {id}"),
                    run_seal_status(Some(id), false),
                )
                .await;
            }
            "Repair" => {
                println!(
                    "\n  {} A new seal costs a seal. The node refuses unless this one is broken.\n",
                    style("ℹ").cyan()
                );
                if confirm("Ask for a new seal?")? {
                    run(
                        &format!("odal seal repair {id}"),
                        run_seal_repair(id, false),
                    )
                    .await;
                }
            }
            _ => break,
        }
    }
    Ok(())
}

async fn earlier_versions(id: &str, client: &OdalClient, cfg: &Config) -> Result<()> {
    let versions = match action_versions(id, None, client, cfg).await {
        Ok(versions) => versions,
        Err(e) => {
            print_err(format!("{e:#}"));
            return Ok(());
        }
    };
    hint(&format!("odal passport versions {id}"));
    if versions.is_empty() {
        println!("  It has never been changed, so there is no earlier version.\n");
        return Ok(());
    }
    let rows: Vec<String> = versions
        .iter()
        .map(|v| {
            let part = |at: &str| plain(v.pointer(at).and_then(Value::as_str).unwrap_or("—"));
            format!(
                "until {}  {:<10} {}",
                part("/supersededAt"),
                part("/doc/status"),
                part("/doc/productName"),
            )
        })
        .collect();
    while let Some(row) = choose("Which version do you want to see?", rows.clone())? {
        let at = rows.iter().position(|r| *r == row).unwrap_or_default();
        println!();
        render_passport_details(&versions[at]["doc"]);
        println!();
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{actions, endings};
    use dpp_domain::status::PassportStatus;

    #[test]
    fn every_way_to_end_is_offered_under_its_own_name() {
        let names: Vec<String> = endings().into_iter().map(|ending| ending.id).collect();
        assert_eq!(names.len(), 4, "{names:?}");
        assert!(names.contains(&"destroyed".to_owned()), "{names:?}");
    }

    /// Each change is offered in exactly the states core lets it leave.
    #[test]
    fn a_state_offers_the_changes_core_allows_from_it() {
        use PassportStatus::*;
        let states = [
            Draft,
            Published,
            Suspended,
            Retired,
            Superseded,
            Deactivated,
        ];
        for from in &states {
            let offered: Vec<&str> = actions(Some(from)).iter().map(|i| i.label).collect();
            for (labels, to) in [
                (&["Publish", "Publish again"][..], Published),
                (&["Suspend"], Suspended),
                (&["Retire"], Retired),
                (&["Correct"], Superseded),
                (&["Replace"], Superseded),
                (&["End of life"], Deactivated),
            ] {
                assert_eq!(
                    labels.iter().any(|label| offered.contains(label)),
                    from.can_transition_to(&to),
                    "{from} to {to}: {offered:?}"
                );
            }
        }
    }
}
