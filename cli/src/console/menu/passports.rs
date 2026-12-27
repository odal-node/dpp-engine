//! Passports menu: make, import, check, publish, find and export them. What is done
//! with one passport is in `passport.rs`, reached from the list.

use anyhow::Result;
use console::style;
use inquire::{Select, Text};

use super::super::validators::valid_import_file;
use super::{
    MenuItem, argument, ask, choose, client, confirm, document, file_path, hint, passport,
    print_err, rules, run, skip_msg, text,
};
use crate::{
    commands::{
        export::run_export, import::import_file, publish::run_publish, stats::run_operator_stats,
        validate::run_validate,
    },
    config::Config,
    core::{
        catalog::action_schema_list,
        passport::{action_find_by_identity, action_list, action_validate, states_product_group},
        types::{ListParams, PassportSummary},
    },
    http::OdalClient,
    stateless::render::{plain, render_validation_report},
};

const PASSPORTS: &[MenuItem] = &[
    MenuItem::new("Browse / search", "list passports and act on one"),
    MenuItem::new("Find by identifier", "a GTIN, a link or a DID"),
    MenuItem::new("Create one", "fill in a new passport in a form"),
    MenuItem::new("Import", "create draft passports from a file"),
    MenuItem::new("Import template", "a CSV file to fill in and import"),
    MenuItem::new("Check a file", "try a JSON passport without creating it"),
    MenuItem::new("Validate", "check drafts for missing fields"),
    MenuItem::new("Publish all drafts", "sign and publish every draft"),
    MenuItem::new("Scan telemetry", "resolution counts across your passports"),
    MenuItem::new("Export", "export passports to JSON or CSV"),
    MenuItem::new("← Back", ""),
];

/// Every state a passport can be in, as the node spells it.
const STATES: [&str; 6] = [
    "draft",
    "active",
    "suspended",
    "superseded",
    "retired",
    "deactivated",
];

pub(super) async fn passports() -> Result<()> {
    while let Some(item) = choose("Passports — what would you like to do?", PASSPORTS.to_vec())? {
        if item.label == "← Back" {
            break;
        }
        let (client, cfg) = match client() {
            Ok(c) => c,
            Err(e) => {
                print_err(e);
                continue;
            }
        };
        match item.label {
            "Browse / search" => browse(&client, &cfg).await?,
            "Find by identifier" => find(&client, &cfg).await?,
            "Create one" => {
                if let Some(id) = document::create(&client, &cfg).await? {
                    passport::passport(&id, &client, &cfg).await?;
                }
            }
            "Import" => import(&client, &cfg).await?,
            "Import template" => rules::template().await?,
            "Check a file" => {
                if let Some(file) = file_path("Path to the JSON file:")? {
                    run(
                        &format!("odal passport validate {}", argument(&file)),
                        run_validate(Some(file.clone())),
                    )
                    .await;
                }
            }
            "Validate" => {
                validate(&client, &cfg).await?;
                println!();
            }
            "Publish all drafts" => {
                println!(
                    "\n  {} This signs {} draft and makes it public. The period a passport has to be kept\n  \
                     starts now.\n  {} To publish just one, use Browse / search → select it → Publish.\n",
                    style("ℹ").cyan(),
                    style("every").bold(),
                    style("→").dim()
                );
                if confirm("Publish all draft passports?")? {
                    run("odal passport publish", run_publish(None)).await;
                }
            }
            "Scan telemetry" => {
                run("odal stats", run_operator_stats(30, false)).await;
            }
            "Export" => export().await?,
            _ => {}
        }
    }
    Ok(())
}

async fn import(client: &OdalClient, cfg: &Config) -> Result<()> {
    let Some(file) = prompt_import_file(cfg.is_localhost()).await? else {
        return Ok(());
    };
    let mut command = format!("odal passport import {}", argument(&file));
    let mut group = None;
    if !states_product_group(&file) {
        println!(
            "\n  {} The file does not say what kind of product its rows are.\n",
            style("ℹ").cyan()
        );
        let groups = match action_schema_list(client, cfg).await {
            Ok(rows) => rows.into_iter().map(|row| row.product_group).collect(),
            Err(e) => {
                print_err(format!("{e:#}"));
                return Ok(());
            }
        };
        let Some(chosen) = choose("What kind of product is it?", groups)? else {
            return Ok(());
        };
        command.push_str(&format!(" --product-group {chosen}"));
        group = Some(chosen);
    }
    println!();
    let imported = import_file(&file, group, client, cfg).await;
    hint(&command);
    println!();
    match imported {
        Ok(summary) if summary.created > 0 => {
            if confirm(&format!("Check your drafts now ({} new)?", summary.created))? {
                validate(client, cfg).await?;
                println!();
            }
        }
        Ok(_) => {}
        Err(e) => print_err(format!("{e:#}")),
    }
    Ok(())
}

async fn export() -> Result<()> {
    let Some(format) = choose("Format?", vec!["json", "csv"])? else {
        return Ok(());
    };
    let Some(status) = ask_state("Which passports?")? else {
        return Ok(());
    };
    let Some(output) = ask(Text::new("Output file (blank = print here):")
        .with_help_message(skip_msg())
        .prompt())?
    else {
        return Ok(());
    };
    let output = Some(output.trim()).filter(|o| !o.is_empty());
    let mut command = format!("odal passport export --format {format}");
    if let Some(status) = status {
        command.push_str(&format!(" --status {status}"));
    }
    if let Some(file) = output {
        command.push_str(&format!(" -o {file}"));
    }
    run(&command, run_export(format, status, output)).await;
    Ok(())
}

/// One state, or all of them, which is the inner `None`.
fn ask_state(question: &str) -> Result<Option<Option<&'static str>>> {
    const ALL: &str = "all";
    let mut states = vec![ALL];
    states.extend(STATES);
    Ok(choose(question, states)?.map(|state| (state != ALL).then_some(state)))
}

/// Choose an import file. On a local node we open the native OS file picker so
/// the operator browses their whole machine — no `../../../` path typing. The
/// typed-path prompt stays as the fallback: it's the only sensible option for a
/// remote node, and the safety net if the dialog can't open (localhost reached
/// over SSH, no display, or the operator cancels the dialog).
async fn prompt_import_file(self_hosted: bool) -> Result<Option<String>> {
    if !self_hosted {
        return prompt_import_path_text();
    }
    match ask(
        Select::new("Choose your import file:", vec!["Browse…", "Type a path"])
            .with_help_message("↑↓ · ⏎ select · Esc to cancel")
            .prompt(),
    )? {
        Some("Browse…") => match super::super::file_picker::pick_import_file().await {
            Some(path) => {
                super::super::file_picker::remember_import_dir(&path);
                Ok(Some(path.to_string_lossy().into_owned()))
            }
            None => prompt_import_path_text(),
        },
        Some(_) => prompt_import_path_text(),
        None => Ok(None),
    }
}

/// The classic typed-path prompt, validated to an existing csv/tsv/json file.
fn prompt_import_path_text() -> Result<Option<String>> {
    Ok(ask(Text::new("Path to CSV, TSV, or JSON file:")
        .with_help_message("Esc to cancel")
        .with_validator(valid_import_file)
        .prompt())?
    .map(|typed| typed.trim().to_owned()))
}

// ── Browse / search ───────────────────────────────────────────────────────────

/// A selectable row in the browser: a passport to act on, or a control.
#[derive(Clone)]
enum BrowseChoice {
    Passport(PassportSummary),
    NextPage,
    Back,
}

impl std::fmt::Display for BrowseChoice {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            // Every field is stored text from another operator's draft, so each one
            // passes through the terminal-safe filter before it reaches the menu.
            BrowseChoice::Passport(p) => write!(
                f,
                "{} {:<11} {:<30} {:<9} {}",
                status_dot(&p.status),
                plain(&p.status),
                truncate_label(&plain(&p.product_name), 30),
                plain(&p.product_group),
                plain(p.batch.as_deref().unwrap_or("—")),
            ),
            BrowseChoice::NextPage => write!(f, "{}", style("→ Next page").cyan()),
            BrowseChoice::Back => write!(f, "← Back"),
        }
    }
}

/// Colour-coded status dot (alignment-safe: always one visible glyph).
fn status_dot(status: &str) -> String {
    let dot = match status {
        "draft" => style("●").dim(),
        "active" => style("●").green(),
        "suspended" => style("●").yellow(),
        "retired" | "deactivated" => style("●").red(),
        _ => style("●").white(),
    };
    dot.to_string()
}

fn truncate_label(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_owned()
    } else {
        let head: String = s.chars().take(max.saturating_sub(1)).collect();
        format!("{head}…")
    }
}

/// Equivalent stateless command for the current filter/search, shown as a hint.
fn browse_hint(status: Option<&str>, q: Option<&str>) -> String {
    let mut cmd = String::from("odal passport list");
    if let Some(s) = status {
        cmd.push_str(&format!(" --status {s}"));
    }
    if let Some(query) = q {
        cmd.push_str(&format!(" --q \"{query}\""));
    }
    cmd
}

/// Browse / search passports, then act on a selected one — the operator never
/// types or copies a UUID.
async fn browse(client: &OdalClient, cfg: &Config) -> Result<()> {
    let Some(status) = ask_state("Filter by status:")? else {
        return Ok(());
    };
    let Some(q) = super::optional("Search (product · batch · manufacturer):")? else {
        return Ok(());
    };
    hint(&browse_hint(status, q.as_deref()));

    const PAGE: u32 = 50;
    let mut skip = 0u32;
    loop {
        let params = ListParams {
            status: status.map(str::to_owned),
            q: q.clone(),
            facility_id: None,
            limit: PAGE,
            skip,
        };
        let page = match action_list(&params, client, cfg).await {
            Ok(p) => p,
            Err(e) => {
                print_err(e);
                return Ok(());
            }
        };

        if page.rows.is_empty() {
            println!("\n  {} No passports match.\n", style("ℹ").cyan());
            return Ok(());
        }

        let shown = skip as u64 + page.rows.len() as u64;
        let mut choices: Vec<BrowseChoice> = page
            .rows
            .iter()
            .cloned()
            .map(BrowseChoice::Passport)
            .collect();
        if page.has_more {
            choices.push(BrowseChoice::NextPage);
        }
        choices.push(BrowseChoice::Back);

        // `total` is only meaningful without a text search (vault count ignores q).
        let counted = if q.is_some() {
            format!("{} match", page.rows.len())
        } else {
            format!("{}–{} of {}", skip + 1, shown, page.total)
        };
        match choose(&format!("Passports {counted}  (⏎ to act on one)"), choices)? {
            Some(BrowseChoice::Passport(p)) => passport::passport(&p.id, client, cfg).await?,
            Some(BrowseChoice::NextPage) => skip += PAGE,
            Some(BrowseChoice::Back) | None => return Ok(()),
        }
    }
}

/// From what is printed on a product to its passport.
async fn find(client: &OdalClient, cfg: &Config) -> Result<()> {
    let groups = match action_schema_list(client, cfg).await {
        Ok(rows) => rows.into_iter().map(|row| row.product_group).collect(),
        Err(e) => {
            print_err(format!("{e:#}"));
            return Ok(());
        }
    };
    let Some(group) = choose("What kind of product is it?", groups)? else {
        return Ok(());
    };
    let Some(identifier) = text("Its GTIN (14 digits), link or DID:", "")? else {
        return Ok(());
    };
    let Some(batch) = super::optional("Batch:")? else {
        return Ok(());
    };
    hint(&format!(
        "odal passport find --product-group {group} --identifier {identifier}"
    ));
    match action_find_by_identity(&group, &identifier, batch.as_deref(), client, cfg).await {
        Ok(Some(found)) => passport::passport(&found.id, client, cfg).await?,
        Ok(None) => println!("\n  {} No passport carries it.\n", style("ℹ").cyan()),
        Err(e) => print_err(format!("{e:#}")),
    }
    Ok(())
}

/// Check the drafts and, when they all pass, offer to publish them.
async fn validate(client: &OdalClient, cfg: &Config) -> Result<()> {
    let report = match action_validate(client, cfg).await {
        Ok(report) => report,
        Err(e) => {
            print_err(e);
            return Ok(());
        }
    };
    println!();
    render_validation_report(&report);
    let has_issues = report.records.iter().any(|r| !r.issues.is_empty());
    if has_issues {
        println!(
            "\n  {} Some drafts have to be completed first: Browse / search → select it → Edit.",
            style("⚠").yellow()
        );
    }
    hint("odal passport validate");
    println!();
    if !has_issues
        && !report.records.is_empty()
        && confirm("All drafts pass. Publish them all now?")?
    {
        run("odal passport publish", run_publish(None)).await;
    }
    Ok(())
}
