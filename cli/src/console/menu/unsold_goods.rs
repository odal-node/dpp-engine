//! Unsold goods menu: the discards ESPR Art. 24 asks an operator to report.

use std::path::Path;

use anyhow::{Context as _, Result};
use chrono::NaiveDate;
use console::style;
use dpp_domain::unsold_goods::{EvidenceKind, RECORD_SCHEMA_KEY, document_schemas};
use inquire::{Text, validator::Validation};
use serde_json::{Map, Value};

use super::{
    Attempts, IdRow, MenuItem, argument, ask, choose, client, confirm, file_path, hint, optional,
    print_err, run, save_as, skip_msg, text, wire_names,
};
use crate::{
    commands::unsold_goods::{
        run_discard_attach, run_discard_erasable, run_discard_erase, run_discard_export,
        run_discard_list, run_discard_missing, run_disclosure_draft, run_disclosure_list,
        run_disclosure_publish,
    },
    console::{schema_form::fill, validators::valid_optional_amount},
    core::unsold_goods::{
        action_discard_erasable, action_discard_list, action_discard_record, stored_record_id,
    },
    stateless::render::plain,
};

const UNSOLD_GOODS: &[MenuItem] = &[
    MenuItem::new("Record", "one discard of unsold products"),
    MenuItem::new("List", "the discards of a year"),
    MenuItem::new("Attach", "add a document to a record"),
    MenuItem::new("Missing", "the evidence a record still lacks"),
    MenuItem::new("Disclosure", "a year's report of its discards"),
    MenuItem::new("Export", "a period's records and documents in one ZIP"),
    MenuItem::new("Erasable", "documents that need not be kept any more"),
    MenuItem::new("Erase", "remove those documents for good"),
    MenuItem::new("← Back", ""),
];

const DISCLOSURE: &[MenuItem] = &[
    MenuItem::new("Draft", "what the year adds up to; nothing is stored"),
    MenuItem::new("Publish", "the year, or a correction of it"),
    MenuItem::new("List", "every published version"),
    MenuItem::new("← Back", ""),
];

/// What a document can show. Core lists the kinds nowhere, so a test holds these to the
/// ones its evidence rules ask for.
const EVIDENCE_KINDS: [EvidenceKind; 17] = [
    EvidenceKind::DeliveryDocumentation,
    EvidenceKind::TreatmentStatement,
    EvidenceKind::WasteOperatorSourceDocumentation,
    EvidenceKind::SafetyAssessment,
    EvidenceKind::ChemicalsTestReport,
    EvidenceKind::NonComplianceSelfAssessment,
    EvidenceKind::InfringementDecision,
    EvidenceKind::InfringementNotification,
    EvidenceKind::InternalInvestigation,
    EvidenceKind::IpLicenceOrContract,
    EvidenceKind::DestructionJustification,
    EvidenceKind::ReuseFeasibilityAssessment,
    EvidenceKind::QualityAssessmentEvidence,
    EvidenceKind::InspectionRecord,
    EvidenceKind::DonationOfferEvidence,
    EvidenceKind::DonationReceiptDeclaration,
    EvidenceKind::DerogationStatement,
];

pub(super) async fn unsold_goods() -> Result<()> {
    while let Some(item) = choose(
        "Unsold goods — what would you like to do?",
        UNSOLD_GOODS.to_vec(),
    )? {
        match item.label {
            "Record" => record().await?,
            "List" => {
                if let Some((start, end)) = year()? {
                    run(
                        &format!("odal unsold-goods list --start {start} --end {end}"),
                        run_discard_list(&start, &end, false),
                    )
                    .await;
                }
            }
            "Attach" => {
                let Some(record) = pick().await? else {
                    continue;
                };
                let Some(kind) = choose("What does it show?", wire_names(&EVIDENCE_KINDS))? else {
                    continue;
                };
                let Some(file) = file_path("Path to the document:")? else {
                    continue;
                };
                let Some(units) = amount("How many units does it say were handed over?")? else {
                    continue;
                };
                let Some(grams) = amount("How many grams does it say were handed over?")? else {
                    continue;
                };
                let mut command = format!(
                    "odal unsold-goods attach {} --kind {kind} --file {}",
                    record.id,
                    argument(&file)
                );
                for (flag, stated) in [("units", units), ("grams", grams)] {
                    if let Some(stated) = stated {
                        command.push_str(&format!(" --{flag} {stated}"));
                    }
                }
                run(
                    &command,
                    run_discard_attach(&record.id, &kind, Path::new(&file), units, grams),
                )
                .await;
            }
            "Missing" => {
                if let Some(record) = pick().await? {
                    run(
                        &format!("odal unsold-goods missing {}", record.id),
                        run_discard_missing(&record.id),
                    )
                    .await;
                }
            }
            "Disclosure" => disclosure().await?,
            "Erasable" => {
                run("odal unsold-goods erasable", run_discard_erasable()).await;
            }
            "Erase" => erase().await?,
            "Export" => {
                let Some((from, to)) = days("period")? else {
                    continue;
                };
                let Some(out) = save_as("discard-records.zip")? else {
                    continue;
                };
                run(
                    &format!(
                        "odal unsold-goods export --from {from} --to {to} --out {}",
                        argument(&out)
                    ),
                    run_discard_export(&from, &to, Path::new(&out)),
                )
                .await;
            }
            _ => break,
        }
    }
    Ok(())
}

/// Erase the documents that are on the screen when the person says yes, and no other.
async fn erase() -> Result<()> {
    const COMMAND: &str = "odal unsold-goods erase <sha256>... --yes";
    let listed = match client() {
        Ok((client, cfg)) => action_discard_erasable(&client, &cfg).await,
        Err(e) => Err(e),
    };
    let listed = match listed {
        Ok(listed) => listed,
        Err(e) => {
            print_err(format!("{e:#}"));
            return Ok(());
        }
    };
    let part = |file: &Value, key: &str| plain(file[key].as_str().unwrap_or("—"));
    let mut files = Vec::new();
    println!();
    for file in listed.as_array().into_iter().flatten() {
        println!("  {}  {}", part(file, "sha256"), part(file, "basis"));
        files.push(part(file, "sha256"));
    }
    if files.is_empty() {
        println!("  {} There is nothing to erase.", style("ℹ").cyan());
        hint(COMMAND);
        println!();
        return Ok(());
    }
    if confirm(&format!("Erase these {} for good?", files.len()))? {
        run(COMMAND, run_discard_erase(&files, true)).await;
    }
    Ok(())
}

async fn disclosure() -> Result<()> {
    while let Some(item) = choose("Disclosure of a year", DISCLOSURE.to_vec())? {
        match item.label {
            "Draft" => {
                let Some((start, end)) = year()? else {
                    continue;
                };
                let Some(file) = report_file()? else {
                    continue;
                };
                run(
                    &format!(
                        "odal unsold-goods disclosure draft --financial-year-start {start} \
                         --financial-year-end {end} --input {}",
                        argument(&file)
                    ),
                    run_disclosure_draft(&start, &end, Path::new(&file), false),
                )
                .await;
            }
            "Publish" => publish().await?,
            "List" => {
                run(
                    "odal unsold-goods disclosure list",
                    run_disclosure_list(false),
                )
                .await;
            }
            _ => break,
        }
    }
    Ok(())
}

async fn publish() -> Result<()> {
    const HERE: &str = "In a report this node signs";
    const ELSEWHERE: &str = "In our sustainability report";
    let Some((start, end)) = year()? else {
        return Ok(());
    };
    let Some(place) = choose("Where is the year disclosed?", vec![HERE, ELSEWHERE])? else {
        return Ok(());
    };
    let (mut file, mut url, mut published_on) = (None, None, None);
    if place == HERE {
        file = report_file()?;
        if file.is_none() {
            return Ok(());
        }
    } else {
        url = text("Address of the report:", "Starts with https://")?;
        if url.is_none() {
            return Ok(());
        }
        published_on = day("Day it was published:")?;
        if published_on.is_none() {
            return Ok(());
        }
    }
    let Some(supersedes) = optional("Id of the version it corrects, if it corrects one:")? else {
        return Ok(());
    };
    println!(
        "\n  {} A published version stays public. A mistake in it is corrected by a new one.\n",
        style("⚠").yellow()
    );
    if !confirm("Publish it?")? {
        return Ok(());
    }
    let mut command = format!(
        "odal unsold-goods disclosure publish --financial-year-start {start} \
         --financial-year-end {end}"
    );
    for (flag, value) in [
        ("input", &file),
        ("sustainability-report-url", &url),
        ("published-on", &published_on),
        ("supersedes", &supersedes),
    ] {
        if let Some(value) = value {
            command.push_str(&format!(" --{flag} {}", argument(value)));
        }
    }
    let publication = run_disclosure_publish(
        &start,
        &end,
        file.as_deref().map(Path::new),
        url.as_deref(),
        published_on.as_deref(),
        supersedes.as_deref(),
    );
    run(&command, publication).await;
    Ok(())
}

/// What the records do not say: who reports, how the lines are described, the measures.
fn report_file() -> Result<Option<String>> {
    file_path("Path to the JSON file with entity, lineDescriptions and measures:")
}

async fn record() -> Result<()> {
    let schemas = document_schemas();
    let schema: Value = schemas
        .latest(RECORD_SCHEMA_KEY)
        .and_then(|(_, schema)| serde_json::from_str(schema).ok())
        .context("this build holds no discard-record schema")?;
    let (client, cfg) = match client() {
        Ok(c) => c,
        Err(e) => {
            print_err(e);
            return Ok(());
        }
    };
    let mut discard = Map::new();
    let mut attempts = Attempts::new();
    loop {
        if !fill("Discard", "Record it", &schema, &mut discard)? {
            attempts.left();
            return Ok(());
        }
        println!(
            "\n  {} A recorded discard cannot be deleted.\n",
            style("⚠").yellow()
        );
        if !confirm("Record this discard?")? {
            continue;
        }
        let record = Value::Object(discard.clone());
        let key = Some(attempts.key());
        let stored = action_discard_record(&record, &[], key, &client, &cfg).await;
        match stored.and_then(|answer| stored_record_id(&answer).map(str::to_owned)) {
            Ok(id) => {
                println!("\n  {} Recorded as {id}.", style("✓").green());
                hint("odal unsold-goods record <file.json>");
                println!();
                return Ok(());
            }
            Err(e) => attempts.failed(&e),
        }
    }
}

/// What a document says was handed over, if it says so. Nothing when the person goes back.
fn amount(question: &str) -> Result<Option<Option<u64>>> {
    Ok(ask(Text::new(question)
        .with_help_message(skip_msg())
        .with_validator(valid_optional_amount)
        .prompt())?
    .map(|typed| typed.trim().parse().ok()))
}

fn day(question: &str) -> Result<Option<String>> {
    Ok(ask(Text::new(question)
        .with_help_message("As YYYY-MM-DD · Esc to cancel")
        .with_validator(|typed: &str| {
            Ok(match typed.trim().parse::<NaiveDate>() {
                Ok(_) => Validation::Valid,
                Err(_) => Validation::Invalid("Enter a day as YYYY-MM-DD".into()),
            })
        })
        .prompt())?
    .map(|typed| typed.trim().to_owned()))
}

/// The two days a financial year runs between.
fn year() -> Result<Option<(String, String)>> {
    days("financial year")
}

fn days(of: &str) -> Result<Option<(String, String)>> {
    let Some(first) = day(&format!("First day of the {of}:"))? else {
        return Ok(None);
    };
    Ok(day(&format!("Last day of the {of}:"))?.map(|last| (first, last)))
}

async fn pick() -> Result<Option<IdRow>> {
    let Some((start, end)) = year()? else {
        return Ok(None);
    };
    let records = match client() {
        Ok((client, cfg)) => action_discard_list(&start, &end, &client, &cfg).await,
        Err(e) => Err(e),
    };
    let rows: Vec<IdRow> = match records {
        Ok(records) => records
            .iter()
            .map(|r| {
                let part = |at: &str| plain(r.pointer(at).and_then(Value::as_str).unwrap_or("—"));
                IdRow {
                    id: r["id"].as_str().unwrap_or_default().to_owned(),
                    label: format!(
                        "{}  {}",
                        part("/record/discardedOn"),
                        part("/record/description")
                    ),
                }
            })
            .collect(),
        Err(e) => {
            print_err(format!("{e:#}"));
            return Ok(None);
        }
    };
    if rows.is_empty() {
        println!(
            "\n  {} No discard was recorded in that year.\n",
            style("ℹ").cyan()
        );
        return Ok(None);
    }
    choose("Which record?", rows)
}

#[cfg(test)]
mod tests {
    use super::EVIDENCE_KINDS;
    use dpp_domain::unsold_goods::{DiscardReason, EvidenceKind, derogation_evidence};

    #[test]
    fn every_kind_a_derogation_asks_for_is_offered() {
        for reason in DiscardReason::ALL {
            for requirement in derogation_evidence(*reason) {
                let asked = serde_json::to_value(requirement).expect("JSON");
                for kind in asked["anyOf"].as_array().expect("the kinds that meet it") {
                    let kind: EvidenceKind = serde_json::from_value(kind.clone()).expect("a kind");
                    assert!(EVIDENCE_KINDS.contains(&kind), "{kind:?} is not offered");
                }
            }
        }
    }
}
