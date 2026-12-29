//! `odal unsold-goods` — record and read the ESPR Art. 24 and Art. 25 discards.

use std::path::Path;

use anyhow::{Context as _, Result};
use serde_json::Value;

use crate::core::unsold_goods::{
    action_discard_attach, action_discard_erasable, action_discard_erase, action_discard_export,
    action_discard_list, action_discard_missing, action_discard_record, action_disclosure_draft,
    action_disclosure_list, action_disclosure_publish, attached_sha256, missing_requirements,
    stored_record_id,
};

/// `odal unsold-goods record` — record one discard from a file.
///
/// Prints the retry advice on the write itself: the route serves no `DELETE`, so
/// a discard recorded twice stays counted twice.
pub async fn run_discard_record(file: &Path, passports: &[String]) -> Result<()> {
    let text =
        std::fs::read_to_string(file).with_context(|| format!("reading {}", file.display()))?;
    let record: Value =
        serde_json::from_str(&text).with_context(|| format!("{} is not JSON", file.display()))?;
    let (client, cfg) = crate::http::load_client()?;
    let stored = action_discard_record(&record, passports, None, &client, &cfg).await?;

    let id = stored_record_id(&stored)?;
    println!("Recorded discard {id}.");
    println!();
    println!("There is no delete — pass --idempotency-key if you retry this.");
    Ok(())
}

/// `odal unsold-goods list` — the discards of a financial year, earliest first.
pub async fn run_discard_list(start: &str, end: &str, json: bool) -> Result<()> {
    let (client, cfg) = crate::http::load_client()?;
    let records = action_discard_list(start, end, &client, &cfg).await?;

    if json {
        println!("{}", serde_json::to_string_pretty(&records)?);
        return Ok(());
    }
    if records.is_empty() {
        println!("No discard records between {start} and {end}.");
        return Ok(());
    }
    println!(
        "{:<36}  {:<10}  {:<18}  {:>10}  {:>8}",
        "ID", "DISCARDED", "TREATMENT", "GRAMS", "LINT"
    );
    for r in &records {
        let record = r.get("record");
        let text = |key: &str| {
            record
                .and_then(|v| v.get(key))
                .and_then(Value::as_str)
                .unwrap_or("-")
                .to_owned()
        };
        let grams = record
            .and_then(|v| v.pointer("/weight/grams"))
            .and_then(Value::as_u64)
            .map_or_else(|| "-".to_owned(), |g| g.to_string());
        let lint_count = r
            .get("lint")
            .and_then(Value::as_array)
            .map_or_else(|| "-".to_owned(), |findings| findings.len().to_string());
        println!(
            "{:<36}  {:<10}  {:<18}  {grams:>10}  {lint_count:>8}",
            r.get("id").and_then(Value::as_str).unwrap_or("-"),
            text("discardedOn"),
            text("treatment"),
        );
    }
    println!("\n{} record(s).", records.len());
    Ok(())
}

/// `odal unsold-goods export` — save one period's records and evidence as a ZIP.
pub async fn run_discard_export(from: &str, to: &str, out: &Path) -> Result<()> {
    let (client, cfg) = crate::http::load_client()?;
    let archive = action_discard_export(from, to, &client, &cfg).await?;
    std::fs::write(out, archive).with_context(|| format!("writing {}", out.display()))?;
    println!(
        "Exported discard records between {from} and {to} to {}.",
        out.display()
    );
    Ok(())
}

/// `odal unsold-goods erasable` — list evidence bytes past their retention date.
pub async fn run_discard_erasable() -> Result<()> {
    let (client, cfg) = crate::http::load_client()?;
    let files = action_discard_erasable(&client, &cfg).await?;
    if files.as_array().is_some_and(Vec::is_empty) {
        println!("No evidence files are currently erasable.");
        return Ok(());
    }
    println!("{}", serde_json::to_string_pretty(&files)?);
    Ok(())
}

/// `odal unsold-goods erase` — explicitly confirm and erase eligible bytes.
pub async fn run_discard_erase(sha256: &[String], yes: bool) -> Result<()> {
    if !yes {
        anyhow::bail!(
            "Refusing to erase evidence bytes without --yes; inspect `odal unsold-goods erasable` first"
        );
    }
    let (client, cfg) = crate::http::load_client()?;
    let answer = action_discard_erase(sha256, &client, &cfg).await?;
    let named = |member: &str| {
        answer[member]
            .as_array()
            .with_context(|| format!("the node's answer has no list `{member}`"))
    };
    for file in named("erased")? {
        println!(
            "Erased {} ({}).",
            plain(file, "sha256"),
            plain(file, "erasedAt")
        );
    }
    for file in named("kept")? {
        let sha256 = file.as_str().unwrap_or("-");
        println!("Kept {sha256}: it may not be erased, or the node does not know it.");
    }
    Ok(())
}

/// `odal unsold-goods attach` — attach a document and its stated delivery figure.
pub async fn run_discard_attach(
    record_id: &str,
    kind: &str,
    file: &Path,
    units: Option<u64>,
    grams: Option<u64>,
) -> Result<()> {
    let (client, cfg) = crate::http::load_client()?;
    let attached =
        action_discard_attach(record_id, kind, file, units, grams, &client, &cfg).await?;
    let sha = attached_sha256(&attached)?;
    println!("Attached {} as {kind} (sha256 {sha}).", file.display());
    if let Some(figure) = attached.get("figure") {
        println!("Delivery figure: {}", serde_json::to_string(figure)?);
    }
    Ok(())
}

/// `odal unsold-goods missing` — the evidence a discard record still lacks.
pub async fn run_discard_missing(record_id: &str) -> Result<()> {
    let (client, cfg) = crate::http::load_client()?;
    let answer = action_discard_missing(record_id, &client, &cfg).await?;
    let missing = missing_requirements(&answer)?;
    if missing.is_empty() {
        println!("Nothing is missing for this record.");
        return Ok(());
    }
    println!("Missing evidence:");
    for (kinds, basis) in &missing {
        println!("  one of {} ({basis})", kinds.join(", "));
    }
    Ok(())
}

/// A member as text a person reads, or copies into the next command: a string without its
/// quotes, and `-` where there is none.
fn plain(object: &Value, member: &str) -> String {
    match object.get(member) {
        None | Some(Value::Null) => "-".to_owned(),
        Some(Value::String(text)) => text.clone(),
        Some(other) => other.to_string(),
    }
}

/// `odal unsold-goods disclosure draft` — compute a year's disclosure without storing it.
pub async fn run_disclosure_draft(start: &str, end: &str, input: &Path, json: bool) -> Result<()> {
    let text =
        std::fs::read_to_string(input).with_context(|| format!("reading {}", input.display()))?;
    let input_body: Value =
        serde_json::from_str(&text).with_context(|| format!("{} is not JSON", input.display()))?;
    let (client, cfg) = crate::http::load_client()?;
    let draft = action_disclosure_draft(&input_body, start, end, &client, &cfg).await?;

    if json {
        println!("{}", serde_json::to_string_pretty(&draft)?);
        return Ok(());
    }

    println!("Unsold-goods disclosure draft: {start} to {end}");
    println!("Exempt: {}", plain(&draft, "exempt"));
    println!("Disclosure due by: {}", plain(&draft, "disclosureDueBy"));
    println!("\nLines:");
    if let Some(lines) = draft.pointer("/report/lines").and_then(Value::as_array) {
        if lines.is_empty() {
            println!("  (none)");
        } else {
            for line in lines {
                println!("  {}", serde_json::to_string(line)?);
            }
        }
    }
    println!("\nExcluded records:");
    if let Some(excluded) = draft.get("excluded").and_then(Value::as_array) {
        if excluded.is_empty() {
            println!("  (none)");
        } else {
            for record in excluded {
                println!("  {} — {}", plain(record, "id"), plain(record, "why"));
            }
        }
    }
    println!("\nLint:");
    if let Some(findings) = draft.get("lint").and_then(Value::as_array) {
        if findings.is_empty() {
            println!("  (none)");
        } else {
            for finding in findings {
                println!(
                    "  {} — {}",
                    plain(finding, "code"),
                    plain(finding, "message")
                );
            }
        }
    }
    println!("\nUndocumented derogations:");
    if let Some(derogations) = draft
        .get("undocumentedDerogations")
        .and_then(Value::as_array)
    {
        if derogations.is_empty() {
            println!("  (none)");
        } else {
            for derogation in derogations {
                println!("  {}", serde_json::to_string(derogation)?);
            }
        }
    }
    println!("\nDelivery comparison:");
    println!(
        "{}",
        serde_json::to_string_pretty(draft.get("deliveryComparison").unwrap_or(&Value::Null))?
    );
    println!("\nSchema errors:");
    println!(
        "{}",
        serde_json::to_string_pretty(draft.get("schemaErrors").unwrap_or(&Value::Null))?
    );
    Ok(())
}

/// `odal unsold-goods disclosure publish` — publish a computed report or sustainability-report link.
pub async fn run_disclosure_publish(
    start: &str,
    end: &str,
    input: Option<&Path>,
    sustainability_report_url: Option<&str>,
    published_on: Option<&str>,
    supersedes: Option<&str>,
) -> Result<()> {
    let mut body = match (input, sustainability_report_url, published_on) {
        (Some(input), None, None) => {
            let text = std::fs::read_to_string(input)
                .with_context(|| format!("reading {}", input.display()))?;
            serde_json::from_str::<Value>(&text)
                .with_context(|| format!("{} is not JSON", input.display()))?
        }
        (None, Some(url), Some(published_on)) => serde_json::json!({
            "sustainabilityReport": { "url": url, "publishedOn": published_on }
        }),
        _ => anyhow::bail!(
            "choose either --input FILE or both --sustainability-report-url URL and --published-on DATE"
        ),
    };
    if !body.is_object() {
        anyhow::bail!("the report input must be a JSON object");
    }
    body["financialYear"] = serde_json::json!({ "start": start, "end": end });
    if let Some(supersedes) = supersedes {
        body["supersedes"] = serde_json::json!(supersedes);
    }
    let (client, cfg) = crate::http::load_client()?;
    let publication = action_disclosure_publish(&body, &client, &cfg).await?;
    println!(
        "Published version {} ({}) for {} to {} as {}.",
        plain(&publication, "version"),
        plain(&publication, "form"),
        start,
        end,
        plain(&publication, "id"),
    );
    Ok(())
}

/// `odal unsold-goods disclosure list` — all published versions, newest first.
pub async fn run_disclosure_list(json: bool) -> Result<()> {
    let (client, cfg) = crate::http::load_client()?;
    let publications = action_disclosure_list(&client, &cfg).await?;
    if json {
        println!("{}", serde_json::to_string_pretty(&publications)?);
        return Ok(());
    }
    let entries = publications
        .as_array()
        .context("the node's disclosure list was not an array")?;
    if entries.is_empty() {
        println!("No published unsold-goods disclosures.");
        return Ok(());
    }
    println!(
        "{:<21}  {:>7}  {:<22}  {:<10}  {:<7}  ID",
        "FINANCIAL YEAR", "VERSION", "FORM", "PUBLISHED", "CHANGED"
    );
    for publication in entries {
        let year = publication.get("financialYear");
        let year = format!(
            "{}..{}",
            year.and_then(|value| value.get("start"))
                .and_then(Value::as_str)
                .unwrap_or("-"),
            year.and_then(|value| value.get("end"))
                .and_then(Value::as_str)
                .unwrap_or("-")
        );
        let changed = publication
            .get("changedSincePublication")
            .and_then(Value::as_bool)
            .map_or_else(|| "-", |changed| if changed { "yes" } else { "no" });
        println!(
            "{year:<21}  {:>7}  {:<22}  {:<10}  {changed:<7}  {}",
            plain(publication, "version"),
            plain(publication, "form"),
            plain(publication, "publishedOn"),
            plain(publication, "id"),
        );
    }
    println!("\n{} version(s).", entries.len());
    Ok(())
}
