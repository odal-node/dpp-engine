//! Export: page through passports and render as JSON or CSV.

use anyhow::{Context, Result};

use super::super::types::{ExportParams, ExportResult};
use super::list::every_passport;
use crate::{config::Config, http::OdalClient};

pub async fn action_export(
    params: &ExportParams,
    client: &OdalClient,
    cfg: &Config,
) -> Result<ExportResult> {
    let all = every_passport(client, &cfg.vault_url, params.status_filter.as_deref()).await?;
    let records = serde_json::Value::Array(all);

    let data = match params.format.as_str() {
        "csv" => records_to_csv(&records)?,
        _ => serde_json::to_string_pretty(&records)?,
    };

    Ok(ExportResult { data })
}

pub fn records_to_csv(records: &serde_json::Value) -> Result<String> {
    let rows = records
        .as_array()
        .context("Expected a JSON array from the vault")?;

    if rows.is_empty() {
        return Ok(String::new());
    }

    let mut keys: Vec<String> = rows
        .iter()
        .filter_map(|r| r.as_object())
        .flat_map(|o| o.keys().cloned())
        .collect::<std::collections::HashSet<_>>()
        .into_iter()
        .collect();
    keys.sort();

    let mut wtr = csv::Writer::from_writer(vec![]);
    wtr.write_record(&keys)?;
    for row in rows {
        let obj = row.as_object();
        let record: Vec<String> = keys
            .iter()
            .map(|k| {
                let value = obj
                    .and_then(|o| o.get(k))
                    .map(|v| match v {
                        serde_json::Value::String(s) => s.clone(),
                        other => other.to_string(),
                    })
                    .unwrap_or_default();
                neutralize_csv_formula(value)
            })
            .collect();
        wtr.write_record(&record)?;
    }
    String::from_utf8(wtr.into_inner()?).context("CSV output is not valid UTF-8")
}

/// Defuse CSV formula injection (CWE-1236): prefix cells that begin with
/// `= + - @`, TAB or CR with a single quote so they render as literal text.
pub fn neutralize_csv_formula(value: String) -> String {
    match value.chars().next() {
        Some('=' | '+' | '-' | '@' | '\t' | '\r') => format!("'{value}"),
        _ => value,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn neutralizes_formula_leading_cells() {
        for s in [
            "=1+1",
            "+1",
            "-1",
            "@cmd",
            "=HYPERLINK(\"http://evil\")",
            "\tx",
            "\rx",
        ] {
            let out = neutralize_csv_formula(s.to_string());
            assert!(
                out.starts_with('\''),
                "{s:?} must be neutralized, got {out:?}"
            );
        }
    }

    #[test]
    fn leaves_safe_cells_untouched() {
        for s in ["cotton", "48.0", "GB", "Acme GmbH", ""] {
            assert_eq!(neutralize_csv_formula(s.to_string()), s);
        }
    }
}
