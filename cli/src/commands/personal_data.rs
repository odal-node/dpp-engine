//! `odal personal-data` — hold personal data outside a passport, and erase it.

use std::io::Read as _;

use anyhow::{Context, Result};
use dpp_domain::LawfulBasis;
use serde_json::Value;

use crate::{
    config::Config,
    core::personal_data::{
        action_personal_data_add, action_personal_data_erase, action_personal_data_list,
        action_personal_data_unnamed,
    },
    http::OdalClient,
    stateless::render::plain,
};

/// The bases of GDPR Art. 6(1).
pub const LAWFUL_BASES: [LawfulBasis; 6] = [
    LawfulBasis::Consent,
    LawfulBasis::Contract,
    LawfulBasis::LegalObligation,
    LawfulBasis::VitalInterests,
    LawfulBasis::PublicTask,
    LawfulBasis::LegitimateInterests,
];

pub fn lawful_basis(name: &str) -> Result<LawfulBasis> {
    serde_json::from_value(Value::from(name))
        .with_context(|| format!("`{name}` is not a basis of GDPR Art. 6(1)"))
}

/// The content comes from a file or from stdin and never from an argument, which
/// would leave it in the shell's history and in the process list.
pub async fn run_personal_data_add(id: &str, field: &str, basis: &str, file: &str) -> Result<()> {
    let text = if file == "-" {
        let mut text = String::new();
        std::io::stdin()
            .read_to_string(&mut text)
            .context("reading the content from stdin")?;
        text
    } else {
        std::fs::read_to_string(file).with_context(|| format!("Cannot read file: {file}"))?
    };
    let content: Value = serde_json::from_str(&text)
        .context("the content is not JSON. A plain text goes in double quotes")?;
    let (client, cfg) = crate::http::load_client()?;
    let record =
        action_personal_data_add(id, field, &content, lawful_basis(basis)?, &client, &cfg).await?;
    println!("Held outside the passport, in record {record}.");
    println!("The draft now says so for {field}. Nothing gives the content out again.");
    println!("\nTo erase it: odal personal-data erase {record}");
    say_what_is_unnamed(id, &client, &cfg).await;
    Ok(())
}

/// Name every record that is held for the draft and that it does not name, after one was
/// added.
pub async fn say_what_is_unnamed(id: &str, client: &OdalClient, cfg: &Config) {
    match action_personal_data_unnamed(id, client, cfg).await {
        Ok(unnamed) => {
            for (field, record) in unnamed {
                println!(
                    "\nWarning: the draft does not name record {} for {}. Somebody may have added it\n\
                     at the same moment. Erase it and add the data again.",
                    plain(&record),
                    plain(&field),
                );
            }
        }
        Err(e) => println!(
            "\nWarning: could not check that the draft still names its other records: {e:#}"
        ),
    }
}

pub async fn run_personal_data_list(id: &str, json: bool) -> Result<()> {
    let (client, cfg) = crate::http::load_client()?;
    let records = action_personal_data_list(id, &client, &cfg).await?;
    if json {
        println!("{}", serde_json::to_string_pretty(&records)?);
        return Ok(());
    }
    if records.is_empty() {
        println!("No personal data is held for this passport.");
        return Ok(());
    }
    println!("{:<38}  {:<8}  {:<25}  FIELD", "RECORD", "STATE", "SINCE");
    for r in &records {
        let text = |key: &str| r[key].as_str().map(plain);
        let or_dash = |v: Option<String>| v.unwrap_or_else(|| "—".to_owned());
        println!(
            "{:<38}  {:<8}  {:<25}  {}",
            or_dash(text("record")),
            or_dash(text("state")),
            or_dash(text("erasedAt").or_else(|| text("storedAt"))),
            or_dash(text("field")),
        );
    }
    Ok(())
}

pub async fn run_personal_data_erase(record: &str) -> Result<()> {
    let (client, cfg) = crate::http::load_client()?;
    let receipt = action_personal_data_erase(record, &client, &cfg).await?;
    println!(
        "Erased. The content of record {record} is gone since {}.",
        plain(receipt["erasedAt"].as_str().unwrap_or("now"))
    );
    println!("The passport still names the record, so a reader learns that it was erased.");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{LAWFUL_BASES, lawful_basis};

    #[test]
    fn every_basis_offered_is_read_back_as_itself() {
        for basis in LAWFUL_BASES {
            let name = serde_json::to_value(basis).unwrap();
            assert_eq!(lawful_basis(name.as_str().unwrap()).unwrap(), basis);
        }
    }
}
