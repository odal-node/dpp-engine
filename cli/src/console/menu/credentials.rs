//! Access credentials menu: let a repairer or a recycler read the restricted fields.

use anyhow::Result;
use console::style;
use dpp_vc::CredentialRole;
use inquire::{Text, validator::Validation};

use super::super::validators::valid_country;
use super::{MenuItem, ask, choose, confirm, optional, run, text, wire_names};
use crate::{commands::credential::run_credential_issue, core::credential::IssueRequest};

/// The roles a node issues for. It refuses the authorities, which others vouch for.
const ROLES: [CredentialRole; 5] = [
    CredentialRole::AuthorisedRepairer,
    CredentialRole::Recycler,
    CredentialRole::Remanufacturer,
    CredentialRole::PreparerForReuse,
    CredentialRole::Distributor,
];

pub(super) async fn credentials() -> Result<()> {
    let items = vec![
        MenuItem::new("Issue", "to a repairer, recycler or remanufacturer"),
        MenuItem::new("← Back", ""),
    ];
    while let Some(item) = choose(
        "Access credentials — what would you like to do?",
        items.clone(),
    )? {
        match item.label {
            "Issue" => {
                if let Some(request) = ask_request()? {
                    run(
                        &format!("odal credential issue {} …", request.holder_did.clone()),
                        run_credential_issue(request),
                    )
                    .await;
                }
            }
            _ => break,
        }
    }
    Ok(())
}

fn ask_request() -> Result<Option<IssueRequest>> {
    println!(
        "\n  {} Whoever holds the credential reads the fields the law keeps from the public. It\n  \
         cannot be taken back: it ends by itself, after 90 days at most.\n",
        style("⚠").yellow()
    );
    let Some(name) = text("Legal name of the holder:", "")? else {
        return Ok(None);
    };
    let Some(holder_did) = text("Their DID:", "For example did:web:repairs.example")? else {
        return Ok(None);
    };
    let Some(country) = ask(Text::new("Their country (DE, FR, …):")
        .with_validator(valid_country)
        .prompt())?
    else {
        return Ok(None);
    };
    let Some(role) = choose("What do they do?", wire_names(&ROLES))? else {
        return Ok(None);
    };
    let Some(groups) = optional("Which product groups, with commas between (blank for all):")?
    else {
        return Ok(None);
    };
    let Some(days) = ask(Text::new("For how many days:")
        .with_initial_value("30")
        .with_validator(|typed: &str| {
            Ok(match typed.trim().parse::<i64>() {
                Ok(1..=90) => Validation::Valid,
                _ => Validation::Invalid("Enter a number from 1 to 90".into()),
            })
        })
        .prompt())?
    else {
        return Ok(None);
    };
    Ok(
        confirm(&format!("Issue it to {name} for {} days?", days.trim()))?.then(|| IssueRequest {
            holder_did,
            name,
            role,
            country: country.trim().to_ascii_uppercase(),
            product_groups: groups
                .iter()
                .flat_map(|typed| typed.split(','))
                .map(|group| group.trim().to_owned())
                .filter(|group| !group.is_empty())
                .collect(),
            product_categories: Vec::new(),
            valid_for_days: days.trim().parse().ok(),
        }),
    )
}
