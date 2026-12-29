//! Hand a passport over to another operator, and end a handover that is open.

use anyhow::Result;
use console::style;
use dpp_domain::{OperatorRole, transfer::TransferReason};
use inquire::Text;

use super::super::validators::{Required, valid_country};
use super::{MenuItem, ask, choose, confirm, optional, print_err, run, wire_names};
use crate::{
    cli_args::TransferInitiateArgs,
    commands::transfer::{run_transfer_initiate, run_transfer_resolve},
    config::Config,
    core::{
        onboarding::action_operator_show,
        passport::{Handovers, action_handovers},
    },
    http::OdalClient,
    stateless::render::plain,
};

const BACK: &str = "← Back";

pub(super) async fn handover(id: &str, cfg: &Config, client: &OdalClient) -> Result<()> {
    let items = vec![
        MenuItem::new("Start", "sign the passport over to another operator"),
        MenuItem::new("Accept", "complete an open handover"),
        MenuItem::new("Reject", "the other operator does not take it"),
        MenuItem::new("Cancel", "you do not hand it over after all"),
        MenuItem::new(BACK, ""),
    ];
    while let Some(item) = choose("Hand over", items.clone())?.filter(|item| item.label != BACK) {
        let Some(now) = handovers(id, cfg, client).await else {
            continue;
        };
        let (verb, question) = match item.label {
            "Start" => {
                if let Some(args) = ask_both_sides(id, now.responsible, cfg, client).await? {
                    run(
                        &format!("odal passport transfer initiate {id} …"),
                        run_transfer_initiate(&args),
                    )
                    .await;
                }
                continue;
            }
            "Accept" => ("accept", "Complete"),
            "Reject" => ("reject", "End as refused"),
            _ => ("cancel", "Withdraw"),
        };
        let Some((_, to)) = &now.open else {
            println!("\n  {} No handover is open.\n", style("ℹ").cyan());
            continue;
        };
        if confirm(&format!("{question} the open handover to {}?", plain(to)))? {
            // The node ends whichever one is open, so it has to be the one that was shown.
            match handovers(id, cfg, client).await {
                Some(still) if still.open == now.open => {}
                Some(_) => {
                    print_err("the open handover changed while you were asked. Look at it again");
                    continue;
                }
                None => continue,
            }
            run(
                &format!("odal passport transfer {verb} {id}"),
                run_transfer_resolve(id, verb),
            )
            .await;
        }
    }
    Ok(())
}

async fn handovers(id: &str, cfg: &Config, client: &OdalClient) -> Option<Handovers> {
    action_handovers(id, client, cfg)
        .await
        .inspect_err(|e| print_err(format!("{e:#}")))
        .ok()
}

struct Side {
    did: String,
    name: String,
    role: String,
    country: String,
}

async fn ask_both_sides(
    id: &str,
    responsible: Option<String>,
    cfg: &Config,
    client: &OdalClient,
) -> Result<Option<TransferInitiateArgs>> {
    println!(
        "\n  {} Both operators are named in the signed record. It has to match who is responsible now.\n",
        style("ℹ").cyan()
    );
    let own_did = own_did(client, cfg).await.unwrap_or_default();
    let did = responsible.unwrap_or_else(|| own_did.clone());
    // Of another operator the history gives the DID and nothing more.
    let own = if did == own_did {
        action_operator_show(client, cfg).await.unwrap_or_default()
    } else {
        serde_json::Value::Null
    };
    let known = |field: &str| own[field].as_str().unwrap_or_default().to_owned();
    let Some(from) = ask_side(
        "Who is responsible now",
        &did,
        &known("legalName"),
        &known("country"),
    )?
    else {
        return Ok(None);
    };
    let Some(to) = ask_side("Who takes over", "", "", "")? else {
        return Ok(None);
    };
    let Some(reason) = choose("Why is it handed over?", wire_names(TransferReason::ALL))? else {
        return Ok(None);
    };
    let Some(notes) = optional("Note:")? else {
        return Ok(None);
    };
    println!(
        "\n  {} ({}) → {} ({}), {reason}\n",
        from.name, from.role, to.name, to.role
    );
    Ok(
        confirm("Sign the handover?")?.then(|| TransferInitiateArgs {
            id: id.to_owned(),
            from_did: from.did,
            from_name: from.name,
            from_role: from.role,
            from_country: from.country,
            to_did: to.did,
            to_name: to.name,
            to_role: to.role,
            to_country: to.country,
            reason,
            notes,
        }),
    )
}

fn ask_side(who: &str, did: &str, name: &str, country: &str) -> Result<Option<Side>> {
    let line = |what: &str, known: &str| {
        ask(Text::new(&format!("{who} — {what}:"))
            .with_initial_value(known)
            .with_validator(Required("An answer"))
            .prompt())
        .map(|typed| typed.map(|t| t.trim().to_owned()))
    };
    let Some(name) = line("legal name", name)? else {
        return Ok(None);
    };
    let Some(did) = line("DID (did:web:…)", did)? else {
        return Ok(None);
    };
    let Some(country) = ask(Text::new(&format!("{who} — country (DE, FR, …):"))
        .with_initial_value(country)
        .with_validator(valid_country)
        .prompt())?
    else {
        return Ok(None);
    };
    let Some(role) = choose(&format!("{who} — role:"), wire_names(OperatorRole::ALL))? else {
        return Ok(None);
    };
    Ok(Some(Side {
        did,
        name,
        role,
        country: country.trim().to_ascii_uppercase(),
    }))
}

/// The DID this node signs as, from the document it publishes.
async fn own_did(client: &OdalClient, cfg: &Config) -> Option<String> {
    let url = format!("{}/.well-known/did.json", cfg.identity_url);
    let (_, body) = client.get_public(&url).await.ok()?;
    let document: serde_json::Value = serde_json::from_str(&body).ok()?;
    document["id"].as_str().map(str::to_owned)
}
