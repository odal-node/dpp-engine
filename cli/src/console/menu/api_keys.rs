//! API keys menu: list, create (and optionally adopt), and revoke.

use anyhow::Result;
use console::style;
use inquire::{Confirm, InquireError, Password, Select, Text};

use crate::{
    config::Config,
    core::{
        onboarding::{action_key_create, action_key_list, action_key_revoke},
        types::{KeyCreateParams, KeyRevokeParams},
    },
    stateless::render::{plain, render_key_create, render_key_list},
};

use super::super::validators::Required;
use super::{IdRow, MenuItem, ask, choose, client, confirm, hint, print_err, run};
use crate::commands::{
    key::{run_key_rotate, run_key_use},
    whoami::run_whoami,
};

const KEYS: &[MenuItem] = &[
    MenuItem::new("List keys", "show active keys (prefix only, no secrets)"),
    MenuItem::new("Create key", "mint a new API key (secret shown once)"),
    MenuItem::new("Revoke key", "permanently revoke a key"),
    MenuItem::new("Use a key", "work with a key you already have"),
    MenuItem::new(
        "Which key is this",
        "who you are to the node, and your scope",
    ),
    MenuItem::new(
        "Rotate the signing key",
        "the key the node signs passports with",
    ),
    MenuItem::new("← Back", ""),
];

pub(super) async fn api_keys() -> Result<()> {
    loop {
        match Select::new("API keys — what would you like to do?", KEYS.to_vec())
            .with_help_message("↑↓ to move · ⏎ select · Esc to go back")
            .prompt()
        {
            Ok(item) => match item.label {
                "List keys" => match client() {
                    Ok((client, cfg)) => match action_key_list(&client, &cfg).await {
                        Ok(keys) => {
                            println!();
                            render_key_list(&keys);
                            hint("odal key list");
                            println!();
                        }
                        Err(e) => print_err(e),
                    },
                    Err(e) => print_err(e),
                },
                "Create key" => {
                    let name = match ask(Text::new("Key name (label for your reference):")
                        .with_help_message("Esc to cancel")
                        .with_validator(Required("Key name"))
                        .prompt())?
                    {
                        Some(s) => s,
                        None => continue,
                    };
                    let scopes = vec![
                        MenuItem::new("read", "look at everything, change nothing"),
                        MenuItem::new("write", "also create, publish and correct passports"),
                        MenuItem::new("admin", "also change the operator, keys and webhooks"),
                    ];
                    let Some(scope) = choose("What may it do?", scopes)? else {
                        continue;
                    };
                    match client() {
                        Ok((client, cfg)) => {
                            match action_key_create(
                                &KeyCreateParams {
                                    name: name.trim().to_owned(),
                                    scope: scope.label.to_owned(),
                                },
                                &client,
                                &cfg,
                            )
                            .await
                            {
                                Ok(result) => {
                                    println!();
                                    render_key_create(&result);
                                    hint(&format!(
                                        "odal key create {} --scope {} --use",
                                        result.name, scope.label
                                    ));
                                    // Offer to adopt the new key. `create` alone
                                    // only prints the secret — it does not switch
                                    // the CLI over, so revoking the old key after
                                    // creating a new one would lock you out.
                                    let adopt = ask(Confirm::new(
                                        "Set this as your active key for this profile?",
                                    )
                                    .with_default(false)
                                    .prompt())?
                                    .unwrap_or(false);
                                    if adopt {
                                        match Config::load() {
                                            Ok(mut c) => {
                                                c.api_key = result.secret.clone();
                                                match c.save() {
                                                    Ok(()) => println!(
                                                        "\n  {} Active key updated.\n",
                                                        style("✓").green()
                                                    ),
                                                    Err(e) => print_err(e),
                                                }
                                            }
                                            Err(e) => print_err(e),
                                        }
                                    } else {
                                        println!();
                                    }
                                }
                                Err(e) => print_err(e),
                            }
                        }
                        Err(e) => print_err(e),
                    }
                }
                "Revoke key" => {
                    let Some(IdRow { id, label }) = pick_key().await? else {
                        continue;
                    };
                    if !confirm(&format!("Revoke {label}? Cannot be undone."))? {
                        continue;
                    }
                    match client() {
                        Ok((client, cfg)) => {
                            match action_key_revoke(
                                &KeyRevokeParams { id: id.clone() },
                                &client,
                                &cfg,
                            )
                            .await
                            {
                                Ok(_) => {
                                    println!("\n  {} Key {id} revoked.", style("✓").green());
                                    hint(&format!("odal key revoke {id}"));
                                    println!();
                                }
                                Err(e) => print_err(e),
                            }
                        }
                        Err(e) => print_err(e),
                    }
                }
                "Use a key" => {
                    let typed = ask(Password::new("The key (odal_sk_…):")
                        .without_confirmation()
                        .with_help_message("It is not shown · Esc to cancel")
                        .prompt())?;
                    if let Some(secret) = typed {
                        run("odal key use -", run_key_use(&secret)).await;
                    }
                }
                "Which key is this" => {
                    run("odal whoami", run_whoami()).await;
                }
                "Rotate the signing key" => rotate().await?,
                "← Back" => break,
                _ => {}
            },
            Err(InquireError::OperationCanceled | InquireError::OperationInterrupted) => break,
            Err(e) => return Err(e.into()),
        }
    }
    Ok(())
}

async fn pick_key() -> Result<Option<IdRow>> {
    let keys = match client() {
        Ok((client, cfg)) => action_key_list(&client, &cfg).await,
        Err(e) => Err(e),
    };
    match keys {
        Ok(keys) => choose(
            "Revoke which key?",
            keys.into_iter()
                .filter(|key| key.is_active)
                .map(|key| IdRow {
                    label: format!("{} ({}…)", plain(&key.name), plain(&key.prefix)),
                    id: key.id,
                })
                .collect(),
        ),
        Err(e) => {
            print_err(format!("{e:#}"));
            Ok(None)
        }
    }
}

/// Two different acts that end in a new key, so the first question is which one.
async fn rotate() -> Result<()> {
    let why = vec![
        MenuItem::new("routine", "what was signed before still verifies"),
        MenuItem::new(
            "stolen",
            "revoke the old key; what it signed no longer verifies",
        ),
    ];
    let Some(why) = choose("Why do you change the signing key?", why)? else {
        return Ok(());
    };
    if why.label == "stolen" {
        println!(
            "\n  {} Every passport signed with the old key stops verifying, until it is corrected\n  \
             and published again with the new one.\n",
            style("⚠").red()
        );
        if confirm("Revoke the old key and make a new one?")? {
            run("odal key rotate --compromised", run_key_rotate(None, true)).await;
        }
        return Ok(());
    }
    const SAME: &str = "same";
    let algorithms = vec![
        MenuItem::new(SAME, "keep the algorithm the node uses now"),
        MenuItem::new("eddsa", "Ed25519"),
        MenuItem::new("es256", "P-256, which every verifier supports"),
        MenuItem::new("es384", "P-384"),
        MenuItem::new("es512", "P-521, which not every verifier supports"),
    ];
    let Some(algorithm) = choose("Which algorithm?", algorithms)? else {
        return Ok(());
    };
    let algorithm = Some(algorithm.label).filter(|label| *label != SAME);
    if algorithm.is_some_and(|label| label != "eddsa") {
        println!(
            "\n  {} There is no way back to a release before v0.18.0 once the node has held such a\n  \
             key. Back up the key store first.\n",
            style("⚠").yellow()
        );
    }
    if confirm("Make a new signing key?")? {
        let command = match algorithm {
            Some(algorithm) => format!("odal key rotate --algorithm {algorithm}"),
            None => "odal key rotate".to_owned(),
        };
        run(&command, run_key_rotate(algorithm, false)).await;
    }
    Ok(())
}
