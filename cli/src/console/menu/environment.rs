//! Environment/profile menu: list, switch, create, and show the active profile.

use anyhow::Result;
use console::style;
use inquire::{InquireError, Select, Text};

use crate::{
    config::{self, Config, EnvKind, Profile},
    stateless::render::render_profile_banner,
};

use super::{MenuItem, ask, choose, confirm, hint, print_err, run, text};
use crate::commands::profile::{run_profile_remove, run_profile_rename};

const ENVIRONMENT: &[MenuItem] = &[
    MenuItem::new("List", "show all profiles"),
    MenuItem::new("Switch", "change the active profile"),
    MenuItem::new("Create", "add a new profile (dev/prod)"),
    MenuItem::new("Show", "view the active profile"),
    MenuItem::new("Rename", "give a profile another name"),
    MenuItem::new("Remove", "forget a node and its key"),
    MenuItem::new("← Back", ""),
];

pub(super) async fn environment() -> Result<()> {
    loop {
        match Select::new(
            "Environment — what would you like to do?",
            ENVIRONMENT.to_vec(),
        )
        .with_help_message("↑↓ to move · ⏎ select · Esc to go back")
        .prompt()
        {
            Ok(item) => match item.label {
                "List" => match config::list_profiles() {
                    Ok(entries) if !entries.is_empty() => {
                        println!();
                        for e in entries {
                            let marker = if e.is_active {
                                style("●").green()
                            } else {
                                style("○").dim()
                            };
                            println!(
                                "  {} {:<14} {:<5} {}",
                                marker,
                                e.name,
                                e.profile.kind.to_string(),
                                style(&e.profile.vault_url).dim()
                            );
                        }
                        hint("odal profile list");
                        println!();
                    }
                    Ok(_) => println!("\n  No profiles yet — choose Create.\n"),
                    Err(e) => print_err(e),
                },
                "Switch" => match config::list_profiles() {
                    Ok(entries) if !entries.is_empty() => {
                        let names: Vec<String> = entries.into_iter().map(|e| e.name).collect();
                        if let Some(name) = ask(Select::new("Switch to profile:", names).prompt())?
                        {
                            match config::use_profile(&name) {
                                Ok(()) => {
                                    // `--profile` or `ODAL_PROFILE` would keep the old one.
                                    config::set_active_profile_override(Some(name.clone()));
                                    println!(
                                        "\n  {} Active profile is now '{name}'.\n",
                                        style("✓").green()
                                    );
                                    hint(&format!("odal profile use {name}"));
                                }
                                Err(e) => print_err(e),
                            }
                        }
                    }
                    Ok(_) => println!("\n  No profiles yet — choose Create.\n"),
                    Err(e) => print_err(e),
                },
                "Create" => {
                    let name = match ask(Text::new("Profile name:").prompt())? {
                        Some(n) => n,
                        None => continue,
                    };
                    let url = match ask(Text::new("Vault URL:")
                        .with_default("http://localhost:8001/vault")
                        .prompt())?
                    {
                        Some(u) => u,
                        None => continue,
                    };
                    let kind = EnvKind::infer(&url);
                    let mut profile = Profile {
                        kind,
                        vault_url: url,
                        ..Profile::default()
                    };
                    // A remote node's resolver is a separate deployment on its
                    // own host, so it cannot be derived from the vault URL the
                    // way identity can. Ask while the operator is still here,
                    // rather than let `odal status` report a dead resolver.
                    if kind == EnvKind::Prod {
                        let current = profile.resolver_url.clone();
                        match ask(Text::new("Resolver URL:").with_default(&current).prompt())? {
                            Some(r) => profile.resolver_url = r,
                            None => continue,
                        }
                    }
                    match config::create_profile(&name, profile, false) {
                        Ok(key_removed) => {
                            println!(
                                "\n  {} Created profile '{name}' ({kind}). Use Switch to activate it.\n",
                                style("✓").green()
                            );
                            if key_removed {
                                println!(
                                    "  {} The API key stored for '{name}' was removed: nothing says this node issued it.\n",
                                    style("!").yellow().bold()
                                );
                                hint(&format!("odal --profile {name} key use -"));
                            }
                            hint(&format!(
                                "odal profile create {name} --node-url … --resolver-url …"
                            ));
                        }
                        Err(e) => print_err(e),
                    }
                }
                "Show" => match Config::load() {
                    Ok(cfg) => {
                        println!();
                        render_profile_banner(&cfg);
                        println!(
                            "    identity : {}\n    resolver : {}\n",
                            style(&cfg.identity_url).dim(),
                            style(&cfg.resolver_url).dim()
                        );
                        hint("odal profile show");
                    }
                    Err(e) => print_err(e),
                },
                "Rename" => {
                    if let Some(old) = pick_profile("Rename which profile?")?
                        && let Some(new) = text("Its new name:", "")?
                    {
                        let worked_with = is_worked_with(&old);
                        let done = run(&format!("odal profile rename {old} {new}"), async {
                            run_profile_rename(&old, &new)
                        })
                        .await;
                        if done && worked_with {
                            config::set_active_profile_override(Some(new));
                        }
                    }
                }
                "Remove" => {
                    if let Some(name) = pick_profile("Remove which profile?")?
                        && confirm(&format!("Forget '{name}' and its API key?"))?
                    {
                        let worked_with = is_worked_with(&name);
                        let done = run(&format!("odal profile remove {name}"), async {
                            run_profile_remove(&name)
                        })
                        .await;
                        if done && worked_with {
                            go_on_without(&name);
                        }
                    }
                }
                "← Back" => break,
                _ => {}
            },
            Err(InquireError::OperationCanceled | InquireError::OperationInterrupted) => break,
            Err(e) => return Err(e.into()),
        }
    }
    Ok(())
}

fn is_worked_with(name: &str) -> bool {
    config::active_profile_name().is_ok_and(|active| active == name)
}

/// Go on with another profile, now that the one the console worked with is gone.
fn go_on_without(name: &str) {
    config::set_active_profile_override(None);
    // `ODAL_PROFILE` can still name it.
    if is_worked_with(name)
        && let Some(other) = config::list_profiles()
            .ok()
            .and_then(|entries| entries.into_iter().next())
    {
        config::set_active_profile_override(Some(other.name));
    }
    if let Ok(now) = config::active_profile_name() {
        println!("  The console works with '{now}' now.\n");
    }
}

fn pick_profile(question: &str) -> Result<Option<String>> {
    match config::list_profiles() {
        Ok(entries) if entries.is_empty() => {
            println!("\n  No profiles yet — choose Create.\n");
            Ok(None)
        }
        Ok(entries) => choose(question, entries.into_iter().map(|e| e.name).collect()),
        Err(e) => {
            print_err(e);
            Ok(None)
        }
    }
}
