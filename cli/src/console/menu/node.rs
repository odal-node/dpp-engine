//! Node menu: what the node does beside the passports — registry, seals, rules, plugins.

use anyhow::Result;
use console::style;

use super::{MenuItem, argument, choose, confirm, file_path, run};
use crate::commands::{
    plugin::run_plugin_install, registry::run_registry, ruleset::run_ruleset_reload,
    seal::run_seal_status,
};

const NODE: &[MenuItem] = &[
    MenuItem::new("EU registry", "how many passports are registered, or wait"),
    MenuItem::new("Seals", "how many passports are sealed, or wait"),
    MenuItem::new("Reload the ruleset", "fetch the signed rules again"),
    MenuItem::new(
        "Install a plugin",
        "a signed rules plugin for a product group",
    ),
    MenuItem::new("← Back", ""),
];

pub(super) async fn node() -> Result<()> {
    while let Some(item) = choose("Node — what would you like to do?", NODE.to_vec())? {
        match item.label {
            "EU registry" => {
                run("odal registry", run_registry(None, false)).await;
            }
            "Seals" => {
                run("odal seal status", run_seal_status(None, false)).await;
            }
            "Reload the ruleset" => {
                run("odal ruleset reload", run_ruleset_reload()).await;
            }
            "Install a plugin" => {
                println!(
                    "\n  {} A plugin decides whether passports comply. Install one only from a source\n  \
                     you trust: the node checks its signature.\n",
                    style("⚠").yellow()
                );
                if let Some(file) = file_path("Path to the .wasm file, with its .sig beside it:")?
                    && confirm("Install it?")?
                {
                    run(
                        &format!("odal plugin install {}", argument(&file)),
                        run_plugin_install(&file),
                    )
                    .await;
                }
            }
            _ => break,
        }
    }
    Ok(())
}
