//! Webhooks menu: who is told when a passport changes.

use anyhow::Result;
use console::style;

use super::{IdRow, MenuItem, choose, client, confirm, optional, print_err, run, text};
use crate::{
    commands::webhook::{run_webhook_add, run_webhook_list, run_webhook_remove, run_webhook_test},
    core::webhook::action_webhook_list,
    stateless::render::plain,
};

const WEBHOOKS: &[MenuItem] = &[
    MenuItem::new("List", "every subscription, and whether it is active"),
    MenuItem::new("Add", "send events to an address (secret shown once)"),
    MenuItem::new("Test", "send a test event"),
    MenuItem::new("Remove", "send no more events"),
    MenuItem::new("← Back", ""),
];

pub(super) async fn webhooks() -> Result<()> {
    while let Some(item) = choose("Webhooks — what would you like to do?", WEBHOOKS.to_vec())? {
        match item.label {
            "List" => {
                run("odal webhook list", run_webhook_list()).await;
            }
            "Add" => add().await?,
            "Test" => {
                if let Some(hook) = pick("Test which one?").await? {
                    run(
                        &format!("odal webhook test {}", hook.id),
                        run_webhook_test(&hook.id),
                    )
                    .await;
                }
            }
            "Remove" => {
                if let Some(hook) = pick("Remove which one?").await?
                    && confirm("Send it no more events?")?
                {
                    run(
                        &format!("odal webhook remove {}", hook.id),
                        run_webhook_remove(&hook.id),
                    )
                    .await;
                }
            }
            _ => break,
        }
    }
    Ok(())
}

async fn add() -> Result<()> {
    let Some(url) = text("Where to send the events:", "An https address")? else {
        return Ok(());
    };
    println!(
        "  {}",
        style("For example dpp.passport.published, dpp.passport.suspended").dim()
    );
    let Some(events) = optional("Which events, with commas between (blank for all):")? else {
        return Ok(());
    };
    let Some(description) = optional("Label:")? else {
        return Ok(());
    };
    let events = events
        .iter()
        .flat_map(|typed| typed.split(','))
        .map(|event| event.trim().to_owned())
        .filter(|event| !event.is_empty())
        .collect();
    run(
        &format!("odal webhook add {url}"),
        run_webhook_add(url.clone(), events, description),
    )
    .await;
    Ok(())
}

async fn pick(question: &str) -> Result<Option<IdRow>> {
    let hooks = match client() {
        Ok((client, cfg)) => action_webhook_list(&client, &cfg).await,
        Err(e) => Err(e),
    };
    let rows: Vec<IdRow> = match hooks {
        Ok(hooks) => hooks
            .into_iter()
            .filter(|hook| hook.active)
            .map(|hook| IdRow {
                label: format!("{}  {}", plain(&hook.url), plain(&hook.events)),
                id: hook.id,
            })
            .collect(),
        Err(e) => {
            print_err(format!("{e:#}"));
            return Ok(None);
        }
    };
    if rows.is_empty() {
        println!("\n  {} There is no active webhook.\n", style("ℹ").cyan());
        return Ok(None);
    }
    choose(question, rows)
}
