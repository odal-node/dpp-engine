//! Guided first-run setup flow for the interactive console.

use std::time::Duration;

use anyhow::Result;
use console::style;
use inquire::{Confirm, InquireError, Password, Text};
use tokio::time::sleep;

use crate::{
    config::{Config, EnvKind, list_profiles},
    core::{
        infra::{
            COMPOSE_FILE, action_up, admin_password_file, deployment_env_var, find_install_root,
            infra_container_status, preflight_start, scaffold_install, source_tree_present,
        },
        onboarding::{action_bootstrap, action_node_state, bootstrap_key_name},
    },
    http::local_admin_client,
};

use super::forms::prompt_bootstrap_params;

fn section(title: &str) {
    println!("\n  {} {}\n", style("──").dim(), style(title).bold());
}

// ── Step 1: Connect ───────────────────────────────────────────────────────────

/// The URL and the API key saved for the profile `name`, if it is saved. Not what
/// [`Config::load`] gives, where `ODAL_VAULT_URL` and `ODAL_API_KEY` stand for them: what
/// is moved here is the saved profile.
fn saved_target(name: &str) -> Result<Option<(String, Option<String>)>> {
    let Some(saved) = list_profiles()?.into_iter().find(|p| p.name == name) else {
        return Ok(None);
    };
    Ok(Some((
        saved.profile.vault_url,
        crate::credentials::load_key(name)?,
    )))
}

/// Point the profile at the node of this machine. `false` when the person keeps it where
/// it points, and nothing was changed.
fn step_connect() -> Result<bool> {
    section("Connect");

    // The local node's URLs are determined by its `.env` (NODE_PORT /
    // RESOLVER_PORT) — there's nothing to ask the operator. We still write the
    // config so the rest of the CLI has a target to talk to; remote nodes are
    // configured separately via `odal profile create --node-url …`.
    // An error here is not a machine without a profile: `load` answers that with the
    // defaults. It is a name that no profile has, or a file nobody can read, and going on
    // would write over a profile the person did not name.
    let mut cfg = Config::load()?;
    let (vault, identity, resolver) = local_urls();
    let saved = saved_target(&cfg.name)?;
    let from = saved.as_ref().map_or(&cfg.vault_url, |(url, _)| url);
    let moves = *from != vault;
    if moves && saved.is_some() {
        println!(
            "  {} The profile '{}' points at {}.\n  This set-up is for a node on this machine, at {vault}.\n",
            style("⚠").yellow(),
            cfg.name,
            style(from).cyan(),
        );
        let moved = Confirm::new(&format!(
            "Point '{}' at this machine and forget its API key?",
            cfg.name
        ))
        .with_default(false)
        .prompt()?;
        if !moved {
            println!(
                "\n  {} Nothing was changed. For a node on this machine beside it, add a profile\n  \
                 with {} and run the set-up again.\n",
                style("ℹ").cyan(),
                style("odal profile create <name>").cyan()
            );
            return Ok(false);
        }
        // The yes was for the profile that was shown, and its key may be the only copy.
        anyhow::ensure!(
            saved_target(&cfg.name)? == saved,
            "the profile '{}' was changed while you were asked, so this left it alone. Run the \
             set-up again",
            cfg.name
        );
    }
    // The profile's key was issued by the node it pointed at before. Pointing the
    // profile somewhere else must not carry that key along, or the next request
    // sends it to a node that never issued it. Clearing it first leaves nothing to
    // send if setup stops before a key is issued.
    if moves {
        crate::credentials::remove_key(&cfg.name)?;
        cfg.api_key.clear();
    }
    cfg.vault_url = vault;
    cfg.identity_url = identity;
    cfg.resolver_url = resolver;
    cfg.kind = EnvKind::infer(&cfg.vault_url);
    cfg.save()?;

    println!(
        "  {} Using local node at {} ({} · {}).",
        style("✓").green(),
        style(&cfg.vault_url).cyan(),
        cfg.name,
        cfg.kind
    );
    Ok(true)
}

/// Resolve an admin credential: an exported process env var (CI) takes
/// precedence, then the deployment `.env` file. `None` only if neither has it.
fn admin_cred(key: &str) -> Option<String> {
    std::env::var(key)
        .ok()
        .filter(|v| !v.is_empty())
        .or_else(|| deployment_env_var(key))
}

/// Build the local node URLs from the deployment `.env` ports, defaulting to the
/// standard 8001 (node: vault + identity) / 8003 (resolver) when unset.
fn local_urls() -> (String, String, String) {
    let node_port = deployment_env_var("NODE_PORT").unwrap_or_else(|| "8001".to_owned());
    let resolver_port = deployment_env_var("RESOLVER_PORT").unwrap_or_else(|| "8003".to_owned());
    (
        format!("http://localhost:{node_port}/vault"),
        format!("http://localhost:{node_port}/identity"),
        format!("http://localhost:{resolver_port}"),
    )
}

// ── Step 2: Infrastructure ────────────────────────────────────────────────────

async fn step_infrastructure(cfg: &Config) -> Result<()> {
    section("Infrastructure");

    // `odal` runs the full self-host stack (node + resolver + infra). Find the
    // compose file in the source tree, or scaffold it for a packaged install.
    // Scaffold the whole install, not just the compose file: it bind-mounts the
    // database role-provisioning hook out of `ops/bootstrap/`, and Docker turns
    // a missing mount source into an empty directory rather than an error — so
    // a partial scaffold fails silently, later, at role provisioning.
    let root = find_install_root().or_else(|_| std::env::current_dir())?;
    let created = scaffold_install(&root)?;
    let compose_path = root.join("docker").join(COMPOSE_FILE);
    if created.is_empty() {
        println!(
            "  {} Found {}.\n",
            style("✓").green(),
            compose_path.display()
        );
    } else {
        for path in &created {
            println!("  {} Scaffolded {}.", style("✓").green(), path.display());
        }
        println!();
    }

    // The node container reads its secrets from the deployment `.env`. Confirm
    // it's there, or list what it must contain.
    if deployment_env_var("ADMIN_USERNAME").is_some() {
        println!(
            "  {} Found .env with your node configuration.\n",
            style("✓").green()
        );
    } else {
        // Named in full: the root can be a parent of the current directory,
        // and a `.env` written beside the operator instead is never read.
        println!(
            "  Copy {} to {} and set these variables:\n",
            style(root.join(".env.example").display()).cyan(),
            style(root.join(".env").display()).cyan()
        );
        for var in &[
            "DATABASE_POSTGRES_PASS",
            "DATABASE_APP_PASS",
            "KEY_STORE_PASSPHRASE",
            "ADMIN_USERNAME",
            "ADMIN_PASSWORD",
        ] {
            println!("    {}", style(var).dim());
        }
        println!(
            "    {}",
            style(
                "For the passphrase and the admin password, NAME_FILE=/run/secrets/<file> \
                 and SECRETS_DIR=<the folder a secret store fills> work instead"
            )
            .dim()
        );
        println!(
            "    {}  (e.g. https://your-domain.example)",
            style("DID_WEB_BASE_URL").dim()
        );
        println!(
            "    {}  (your resolver's public origin — signed into every QR code)",
            style("RESOLVER_BASE_URL").dim()
        );
        println!();
    }

    // Build from source only when this install carries it; a scaffolded one
    // runs the published images. The same test `odal up` makes.
    let build = source_tree_present(&compose_path);
    let start_now = Confirm::new(if build {
        "Build and start services now?"
    } else {
        "Start services now?"
    })
    .with_default(true)
    .with_help_message(if build {
        "Builds the node image from source — the first run can take a few minutes"
    } else {
        "Requires Docker and a .env file"
    })
    .prompt()?;

    if !start_now {
        println!(
            "\n  {} Run {} when ready, then return here to continue.\n",
            style("ℹ").cyan(),
            style("odal up").cyan()
        );
        return Ok(());
    }

    if let Err(e) = preflight_start(&compose_path, cfg.kind) {
        println!("\n  {} {}\n", style("⚠").yellow(), e);
        return Ok(());
    }

    println!(
        "\n  {}\n",
        if build {
            "Building and starting services (first run may take a few minutes)..."
        } else {
            "Starting services..."
        }
    );
    action_up(&compose_path, build).await?;

    println!(
        "\n  {} Services started. Waiting for health...",
        style("✓").green()
    );
    if wait_for_healthy().await {
        println!("  {} All services healthy.\n", style("✓").green());
    } else {
        println!(
            "  {} Services are still starting — check with {} before proceeding.\n",
            style("⚠").yellow(),
            style("odal status").cyan()
        );
    }

    Ok(())
}

async fn wait_for_healthy() -> bool {
    // Wait on the compose containers (postgres/nats/node/…) reaching health.
    // A fresh node runs DB migrations on first boot, so allow generous time.
    for _ in 0..60 {
        sleep(Duration::from_secs(2)).await;
        if let Ok(containers) = infra_container_status()
            && !containers.is_empty()
            && containers.iter().all(|c| c.status.is_ok())
        {
            return true;
        }
    }
    false
}

// ── Step 3: Onboard ───────────────────────────────────────────────────────────

async fn step_onboard(cfg: &mut Config) -> Result<()> {
    section("Onboard");

    // The admin credentials authenticate the one-time bootstrap (the node's
    // local-admin auth that mints the first API key). They already live in the
    // deployment `.env`, so read them from there rather than asking the operator
    // to retype them. Prompt only as a fallback — e.g. a remote node with no
    // local `.env`.
    let env_user = admin_cred("ADMIN_USERNAME");
    let env_pass = admin_cred("ADMIN_PASSWORD").or_else(|| {
        admin_password_file().unwrap_or_else(|e| {
            // Said, and then asked for below.
            println!("  {} {e:#}\n", style("⚠").yellow());
            None
        })
    });
    if env_user.is_some() && env_pass.is_some() {
        println!(
            "  {} Using admin credentials from .env.\n",
            style("✓").green()
        );
    }

    let user = match env_user {
        Some(v) => v,
        None => Text::new("Admin username:")
            .with_default("admin")
            .prompt()?,
    };
    let pass = match env_pass {
        Some(v) => v,
        None => Password::new("Admin password:")
            .without_confirmation()
            .prompt()?,
    };

    let admin = local_admin_client(&cfg.vault_url, &user, &pass)?;

    // Idempotency: if the node is already claimed, don't mint a second key —
    // offer to connect this machine with an existing key instead.
    let state = action_node_state(&admin, cfg).await?;
    if state.bootstrapped {
        println!(
            "  {} This node is already set up. Paste an existing API key to connect this\n     machine, or leave blank to skip and add one later from the API keys menu.\n",
            style("ℹ").cyan()
        );
        let key = Password::new("API key:")
            .without_confirmation()
            .with_help_message("Leave blank to skip")
            .prompt()?;
        if !key.trim().is_empty() {
            cfg.api_key = key.trim().to_owned();
            cfg.save()?;
            println!("  {} Connected.\n", style("✓").green());
        }
        return Ok(());
    }

    let params = prompt_bootstrap_params()?;
    let result = action_bootstrap(&params, &admin, cfg, &bootstrap_key_name(false)).await?;

    cfg.api_key = result.api_key.clone();
    cfg.save()?;

    println!();
    println!(
        "  {}  API key (shown once — save it somewhere safe):\n",
        style("⚠").yellow().bold()
    );
    println!("      {}\n", style(&result.api_key).cyan().bold());

    Ok(())
}

// ── Entry points ──────────────────────────────────────────────────────────────

/// The set-up as the menu runs it: whatever stops it is said, and the menu goes on.
pub async fn set_up_from_the_menu() {
    let Err(e) = run_setup().await else {
        return;
    };
    match e.downcast_ref::<InquireError>() {
        Some(InquireError::OperationCanceled | InquireError::OperationInterrupted) => println!(
            "\n  {} Set-up stopped. Choose Setup / Reconfigure to go on with it.\n",
            style("ℹ").cyan()
        ),
        _ => super::menu::print_err(format!("Set-up stopped: {e:#}")),
    }
}

pub async fn run_setup() -> Result<()> {
    println!();
    println!(
        "  {} {}  {}",
        style("⬢").cyan().bold(),
        style("Odal Node — Setup").bold(),
        style(env!("CARGO_PKG_VERSION")).dim()
    );
    println!(
        "\n  {}\n",
        style("Guided setup: connect → infrastructure → onboard.").dim()
    );

    if !step_connect()? {
        return Ok(());
    }

    let cfg = Config::load()?;
    if cfg.is_localhost() {
        step_infrastructure(&cfg).await?;
    }

    let mut cfg = Config::load()?;
    step_onboard(&mut cfg).await?;

    println!(
        "  {} Setup complete. Welcome to Odal Node.\n",
        style("✓").green().bold()
    );
    println!(
        "  Before you publish: state Operator › Who is responsible, and add a facility and an\n  \
         operator identifier under Registry identity. Then Passports › Create one or Import.\n"
    );
    Ok(())
}
