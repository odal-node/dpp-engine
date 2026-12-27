//! The interactive console's main menu and event loop.

mod api_keys;
mod credentials;
mod document;
mod environment;
mod facilities;
mod handover;
mod infrastructure;
mod node;
mod operator;
mod operator_ids;
mod passport;
mod passports;
mod personal_data;
mod registry_identity;
mod rules;
mod unsold_goods;
mod verify;
mod webhooks;

use anyhow::Result;
use console::style;
use inquire::{Confirm, InquireError, Select, Text};

use super::{
    setup::set_up_from_the_menu,
    validators::{Required, valid_file},
};

use crate::{
    config::Config,
    http::{Refused, may_have_reached_the_node},
};

// ── Menu item ─────────────────────────────────────────────────────────────────

#[derive(Clone)]
pub(super) struct MenuItem {
    label: &'static str,
    hint: &'static str,
}

impl MenuItem {
    const fn new(label: &'static str, hint: &'static str) -> Self {
        Self { label, hint }
    }
}

impl std::fmt::Display for MenuItem {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.hint.is_empty() {
            write!(f, "{}", self.label)
        } else {
            write!(f, "{:<26}{}", self.label, self.hint)
        }
    }
}

/// A selectable row shared by the facilities and operator-identifiers pickers.
pub(super) struct IdRow {
    pub(super) id: String,
    pub(super) label: String,
}

impl std::fmt::Display for IdRow {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.label)
    }
}

// ── Shared helpers ────────────────────────────────────────────────────────────

fn print_header() {
    println!();
    println!(
        "  {} {}  {}",
        style("⬢").cyan().bold(),
        style("Odal Node — Management Console").bold(),
        style(env!("CARGO_PKG_VERSION")).dim()
    );
    if let Ok(cfg) = Config::load() {
        crate::stateless::render::render_profile_banner(&cfg);
        if cfg.api_key.is_empty() {
            println!(
                "  {} Not configured — select {} to complete setup.",
                style("⚠").yellow(),
                style("Setup / Reconfigure").cyan()
            );
        }
    }
    println!();
}

/// Print an error with a plain-language remedy when the cause is recognisable.
pub(super) fn print_err(e: impl std::fmt::Display) {
    let msg = e.to_string();
    let lower = msg.to_lowercase();
    // As a word of its own: an id in the message can hold the same digits.
    let says = |code: &str| {
        lower
            .split(|c: char| !c.is_ascii_alphanumeric())
            .any(|word| word == code)
    };
    let remedy: Option<&str> = if lower.contains("could not reach the node") {
        // The message already says what to try for this profile. The remedies
        // below are for errors that carry no advice of their own, and the first
        // of them would send a remote node's operator to `odal up`.
        None
    } else if lower.contains("connection refused") || lower.contains("actively refused") {
        Some("Vault isn't running — choose Infrastructure › Start, or run `odal up`.")
    } else if lower.contains("timed out") || lower.contains("timeout") {
        Some("Request timed out — check that the node is reachable at the configured vault URL.")
    } else if lower.contains("dns")
        || lower.contains("no such host")
        || lower.contains("failed to lookup")
    {
        Some("DNS lookup failed — check the vault URL in ~/.config/odal/config.toml.")
    } else if says("401") || lower.contains("unauthorized") {
        Some(
            "API key rejected — it may have been revoked or expired. Mint a fresh key with `odal bootstrap --force` (or Setup / Reconfigure), or run `odal key use <secret>` if you already hold a valid one.",
        )
    } else if says("403") || lower.contains("forbidden") {
        Some("Permission denied — your API key may lack the required scope.")
    } else if says("404") || lower.contains("not found") {
        Some("Not found — verify the ID is correct.")
    } else {
        None
    };
    println!("\n  {} {}", style("✗").red(), msg);
    if let Some(r) = remedy {
        println!("  {} {}", style("→").dim(), r);
    }
    println!();
}

pub(super) fn client() -> Result<(crate::http::OdalClient, Config)> {
    crate::http::load_client()
}

/// A client for the console actions that authenticate nothing, matching what
/// `odal status` does. Health probes read public endpoints, so refusing them
/// on an unconfigured machine would withhold an answer the CLI can give.
pub(super) fn client_unchecked() -> Result<(crate::http::OdalClient, Config)> {
    crate::http::load_client_unchecked()
}

pub(super) fn hint(cmd: &str) {
    println!("  {}", style(format!("≡ {cmd}")).dim());
}

/// `word` as one argument of a command that `hint` prints, for a shell to read back.
fn argument(word: &str) -> String {
    let plain = |c: char| c.is_alphanumeric() || "-_./:=@%+,".contains(c);
    if !word.is_empty() && word.chars().all(plain) {
        return word.to_owned();
    }
    format!("'{}'", word.replace('\'', r"'\''"))
}

pub(super) fn skip_msg() -> &'static str {
    "Press Enter to skip · Esc to cancel"
}

pub(super) fn ask<T>(result: inquire::error::InquireResult<T>) -> anyhow::Result<Option<T>> {
    match result {
        Ok(v) => Ok(Some(v)),
        Err(InquireError::OperationCanceled | InquireError::OperationInterrupted) => Ok(None),
        Err(e) => Err(e.into()),
    }
}

/// How many rows a list shows at once. Every menu fits in it: a person does not guess
/// that a list goes on below the last row they see.
pub(super) const PAGE: usize = 18;

/// Ask for one of `items`. Nothing when the person goes back.
pub(super) fn choose<T: std::fmt::Display>(question: &str, items: Vec<T>) -> Result<Option<T>> {
    ask(Select::new(question, items)
        .with_page_size(PAGE)
        .with_help_message("↑↓ to move · type to filter · ⏎ select · Esc to go back")
        .prompt())
}

/// Ask for a text that has to be given.
fn text(question: &str, help: &str) -> Result<Option<String>> {
    let help = [help, "Esc to cancel"]
        .into_iter()
        .filter(|part| !part.is_empty())
        .collect::<Vec<_>>()
        .join(" · ");
    Ok(ask(Text::new(question)
        .with_help_message(&help)
        .with_validator(Required("An answer"))
        .prompt())?
    .map(|typed| typed.trim().to_owned()))
}

/// Ask for a text that may be left blank, which is the inner `None`.
fn optional(question: &str) -> Result<Option<Option<String>>> {
    Ok(
        ask(Text::new(question).with_help_message(skip_msg()).prompt())?.map(|typed| {
            let typed = typed.trim();
            (!typed.is_empty()).then(|| typed.to_owned())
        }),
    )
}

/// Ask for the path of a file that exists.
fn file_path(question: &str) -> Result<Option<String>> {
    Ok(ask(Text::new(question)
        .with_help_message("Esc to cancel")
        .with_validator(valid_file)
        .prompt())?
    .map(|typed| typed.trim().to_owned()))
}

/// Ask where to write a file. One that is there already is replaced only on a yes.
fn save_as(name: &str) -> Result<Option<String>> {
    let Some(file) = ask(Text::new("Save it as:")
        .with_initial_value(name)
        .with_help_message("In the current directory, unless you give a path · Esc to cancel")
        .with_validator(Required("A file name"))
        .prompt())?
    else {
        return Ok(None);
    };
    let file = file.trim().to_owned();
    if std::path::Path::new(&file).exists() && !confirm(&format!("{file} exists. Replace it?"))? {
        return Ok(None);
    }
    Ok(Some(file))
}

/// Ask for a yes. Enter alone is a no.
fn confirm(question: &str) -> Result<bool> {
    Ok(ask(Confirm::new(question).with_default(false).prompt())?.unwrap_or(false))
}

/// Do what a command does, and name the command. Whether it worked.
async fn run(command: &str, action: impl Future<Output = Result<()>>) -> bool {
    println!();
    let done = action.await;
    let worked = done.is_ok();
    if let Err(e) = done {
        print_err(format!("{e:#}"));
    }
    hint(command);
    println!();
    worked
}

/// Pick one of `choices`, or name one that is in the list no more. The node keeps what
/// happened to it and lists only what can still be used.
fn choose_or_removed(question: &str, mut choices: Vec<IdRow>) -> Result<Option<String>> {
    choices.push(IdRow {
        id: String::new(),
        label: "One that was removed".to_owned(),
    });
    match choose(question, choices)? {
        Some(row) if row.id.is_empty() => text("Its id:", "Removing it printed the id"),
        picked => Ok(picked.map(|row| row.id)),
    }
}

/// The `Idempotency-Key` of one thing a person makes in a form. It stays the same while
/// nobody can say whether the node stored the thing, so sending it again stores it once.
/// A definite no gives it a new one, because what is sent next is something else.
struct Attempts {
    key: String,
    /// An earlier try may be stored.
    open: bool,
}

impl Attempts {
    fn new() -> Self {
        Self {
            key: uuid::Uuid::now_v7().to_string(),
            open: false,
        }
    }

    fn key(&self) -> &str {
        &self.key
    }

    /// Say why the node did not confirm it, and what that means for the next try.
    fn failed(&mut self, e: &anyhow::Error) {
        print_err(format!("{e:#}"));
        if e.is::<Refused>() {
            if self.open {
                println!(
                    "  {} What you sent before this may be stored. Look in the list before you send\n  \
                     it again.\n",
                    style("⚠").yellow()
                );
            }
            *self = Self::new();
        } else if may_have_reached_the_node(e) {
            self.open = true;
            println!(
                "  {} The node may have stored it all the same. Look in the list before you send it\n  \
                 again, and send it without a change: then the node knows it for the same one.\n",
                style("⚠").yellow()
            );
        }
    }

    /// Say what became of it when the person leaves the form.
    fn left(&self) {
        if self.open {
            println!(
                "\n  {} Left. What you sent may be stored: look in the list before you enter it anew.\n",
                style("⚠").yellow()
            );
        } else {
            left_unsaved();
        }
    }
}

fn left_unsaved() {
    println!("\n  {} Left without saving.\n", style("ℹ").cyan());
}

/// The names core gives the values of an enum on the wire.
fn wire_names<T: serde::Serialize>(values: &[T]) -> Vec<String> {
    values
        .iter()
        .filter_map(|value| {
            serde_json::to_value(value)
                .ok()?
                .as_str()
                .map(str::to_owned)
        })
        .collect()
}

// ── Top-level event loop ──────────────────────────────────────────────────────

const TOP: &[MenuItem] = &[
    MenuItem::new(
        "Passports",
        "create · import · publish · correct · hand over",
    ),
    MenuItem::new("Dossiers", "check an evidence dossier or a snapshot"),
    MenuItem::new("Unsold goods", "record discards and their evidence"),
    MenuItem::new(
        "Rules",
        "obligations · product groups · schemas · templates",
    ),
    MenuItem::new("Operator", "view · edit · who is responsible"),
    MenuItem::new("Registry identity", "facilities · operator identifiers"),
    MenuItem::new("Access credentials", "for repairers and recyclers"),
    MenuItem::new("Webhooks", "tell another system about changes"),
    MenuItem::new("API keys", "create · list · revoke · the signing key"),
    MenuItem::new("Node", "EU registry · seals · ruleset · plugins"),
    MenuItem::new("Infrastructure", "start · stop · status · update images"),
    MenuItem::new("Environment", "switch · create · view profiles (dev/prod)"),
    MenuItem::new(
        "Setup / Reconfigure",
        "connect · start · onboard · first key",
    ),
    MenuItem::new("Quit", ""),
];

pub async fn event_loop() -> Result<()> {
    // First run: auto-enter setup when no API key is configured. A profile that cannot be
    // read ends the console with the reason: every entry of the menu needs it.
    if Config::load()?.api_key.is_empty() {
        set_up_from_the_menu().await;
    }

    loop {
        print_header();
        match Select::new("What would you like to do?", TOP.to_vec())
            .with_page_size(PAGE)
            .with_help_message("↑↓ to move · type to filter · ⏎ select · Esc to quit")
            .prompt()
        {
            Ok(item) => match item.label {
                "Infrastructure" => infrastructure::infrastructure().await?,
                "Passports" => passports::passports().await?,
                "Operator" => operator::operator().await?,
                "Registry identity" => registry_identity::registry_identity().await?,
                "API keys" => api_keys::api_keys().await?,
                "Environment" => environment::environment().await?,
                "Access credentials" => credentials::credentials().await?,
                "Webhooks" => webhooks::webhooks().await?,
                "Unsold goods" => unsold_goods::unsold_goods().await?,
                "Rules" => rules::rules().await?,
                "Node" => node::node().await?,
                "Dossiers" => verify::verify().await?,
                "Setup / Reconfigure" => set_up_from_the_menu().await,
                "Quit" => break,
                _ => {}
            },
            Err(InquireError::OperationCanceled | InquireError::OperationInterrupted) => break,
            Err(e) => return Err(e.into()),
        }
    }
    println!("\n  {} Goodbye.\n", style("⬢").cyan().bold());
    Ok(())
}

#[cfg(test)]
mod tests {
    use reqwest::StatusCode;

    use super::{Attempts, argument};
    use crate::http::write_failed;

    /// A printed command does what the menu did, so a shell has to read the same words.
    #[test]
    fn an_argument_is_one_word_to_a_shell() {
        for (typed, printed) in [
            ("records/2026.zip", "records/2026.zip"),
            ("dépôt.json", "dépôt.json"),
            ("authority request.zip", "'authority request.zip'"),
            ("it's $HOME.zip", r"'it'\''s $HOME.zip'"),
            ("~/a.zip", "'~/a.zip'"),
            ("", "''"),
        ] {
            assert_eq!(argument(typed), printed);
        }
    }

    #[test]
    fn what_may_be_stored_is_sent_again_as_the_same() {
        let mut attempts = Attempts::new();
        let first = attempts.key().to_owned();
        attempts.failed(&anyhow::anyhow!("the connection was dropped"));
        attempts.failed(&write_failed("no", StatusCode::BAD_GATEWAY, ""));
        attempts.failed(&write_failed("no", StatusCode::CONFLICT, ""));
        assert_eq!(attempts.key(), first);
        attempts.failed(&write_failed("no", StatusCode::UNPROCESSABLE_ENTITY, ""));
        assert_ne!(attempts.key(), first);
    }
}
