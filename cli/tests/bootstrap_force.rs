//! `odal bootstrap --force` on a node that is already bootstrapped mints an
//! additional key, so the key name it sends must not be the one the first
//! bootstrap took. A keyed retry must send the same bytes, or the node refuses it.

mod helpers;
use helpers::{ADMIN_PASSWORD, Recorded, home_with_node, new_api_key, odal_env, recording_server};

use std::time::Duration;

fn admin_env() -> [(&'static str, &'static str); 2] {
    [
        ("ADMIN_USERNAME", "admin"),
        ("ADMIN_PASSWORD", ADMIN_PASSWORD.as_str()),
    ]
}

/// One body answers both calls the command makes: the node state read (which
/// reads `bootstrapped`) and the key creation (which reads `secret`).
fn node_answer(bootstrapped: bool) -> String {
    serde_json::json!({
        "bootstrapped": bootstrapped,
        "operatorComplete": true,
        "id": "0198f000-0000-7000-8000-0000000000cc",
        "secret": new_api_key(),
    })
    .to_string()
}

/// Run `odal [--idempotency-key K] bootstrap [--force]` against a node that
/// reports `bootstrapped`, and return every request it sent, in order.
fn bootstrap(
    bootstrapped: bool,
    force: bool,
    idempotency_key: Option<&str>,
) -> (helpers::Run, Vec<Recorded>) {
    let (origin, received) = recording_server("201 Created", node_answer(bootstrapped));
    let home = home_with_node(&origin);
    let mut args: Vec<&str> = Vec::new();
    if let Some(key) = idempotency_key {
        args.extend(["--idempotency-key", key]);
    }
    args.push("bootstrap");
    if force {
        args.push("--force");
    }
    let run = odal_env(home.path(), &args, &admin_env());
    // The run is synchronous, so every request it made is already queued.
    let sent: Vec<Recorded> = received.try_iter().collect();
    assert!(
        received.recv_timeout(Duration::from_millis(1)).is_err(),
        "no request should be left behind by the run"
    );
    (run, sent)
}

/// The body of the one key creation request in `sent`.
fn key_creation(sent: &[Recorded]) -> &Recorded {
    sent.iter()
        .find(|r| r.method == "POST" && r.path == "/vault/api/v1/api-keys")
        .unwrap_or_else(|| {
            panic!(
                "the node was never asked to create a key ({} requests)",
                sent.len()
            )
        })
}

fn key_name(request: &Recorded) -> String {
    let body: serde_json::Value = serde_json::from_slice(&request.body).expect("a JSON body");
    body["name"].as_str().expect("a name").to_owned()
}

#[test]
fn the_first_bootstrap_keeps_the_cli_bootstrap_name() {
    let (run, sent) = bootstrap(false, false, None);

    assert_eq!(run.code, 0, "{}", run.output());
    assert_eq!(key_name(key_creation(&sent)), "cli-bootstrap");
}

#[test]
fn a_forced_bootstrap_on_a_bootstrapped_node_mints_under_another_name() {
    let (run, sent) = bootstrap(true, true, None);

    assert_eq!(run.code, 0, "{}", run.output());
    let name = key_name(key_creation(&sent));
    assert_ne!(name, "cli-bootstrap", "the first bootstrap's name is taken");
    assert!(name.starts_with("cli-bootstrap-"), "{name}");
}

#[test]
fn a_keyed_forced_retry_sends_the_same_bytes() {
    let (first, sent_first) = bootstrap(true, true, Some("retry-1"));
    let (second, sent_second) = bootstrap(true, true, Some("retry-1"));

    assert_eq!(first.code, 0, "{}", first.output());
    assert_eq!(second.code, 0, "{}", second.output());
    assert_eq!(
        key_creation(&sent_first).body,
        key_creation(&sent_second).body,
        "a retry under the same key must not change the body the node sees"
    );
}

/// The name is part of the body the node fingerprints, so it must not follow the
/// node's state: a first request that created its key and lost the response finds
/// the node bootstrapped on the retry, and a name that changed with that would turn
/// the redacted replay into an `Idempotency Key Reuse` refusal.
#[test]
fn a_keyed_forced_retry_sends_the_same_name_whether_or_not_the_first_one_landed() {
    let (first, sent_first) = bootstrap(false, true, Some("retry-2"));
    let (retry, sent_retry) = bootstrap(true, true, Some("retry-2"));

    assert_eq!(first.code, 0, "{}", first.output());
    assert_eq!(retry.code, 0, "{}", retry.output());
    assert_eq!(
        key_creation(&sent_first).body,
        key_creation(&sent_retry).body,
        "the node's state changed between the two runs; the body must not"
    );
}

#[test]
fn a_different_idempotency_key_mints_under_a_different_name() {
    let (_, sent_a) = bootstrap(true, true, Some("a"));
    let (_, sent_b) = bootstrap(true, true, Some("b"));

    assert_ne!(
        key_name(key_creation(&sent_a)),
        key_name(key_creation(&sent_b)),
    );
}

/// The key is saved and not printed: a terminal keeps what it shows, and so does the
/// log of a script that ran the command.
#[test]
fn the_minted_key_is_saved_and_never_printed() {
    let key = new_api_key();
    let answer = serde_json::json!({
        "bootstrapped": false,
        "operatorComplete": true,
        "id": "0198f000-0000-7000-8000-0000000000cc",
        "secret": key,
    });
    let (origin, _received) = recording_server("201 Created", answer.to_string());
    let home = home_with_node(&origin);

    let run = odal_env(home.path(), &["bootstrap"], &admin_env());

    assert_eq!(run.code, 0, "{}", run.output());
    let saved = std::fs::read_to_string(home.path().join(".config/odal/credentials.toml"))
        .expect("the credentials file");
    assert!(saved.contains(&key), "the key was not saved");
    assert!(!run.output().contains(&key), "the key was printed");
    assert!(run.stdout.contains("credentials.toml"), "{}", run.stdout);
}
