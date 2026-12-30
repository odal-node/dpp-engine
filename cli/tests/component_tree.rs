//! `odal passport tree` shows where the walk broke and what each component's
//! signature came to.

mod helpers;
use helpers::{API_KEY, Run, home_with_node, odal_env, recording_server};

/// A walk whose second component is broken, and whose first is signed as given.
const UNCONFIRMED: &str = r#"{"verified":false,"signatures":"unconfirmed","nodes":[
  {"path":["https://a.example/pack"],"verified":true,
   "signature":"unconfirmed","signedBy":"did:web:a.example"},
  {"path":["https://a.example/pack","https://b.example/cell"],"verified":false,
   "reason":"hashMismatch"}]}"#;

const UNCONFIRMED_ONLY: &str = r#"{"verified":true,"signatures":"unconfirmed","nodes":[
  {"path":["https://a.example/pack"],"verified":true,
   "signature":"unconfirmed"}]}"#;

const INVALID: &str = r#"{"verified":false,"signatures":"invalid","nodes":[
  {"path":["https://a.example/pack","https://b.example/cell"],"verified":true,
   "signature":"invalid","signedBy":"did:web:b.example"}]}"#;

fn tree(body: &'static str, extra: &[&str]) -> Run {
    let (origin, _received) = recording_server("200 OK", body);
    let home = home_with_node(&origin);
    let mut args = vec!["passport", "tree", "0198f000-0000-7000-8000-0000000000aa"];
    args.extend_from_slice(extra);
    odal_env(home.path(), &args, &[("ODAL_API_KEY", API_KEY.as_str())])
}

#[test]
fn a_broken_component_is_named_by_its_path() {
    let run = tree(UNCONFIRMED, &[]);
    assert!(
        run.stdout
            .contains("https://a.example/pack > https://b.example/cell  hashMismatch"),
        "{}",
        run.output()
    );
    assert!(!run.stdout.contains("(root)"), "{}", run.output());
}

#[test]
fn each_signature_answer_is_printed_with_its_signer() {
    let run = tree(INVALID, &[]);
    assert!(
        run.stdout.contains("Signatures:    invalid"),
        "{}",
        run.output()
    );
    assert!(
        run.stdout.contains(
            "https://a.example/pack > https://b.example/cell  invalid  did:web:b.example"
        ),
        "{}",
        run.output()
    );
    assert!(!run.stdout.contains("Integrity only"), "{}", run.output());
    assert_ne!(run.code, 0, "an invalid signature is a failure");
}

#[test]
fn an_unconfirmed_signature_is_shown_and_does_not_fail() {
    let run = tree(UNCONFIRMED_ONLY, &[]);
    assert_eq!(run.code, 0, "{}", run.output());
    assert!(
        run.stdout.contains("https://a.example/pack  unconfirmed"),
        "{}",
        run.output()
    );
}

#[test]
fn the_json_output_carries_the_signature_answers() {
    let run = tree(UNCONFIRMED, &["--json"]);
    let out: serde_json::Value =
        serde_json::from_str(run.stdout.trim()).unwrap_or_else(|e| panic!("{e}: {}", run.output()));
    assert_eq!(out["signatures"], "unconfirmed", "{out}");
    assert_eq!(
        out["components"],
        serde_json::json!([{
            "path": "https://a.example/pack",
            "signature": "unconfirmed",
            "signedBy": "did:web:a.example",
        }]),
        "{out}"
    );
    assert_eq!(
        out["failures"],
        serde_json::json!(["https://a.example/pack > https://b.example/cell  hashMismatch"]),
        "{out}"
    );
}
