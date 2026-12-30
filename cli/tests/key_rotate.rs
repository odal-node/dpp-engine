//! `odal key rotate` rotates the node's signing key, and says that is what it did.
//!
//! `odal key` otherwise manages API keys, so the command, its help and its output
//! each have to say that this one is the key the node signs passports with. These
//! suites pin what the CLI sends and what it tells the operator; that the node
//! then does it is pinned in `dpp-node`'s `smoke` suite.

mod helpers;
use helpers::{API_KEY, home_with_node, odal, odal_env, recording_server};

use std::time::Duration;

const ROTATED_TO_ES256: &str = r#"{"keyId":"did:web:node.example#urn:ietf:params:oauth:jwk-thumbprint:sha-256:NEWKEY","algorithm":"ES256","previousKeyId":"did:web:node.example#urn:ietf:params:oauth:jwk-thumbprint:sha-256:OLDKEY","previousAlgorithm":"EdDSA","keyStoreHoldsEcKey":true}"#;

const ROTATED_TO_ES384: &str = r#"{"keyId":"did:web:node.example#urn:ietf:params:oauth:jwk-thumbprint:sha-256:NEWKEY","algorithm":"ES384","previousKeyId":"did:web:node.example#urn:ietf:params:oauth:jwk-thumbprint:sha-256:OLDKEY","previousAlgorithm":"EdDSA","keyStoreHoldsEcKey":true}"#;

const ROTATED_TO_ES512: &str = r#"{"keyId":"did:web:node.example#urn:ietf:params:oauth:jwk-thumbprint:sha-256:NEWKEY","algorithm":"ES512","previousKeyId":"did:web:node.example#urn:ietf:params:oauth:jwk-thumbprint:sha-256:OLDKEY","previousAlgorithm":"ES384","keyStoreHoldsEcKey":true}"#;

const ROTATED_TO_EDDSA: &str = r#"{"keyId":"did:web:node.example#urn:ietf:params:oauth:jwk-thumbprint:sha-256:NEWKEY","algorithm":"EdDSA","previousKeyId":"did:web:node.example#urn:ietf:params:oauth:jwk-thumbprint:sha-256:OLDKEY","previousAlgorithm":"EdDSA","keyStoreHoldsEcKey":false}"#;

/// Run `odal key rotate <extra>` against a node that answers `status` and `body`,
/// and return the run with the one request the node received.
fn rotate(
    extra: &[&str],
    status: &'static str,
    body: &'static str,
) -> (helpers::Run, helpers::Recorded) {
    let (origin, received) = recording_server(status, body);
    let home = home_with_node(&origin);
    let mut args = vec!["key", "rotate"];
    args.extend_from_slice(extra);
    let run = odal_env(home.path(), &args, &[("ODAL_API_KEY", API_KEY.as_str())]);
    let sent = received
        .recv_timeout(Duration::from_secs(5))
        .unwrap_or_else(|_| panic!("the node was never asked: {}", run.output()));
    (run, sent)
}

/// No flag names no algorithm, so the node keeps the current key's: a node on
/// an EC key that rotates for hygiene stays on that algorithm, and one that never
/// chose stays on Ed25519.
#[test]
fn a_rotation_without_a_flag_names_no_algorithm_so_the_node_keeps_the_current_one() {
    let (run, sent) = rotate(&[], "200 OK", ROTATED_TO_EDDSA);

    assert_eq!(run.code, 0, "{}", run.output());
    assert_eq!(sent.method, "POST");
    assert_eq!(sent.path, "/vault/api/v1/signing-key/rotate");
    assert_eq!(
        sent.authorization.as_deref(),
        Some(format!("Bearer {}", *API_KEY).as_str())
    );
    let body: serde_json::Value = serde_json::from_slice(&sent.body).expect("a JSON body");
    assert_eq!(body, serde_json::json!({}), "{body}");
}

#[test]
fn a_compromise_rotation_revokes_the_replaced_key() {
    let (run, sent) = rotate(&["--compromised"], "200 OK", ROTATED_TO_EDDSA);

    assert_eq!(run.code, 0, "{}", run.output());
    let body: serde_json::Value = serde_json::from_slice(&sent.body).expect("a JSON body");
    assert_eq!(body, serde_json::json!({ "compromised": true }), "{body}");
    let out = run.output();
    assert!(out.contains("revoked"), "the old key was revoked: {out}");
    assert!(
        out.contains("removed from the current DID document"),
        "the old key is no longer published: {out}"
    );
    assert!(
        out.contains("offline needs the current document"),
        "the output says what an offline check of older files needs: {out}"
    );
}

#[test]
fn a_rotation_back_to_eddsa_names_it() {
    let (run, sent) = rotate(&["--algorithm", "eddsa"], "200 OK", ROTATED_TO_EDDSA);

    assert_eq!(run.code, 0, "{}", run.output());
    let body: serde_json::Value = serde_json::from_slice(&sent.body).expect("a JSON body");
    assert_eq!(body["algorithm"], "EdDSA", "{body}");
}

#[test]
fn a_rotation_to_es256_asks_for_es256_and_says_what_it_costs() {
    let (run, sent) = rotate(&["--algorithm", "es256"], "200 OK", ROTATED_TO_ES256);

    assert_eq!(run.code, 0, "{}", run.output());
    let body: serde_json::Value = serde_json::from_slice(&sent.body).expect("a JSON body");
    assert_eq!(body["algorithm"], "ES256", "{body}");
    let out = run.output();
    assert!(out.contains("NEWKEY"), "the new key is named: {out}");
    assert!(out.contains("OLDKEY"), "the replaced key is named: {out}");
    assert!(
        out.contains("cannot be rolled back"),
        "an EC key in the store ends the rollback: {out}"
    );
    assert!(
        out.contains("from before dpp-core 0.25.0"),
        "the output says which builds can no longer open the store: {out}"
    );
}

#[test]
fn rotations_to_es384_and_es512_send_the_selected_algorithm_and_warn_about_rollback() {
    for (flag, algorithm, response) in [
        ("es384", "ES384", ROTATED_TO_ES384),
        ("es512", "ES512", ROTATED_TO_ES512),
    ] {
        let (run, sent) = rotate(&["--algorithm", flag], "200 OK", response);

        assert_eq!(run.code, 0, "{}", run.output());
        let body: serde_json::Value = serde_json::from_slice(&sent.body).expect("a JSON body");
        assert_eq!(body["algorithm"], algorithm, "{body}");
        let out = run.output();
        assert!(
            out.contains(algorithm),
            "the selected algorithm is shown: {out}"
        );
        assert!(
            out.contains("EC key (P-256, P-384 or P-521)"),
            "the warning covers every EC key: {out}"
        );
    }
}

#[test]
fn a_rotation_that_leaves_no_ec_key_in_the_store_does_not_warn_about_rollback() {
    let (run, _) = rotate(&[], "200 OK", ROTATED_TO_EDDSA);

    assert_eq!(run.code, 0, "{}", run.output());
    assert!(
        !run.output().contains("rolled back"),
        "nothing ended the rollback: {}",
        run.output()
    );
}

#[test]
fn the_output_says_the_node_signing_key_was_rotated_and_no_api_key_was() {
    let (run, _) = rotate(&["--algorithm", "eddsa"], "200 OK", ROTATED_TO_EDDSA);

    let out = run.output();
    assert!(out.contains("signing key"), "{out}");
    assert!(
        out.contains("API keys are unchanged"),
        "an operator who read `key` as API keys must be told none was touched: {out}"
    );
}

#[test]
fn the_help_says_this_is_the_signing_key_and_what_no_flag_keeps() {
    let home = tempfile::TempDir::new().unwrap();
    let run = odal(home.path(), &["key", "rotate", "--help"]);

    assert_eq!(run.code, 0, "{}", run.output());
    let out = run.output();
    assert!(out.to_lowercase().contains("signing key"), "{out}");
    assert!(out.contains("not an API key"), "{out}");
    assert!(out.contains("--algorithm"), "{out}");
    assert!(
        out.contains("keeps the algorithm of the key it replaces"),
        "{out}"
    );
    assert!(
        !out.contains("[default:"),
        "no algorithm is chosen for the operator: {out}"
    );
    assert!(out.contains("es256"), "{out}");
    assert!(
        out.contains("es384") && out.contains("es512"),
        "the help names all offered EC algorithms: {out}"
    );
    assert!(out.contains("rolled back"), "{out}");
    assert!(
        out.contains("not verified everywhere"),
        "the help says es512 is not for every verifier: {out}"
    );
}

#[test]
fn an_algorithm_the_node_does_not_offer_is_refused_before_any_request() {
    let home = tempfile::TempDir::new().unwrap();
    for refused in ["es256k", "rs256"] {
        let run = odal(home.path(), &["key", "rotate", "--algorithm", refused]);

        assert_eq!(run.code, 2, "{refused}: {}", run.output());
    }
}

#[test]
fn a_node_that_refuses_the_rotation_is_an_error_that_says_why() {
    let (run, _) = rotate(
        &[],
        "403 Forbidden",
        r#"{"type":"about:blank","title":"Forbidden","status":403,"detail":"This operation requires an admin-scoped credential."}"#,
    );

    assert_ne!(run.code, 0, "{}", run.output());
    assert!(
        run.output().contains("admin-scoped"),
        "the node's reason reaches the operator: {}",
        run.output()
    );
    assert!(
        !run.output().contains("rotated"),
        "a refused rotation must not read as a done one: {}",
        run.output()
    );
}

/// A node that takes the request and loses its answer may have rotated. The error
/// says so and says what to do next, and does not read as a refusal to retry.
#[test]
fn a_lost_answer_says_the_key_may_have_been_rotated_and_how_to_retry() {
    let run_against = |extra: &[&str]| {
        let (origin, received) = helpers::hang_up_server();
        let home = home_with_node(&origin);
        let mut args = extra.to_vec();
        args.extend_from_slice(&["key", "rotate", "--algorithm", "es256"]);
        let run = odal_env(home.path(), &args, &[("ODAL_API_KEY", API_KEY.as_str())]);
        received
            .recv_timeout(Duration::from_secs(5))
            .unwrap_or_else(|_| panic!("the node was never asked: {}", run.output()));
        run
    };

    let unkeyed = run_against(&[]);
    assert_ne!(unkeyed.code, 0, "{}", unkeyed.output());
    let out = unkeyed.output();
    assert!(out.contains("may have been rotated"), "{out}");
    assert!(out.contains("DID document"), "{out}");

    let keyed = run_against(&["--idempotency-key", "rotate-1"]);
    assert_ne!(keyed.code, 0, "{}", keyed.output());
    let out = keyed.output();
    assert!(out.contains("may have been rotated"), "{out}");
    assert!(
        out.contains("same --idempotency-key within 24 hours"),
        "{out}"
    );
}

/// A node nothing listens on was never asked, so nothing can have been rotated.
#[test]
fn a_node_that_cannot_be_reached_has_rotated_nothing_and_does_not_say_otherwise() {
    let home = home_with_node(&helpers::closed_origin());
    let run = odal_env(
        home.path(),
        &["key", "rotate"],
        &[("ODAL_API_KEY", API_KEY.as_str())],
    );

    assert_ne!(run.code, 0, "{}", run.output());
    let out = run.output();
    assert!(out.contains("could not reach the node"), "{out}");
    assert!(!out.contains("may have been rotated"), "{out}");
}
