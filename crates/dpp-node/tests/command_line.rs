//! What `dpp-node` does with its arguments, seen from outside: a service manager
//! and Compose go by the exit code. No database is needed for a refusal.

use std::process::{Command, Output};

/// Run the binary with `arguments` and nothing in its environment, from a
/// directory with no `.env` above it.
fn dpp_node(arguments: &[&str]) -> (Output, String) {
    let dir = tempfile::tempdir().expect("an empty directory");
    let output = Command::new(env!("CARGO_BIN_EXE_dpp-node"))
        .args(arguments)
        .current_dir(dir.path())
        .env_clear()
        .output()
        .expect("run dpp-node");
    let error = String::from_utf8_lossy(&output.stderr).into_owned();
    (output, error)
}

/// A mistyped `migrate` must not start a node.
#[test]
fn an_unknown_argument_is_refused_and_the_known_ones_named() {
    for arguments in [["migrat"].as_slice(), &["migrate", "now"]] {
        let (output, error) = dpp_node(arguments);
        assert!(!output.status.success(), "{arguments:?} was accepted");
        assert!(error.contains("unknown arguments"), "{error}");
        assert!(error.contains("`dpp-node migrate`"), "{error}");
    }
}

/// It names the one variable it needs, and none of those only a node needs.
#[test]
fn migrating_without_a_login_says_which_variable_is_missing() {
    let (output, error) = dpp_node(&["migrate"]);
    assert!(!output.status.success());
    assert!(
        error.contains("DATABASE_MIGRATE_URL must be set"),
        "{error}"
    );
}
