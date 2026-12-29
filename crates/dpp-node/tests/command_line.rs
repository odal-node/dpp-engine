//! What `dpp-node` does with its arguments, seen from outside: a service manager
//! and Compose go by the exit code, and the reason is one line of the log. No
//! database is needed for a refusal.

#[path = "../../dpp-common/tests/log_process/mod.rs"]
mod log_process;

use log_process::{Program, assert_refused};

const BINARY: &str = env!("CARGO_BIN_EXE_dpp-node");

/// A mistyped `migrate` must not start a node.
#[test]
fn an_unknown_argument_is_refused_and_the_known_ones_named() {
    for arguments in [["migrat"].as_slice(), &["migrate", "now"]] {
        for named in ["unknown arguments", "`dpp-node migrate`"] {
            assert_refused(Program::start(BINARY, arguments, &[]).ended(), named);
        }
    }
}

/// It names the one variable it needs, and none of those only a node needs.
#[test]
fn migrating_without_a_login_says_which_variable_is_missing() {
    let program = Program::start(BINARY, &["migrate"], &[]);
    assert_refused(program.ended(), "DATABASE_MIGRATE_URL must be set");
}

#[test]
fn a_start_refused_for_a_missing_setting_is_one_json_error_line() {
    assert_refused(
        Program::start(BINARY, &[], &[]).ended(),
        "missing required env var: DATABASE_URL",
    );
}
