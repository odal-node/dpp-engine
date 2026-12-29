//! What the resolver logs as it starts, and as it refuses to. No Docker: it starts
//! without its vault and treats an unreachable Redis as an empty cache.

#[path = "../../dpp-common/tests/log_process/mod.rs"]
mod log_process;

use log_process::{Program, assert_refused};

const BINARY: &str = env!("CARGO_BIN_EXE_dpp-resolver");

#[test]
fn a_start_refused_for_a_missing_setting_is_one_json_error_line() {
    assert_refused(
        Program::start(BINARY, &[], &[]).ended(),
        "missing required env var: REDIS_URL",
    );
}

#[test]
fn every_line_of_a_start_is_json() {
    let lines = Program::start(
        BINARY,
        &[],
        &[
            ("REDIS_URL", "redis://127.0.0.1:1"),
            ("RESOLVER_BASE_URL", "http://127.0.0.1:1"),
            ("VAULT_BASE_URL", "http://127.0.0.1:1"),
            ("METRICS_ADDR", "127.0.0.1:0"),
            ("PORT", "0"),
        ],
    )
    .stopped_after("dpp-resolver listening");
    assert!(
        lines.iter().any(|line| line["level"] == "INFO"),
        "{lines:?}"
    );
}
