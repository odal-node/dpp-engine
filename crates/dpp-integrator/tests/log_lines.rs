//! What the integrator service logs as it starts, and as it refuses to.

#[path = "../../dpp-common/tests/log_process/mod.rs"]
mod log_process;

use log_process::{Program, assert_refused};

const BINARY: &str = env!("CARGO_BIN_EXE_dpp-integrator");

/// It requires no setting, so the refusal is of one that cannot be read.
#[test]
fn a_refused_start_is_one_json_error_line() {
    let program = Program::start(BINARY, &[], &[("PORT", "eighty")]);
    assert_refused(program.ended(), "PORT must be a valid u16");
}

#[test]
fn every_line_of_a_start_is_json() {
    let lines =
        Program::start(BINARY, &[], &[("PORT", "0")]).stopped_after("dpp-integrator listening");
    assert!(
        lines.iter().any(|line| line["level"] == "INFO"),
        "{lines:?}"
    );
}
