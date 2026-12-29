//! What the standalone vault logs as it refuses to start. It needs a database to
//! start at all.

#[path = "../../dpp-common/tests/log_process/mod.rs"]
mod log_process;

use log_process::{Program, assert_refused};

#[test]
fn a_start_refused_for_a_missing_setting_is_one_json_error_line() {
    let program = Program::start(env!("CARGO_BIN_EXE_dpp-vault"), &[], &[]);
    assert_refused(program.ended(), "missing required env var: DATABASE_URL");
}
