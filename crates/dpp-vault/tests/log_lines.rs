//! What the standalone vault logs as it refuses to start. It needs a database to
//! start at all.

#[path = "../../dpp-common/tests/log_process/mod.rs"]
mod log_process;

use log_process::{Program, assert_refused};

#[test]
fn a_start_refused_for_a_missing_setting_is_one_json_error_line() {
    let program = Program::start(env!("CARGO_BIN_EXE_dpp-vault"), &[], &[]);
    assert_refused(
        program.ended(),
        "missing required env var: DATABASE_URL (or DATABASE_URL_FILE)",
    );
}

/// A file that cannot be used stops the start: it is never read as "no secret".
#[test]
fn an_empty_secret_file_stops_the_start_and_names_the_setting() {
    let dir = tempfile::tempdir().expect("a directory");
    let file = dir.path().join("database_url");
    std::fs::write(&file, "\n").expect("write the empty file");
    let program = Program::start(
        env!("CARGO_BIN_EXE_dpp-vault"),
        &[],
        &[("DATABASE_URL_FILE", file.to_str().expect("a UTF-8 path"))],
    );
    assert_refused(
        program.ended(),
        "DATABASE_URL_FILE: the file it names is empty or only white space",
    );
}
