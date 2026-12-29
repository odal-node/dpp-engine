//! What the identity service logs as it starts, and as it refuses to.

#[path = "../../dpp-common/tests/log_process/mod.rs"]
mod log_process;

use log_process::{Program, assert_refused};

const BINARY: &str = env!("CARGO_BIN_EXE_dpp-identity");

#[test]
fn a_start_refused_for_a_missing_setting_is_one_json_error_line() {
    assert_refused(
        Program::start(BINARY, &[], &[]).ended(),
        "missing required env var: KEY_STORE_PATH",
    );
}

/// `LOG_LEVEL` is read before any other setting, so it is what is reported.
#[test]
fn a_misspelt_log_level_is_refused_and_named() {
    let program = Program::start(BINARY, &[], &[("LOG_LEVEL", "inof")]);
    assert_refused(program.ended(), "\"inof\"");
}

#[test]
fn the_reason_is_written_also_where_the_log_is_off() {
    let program = Program::start(BINARY, &[], &[("LOG_LEVEL", "off")]);
    assert_refused(program.ended(), "KEY_STORE_PATH");
}

/// Every line of a start that works is JSON, and a blank `LOG_LEVEL` is `info`.
#[test]
fn a_blank_log_level_is_info_and_every_line_of_a_start_is_json() {
    let keys = tempfile::tempdir().expect("a directory for the key store");
    let store = keys.path().join("keystore.enc");
    // The directory's own random name, not a literal in the source.
    let passphrase = keys.path().display().to_string();
    let lines = Program::start(
        BINARY,
        &[],
        &[
            ("LOG_LEVEL", " "),
            ("KEY_STORE_PATH", store.to_str().expect("a UTF-8 path")),
            ("KEY_STORE_PASSPHRASE", &passphrase),
            ("DID_WEB_BASE_URL", "http://127.0.0.1:1"),
            ("PORT", "0"),
        ],
    )
    .stopped_after("dpp-identity listening");
    assert!(
        lines.iter().any(|line| line["level"] == "INFO"),
        "{lines:?}"
    );
}
