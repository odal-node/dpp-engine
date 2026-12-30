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

/// A file that cannot be used stops the start: it is never read as "no secret".
#[test]
fn an_empty_secret_file_stops_the_start_and_names_the_setting() {
    let dir = tempfile::tempdir().expect("a directory");
    let file = dir.path().join("secret");
    std::fs::write(&file, "").expect("write the empty file");
    let file = file.to_str().expect("a UTF-8 path");
    let store = dir.path().join("keystore.enc");
    let store = store.to_str().expect("a UTF-8 path");
    // The directory's own random name, not a literal in the source.
    let passphrase = dir.path().display().to_string();
    let others = [
        ("KEY_STORE_PATH", store),
        ("DID_WEB_BASE_URL", "http://127.0.0.1:1"),
        ("PORT", "0"),
    ];

    for (setting, passphrase) in [
        ("KEY_STORE_PASSPHRASE_FILE", None),
        // Read by the middleware of the internal routes, so at the start.
        ("MTLS_PROXY_SHARED_SECRET_FILE", Some(passphrase.as_str())),
    ] {
        let mut env = others.to_vec();
        env.push((setting, file));
        env.extend(passphrase.map(|p| ("KEY_STORE_PASSPHRASE", p)));
        let refusal = format!("{setting}: the file it names is empty or only white space");
        assert_refused(Program::start(BINARY, &[], &env).ended(), &refusal);
    }
}
