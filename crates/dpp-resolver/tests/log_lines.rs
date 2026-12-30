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
        "missing required env var: REDIS_URL (or REDIS_URL_FILE)",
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

/// A file that cannot be used stops the start: it is never read as "no secret".
#[test]
fn an_empty_secret_file_stops_the_start_and_names_the_setting() {
    let dir = tempfile::tempdir().expect("a directory");
    let file = dir.path().join("redis_url");
    std::fs::write(&file, "").expect("write the empty file");
    let program = Program::start(
        BINARY,
        &[],
        &[("REDIS_URL_FILE", file.to_str().expect("a UTF-8 path"))],
    );
    assert_refused(
        program.ended(),
        "REDIS_URL_FILE: the file it names is empty or only white space",
    );
}

#[test]
fn no_line_of_a_start_at_trace_holds_the_redis_password() {
    let password = uuid::Uuid::new_v4().simple().to_string();
    let redis_url = format!("redis://odal:{password}@127.0.0.1:1");
    let lines = Program::start(
        BINARY,
        &[],
        &[
            ("REDIS_URL", redis_url.as_str()),
            ("RESOLVER_BASE_URL", "http://127.0.0.1:1"),
            ("VAULT_BASE_URL", "http://127.0.0.1:1"),
            ("METRICS_ADDR", "127.0.0.1:0"),
            ("PORT", "0"),
            ("LOG_LEVEL", "trace"),
        ],
    )
    .stopped_after("dpp-resolver listening");
    let log = serde_json::to_string(&lines).expect("JSON");
    assert!(log.contains("redis://127.0.0.1:1"), "{log}");
    assert!(!log.contains(&password), "the password is in the log");
}
