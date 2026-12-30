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
    assert_refused(
        program.ended(),
        "missing required env var: DATABASE_MIGRATE_URL (or DATABASE_MIGRATE_URL_FILE)",
    );
}

#[test]
fn a_start_refused_for_a_missing_setting_is_one_json_error_line() {
    assert_refused(
        Program::start(BINARY, &[], &[]).ended(),
        "missing required env var: DATABASE_URL (or DATABASE_URL_FILE)",
    );
}

/// One secret has one source. Which of two would win is not something an
/// operator should have to know, so the node takes neither.
#[test]
fn a_secret_given_both_ways_is_refused_and_both_settings_are_named() {
    let dir = tempfile::tempdir().expect("a directory");
    let file = dir.path().join("key_store_passphrase");
    let (in_file, in_environment) = (
        uuid::Uuid::new_v4().to_string(),
        uuid::Uuid::new_v4().to_string(),
    );
    std::fs::write(&file, format!("{in_file}\n")).expect("write the secret file");
    let program = Program::start(
        BINARY,
        &[],
        &[
            ("DATABASE_URL", "postgres://odal_app@127.0.0.1:1/odal"),
            ("KEY_STORE_PATH", "keystore.enc"),
            ("KEY_STORE_PASSPHRASE", &in_environment),
            ("KEY_STORE_PASSPHRASE_FILE", file.to_str().expect("UTF-8")),
            ("DID_WEB_BASE_URL", "http://127.0.0.1:1"),
            ("RESOLVER_BASE_URL", "http://127.0.0.1:1"),
        ],
    );
    assert_refused(
        program.ended(),
        "both KEY_STORE_PASSPHRASE and KEY_STORE_PASSPHRASE_FILE are set",
    );
}

/// A secret file that cannot be used stops the start, also where nothing would use the
/// secret: in a build without S3, and on a node without a seal provider.
#[test]
fn a_secret_file_that_is_missing_stops_the_start_even_if_nothing_needs_it() {
    let passphrase = uuid::Uuid::new_v4().to_string();
    for setting in [
        "BACKUP_S3_SECRET_ACCESS_KEY_FILE",
        "SNAPSHOT_S3_SECRET_ACCESS_KEY_FILE",
        "SEAL_EIDEASY_HMAC_KEY_FILE",
        "EU_REGISTRY_CLIENT_SECRET_FILE",
    ] {
        let program = Program::start(
            BINARY,
            &[],
            &[
                ("DATABASE_URL", "postgres://odal_app@127.0.0.1:1/odal"),
                ("KEY_STORE_PATH", "keystore.enc"),
                ("KEY_STORE_PASSPHRASE", &passphrase),
                ("DID_WEB_BASE_URL", "http://127.0.0.1:1"),
                ("RESOLVER_BASE_URL", "http://127.0.0.1:1"),
                (setting, "no-such-file"),
            ],
        );
        assert_refused(
            program.ended(),
            &format!("{setting}: cannot read the file it names"),
        );
    }
}
