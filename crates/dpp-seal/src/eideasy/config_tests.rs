//! Unit tests for `config.rs`.

use super::*;

/// Resolve against a fixed set of variables — no process environment, so
/// these are pure, parallel-safe, and cannot be perturbed by the developer's
/// shell.
fn resolve(vars: &[(&str, &str)]) -> Result<EideasyConfig, SealError> {
    let owned: Vec<(String, String)> = vars
        .iter()
        .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
        .collect();
    EideasyConfig::resolve(|name| {
        owned
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.clone())
    })
}

const FULL: [(&str, &str); 3] = [
    (ENV_BASE_URL, SANDBOX_BASE_URL),
    (ENV_CLIENT_ID, "client-id"),
    (ENV_HMAC_KEY, "hmac-key"),
];

#[test]
fn a_full_configuration_resolves() {
    let cfg = resolve(&FULL).expect("configured");
    assert_eq!(cfg.environment, EideasyEnvironment::Sandbox);
    assert_eq!(cfg.client_id, "client-id");
    // Defaulted, not required.
    assert_eq!(cfg.signature_profile, "CAdES_BASELINE_T");
}

#[test]
fn a_partial_configuration_names_what_is_missing() {
    let err = resolve(&FULL[..1]).expect_err("partial must fail");
    let msg = err.to_string();
    assert!(msg.contains("SEAL_EIDEASY_CLIENT_ID"), "{msg}");
    assert!(msg.contains("SEAL_EIDEASY_HMAC_KEY"), "{msg}");
}

#[test]
fn known_hosts_map_to_their_environments() {
    assert_eq!(
        environment_for(SANDBOX_BASE_URL).unwrap(),
        EideasyEnvironment::Sandbox
    );
    assert_eq!(
        environment_for(PRODUCTION_BASE_URL).unwrap(),
        EideasyEnvironment::Production
    );
}

#[test]
fn an_unknown_host_is_refused() {
    // A typo must not become "some seal from somewhere" — it must not boot.
    for url in [
        "https://id.eideasy.com.evil.test",
        "https://eideasy.com",
        "https://localhost:8080",
    ] {
        assert!(
            environment_for(url).is_err(),
            "{url} was accepted as an eID Easy host"
        );
    }
}

#[test]
fn plaintext_http_is_refused() {
    assert!(environment_for("http://test.eideasy.com").is_err());
}

#[test]
fn debug_does_not_print_the_hmac_key() {
    let mut cfg = test_config(SANDBOX_BASE_URL);
    cfg.hmac_key = Zeroizing::new("super-secret-key-material".into());
    let rendered = format!("{cfg:?}");
    assert!(
        !rendered.contains("super-secret-key-material"),
        "Debug leaked the HMAC key: {rendered}"
    );
    assert!(rendered.contains("[redacted]"));
}

/// Any one of the three that says something counts, and a blank one says nothing.
#[test]
fn the_provider_is_named_by_any_setting_that_is_not_blank() {
    let set = |name: &'static str, value: &'static str| {
        any_env_set(&|asked: &str| (asked == name).then(|| value.to_owned()))
    };
    for name in [ENV_BASE_URL, ENV_CLIENT_ID, ENV_HMAC_KEY] {
        assert!(set(name, "a value"), "{name}");
        assert!(!set(name, ""), "{name}");
        assert!(!set(name, "  "), "{name}");
    }
    assert!(!set("SEAL_PROVIDER", "a value"));
}

#[test]
fn the_hmac_key_is_read_from_a_file() {
    let dir = tempfile::tempdir().expect("a directory");
    let file = dir.path().join("hmac_key");
    // The directory's own random name, not a literal in the source.
    let key = dir.path().display().to_string();
    std::fs::write(&file, format!("{key}\n")).expect("write the key file");
    let cfg = resolve(&[
        FULL[0],
        FULL[1],
        ("SEAL_EIDEASY_HMAC_KEY_FILE", file.to_str().expect("UTF-8")),
    ])
    .expect("configured");
    assert_eq!(cfg.hmac_key.as_str(), key);
}

#[test]
fn a_key_file_that_cannot_be_used_is_an_error_and_names_the_setting() {
    let dir = tempfile::tempdir().expect("a directory");
    let absent = dir.path().join("absent");
    let err = resolve(&[
        FULL[0],
        FULL[1],
        (
            "SEAL_EIDEASY_HMAC_KEY_FILE",
            absent.to_str().expect("UTF-8"),
        ),
    ])
    .expect_err("no key");
    assert!(
        err.to_string().contains("SEAL_EIDEASY_HMAC_KEY_FILE"),
        "{err}"
    );
}

/// The file's content is the key, but for one line ending. A value given
/// directly loses the white space around it, as this group's others do.
#[test]
fn white_space_in_a_key_file_is_part_of_the_key() {
    let dir = tempfile::tempdir().expect("a directory");
    let file = dir.path().join("hmac_key");
    let key = format!(" {} ", dir.path().display());
    std::fs::write(&file, format!("{key}\n")).expect("write the key file");
    let from_file = resolve(&[
        FULL[0],
        FULL[1],
        ("SEAL_EIDEASY_HMAC_KEY_FILE", file.to_str().expect("UTF-8")),
    ])
    .expect("configured");
    assert!(from_file.hmac_key.as_str() == key, "the key was changed");

    let direct =
        resolve(&[FULL[0], FULL[1], ("SEAL_EIDEASY_HMAC_KEY", key.as_str())]).expect("configured");
    assert!(direct.hmac_key.as_str() == key.trim(), "it was not trimmed");
}

/// Otherwise the file form alone, with no provider selected, would start a
/// node on the ghost.
#[test]
fn a_key_file_alone_counts_as_a_setting_of_this_backend() {
    assert!(any_env_set(&|name: &str| {
        (name == "SEAL_EIDEASY_HMAC_KEY_FILE").then(|| "/run/secrets/hmac".to_owned())
    }));
}
