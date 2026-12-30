//! What the guided set-up may write, and when it has to ask first.
//!
//! It is for a node on this machine. The profile it finds can be one for another node,
//! with the only copy of that node's API key beside it.

mod helpers;
use helpers::{API_KEY, config_path, config_toml, new_api_key, odal, odal_env, static_server};

use std::path::Path;
use std::sync::LazyLock;

use tempfile::TempDir;

/// The key already stored for the remote node.
static REMOTE_KEY: LazyLock<String> = LazyLock::new(new_api_key);

/// A home whose profile `name` is for a node elsewhere, with a key.
fn home_of_a_remote_node(name: &str) -> TempDir {
    let home = TempDir::new().unwrap();
    let node = "https://node.example.com";
    let run = odal(
        home.path(),
        &["profile", "create", name, "--node-url", node],
    );
    assert_eq!(run.code, 0, "{}", run.output());
    std::fs::write(
        credentials(home.path()),
        format!("[keys]\n{name} = \"{}\"\n", *REMOTE_KEY),
    )
    .unwrap();
    home
}

fn credentials(home: &Path) -> std::path::PathBuf {
    config_path(home).with_file_name("credentials.toml")
}

fn assert_untouched(home: &TempDir, said: &str) {
    let config = config_toml(home.path());
    let keys = std::fs::read_to_string(credentials(home.path())).unwrap();
    assert!(
        config.contains("node.example.com") && !config.contains("localhost:8001/vault"),
        "{config}\n{said}"
    );
    assert!(keys.contains(REMOTE_KEY.as_str()), "{keys}\n{said}");
}

/// There is no terminal here to answer the question, so nothing may have changed.
#[test]
fn a_profile_for_another_node_is_not_moved_without_an_answer() {
    let home = home_of_a_remote_node("prod");
    let run = odal(home.path(), &["--reconfigure"]);
    assert_ne!(run.code, 0, "{}", run.output());
    assert!(
        run.output().contains("https://node.example.com/vault"),
        "{}",
        run.output()
    );
    assert_untouched(&home, &run.output());
}

/// The variable says where this one run goes. What the set-up would write over is the
/// saved profile, so that is what it has to ask about.
#[test]
fn a_url_from_the_environment_does_not_hide_where_the_profile_points() {
    let home = home_of_a_remote_node("prod");
    let run = odal_env(
        home.path(),
        &["--reconfigure"],
        &[("ODAL_VAULT_URL", "http://localhost:8001/vault")],
    );
    assert_ne!(run.code, 0, "{}", run.output());
    assert!(
        run.output().contains("https://node.example.com/vault"),
        "{}",
        run.output()
    );
    assert_untouched(&home, &run.output());
}

#[test]
fn a_mistyped_profile_is_an_error_and_not_the_default_profile() {
    let home = home_of_a_remote_node("default");
    let run = odal(home.path(), &["--profile", "prdo", "--reconfigure"]);
    assert_ne!(run.code, 0, "{}", run.output());
    assert!(
        run.output().contains("profile 'prdo' not found"),
        "{}",
        run.output()
    );
    assert_untouched(&home, &run.output());
}

/// A name comes from a supplier's file as easily as from a person. Printed as it is, it
/// can clear the screen, or write over the line that names another passport.
#[test]
fn a_product_name_does_not_steer_the_terminal() {
    let origin = static_server(vec![(
        "/vault/api/v1/dpps?limit=100&skip=0&status=draft".to_owned(),
        r#"{"dpps":[{"id":"d1","productName":"x\u001b[2J\u001b[Hforged","status":"draft"}],"total":1}"#
            .to_owned(),
    )]);
    let home = TempDir::new().unwrap();
    let run = odal(
        home.path(),
        &["profile", "create", "stub", "--node-url", &origin],
    );
    assert_eq!(run.code, 0, "{}", run.output());
    for command in ["validate", "publish"] {
        let run = odal_env(
            home.path(),
            &["passport", command],
            &[("ODAL_API_KEY", API_KEY.as_str())],
        );
        assert!(
            run.output().contains("forged"),
            "{command}: {}",
            run.output()
        );
        assert!(
            !run.output().contains('\u{1b}'),
            "{command}: {:?}",
            run.output()
        );
    }
}
