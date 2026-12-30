//! Each lifecycle command reaches the route the node serves for it.
//!
//! The failure this pins: `odal passport retire` was renamed from `archive` but
//! still POSTed to `/dpp/{id}/archive`, a route the node had stopped serving. So
//! every retire answered `404` while every gate stayed green, because nothing
//! ran the command.
//!
//! The path each command must reach is read from the API description rather
//! than written here. Written here, this suite and the CLI could agree with each
//! other while both disagreed with the node. The description is held to the
//! router separately, by the node's OpenAPI contract test.

mod helpers;
use helpers::{API_KEY, odal, odal_env, recording_server, static_server};

use std::time::Duration;
use tempfile::TempDir;

const ID: &str = "0198f000-0000-7000-8000-000000000000";

/// Point a profile at `origin` so the CLI has somewhere to send its requests.
fn configured_home(origin: &str) -> TempDir {
    let home = TempDir::new().unwrap();
    let run = odal(
        home.path(),
        &["profile", "create", "stub", "--node-url", origin],
    );
    assert_eq!(run.code, 0, "{}", run.output());
    home
}

/// The described path of the POST operation `operation_id`, for passport `ID`.
fn described_path(operation_id: &str) -> String {
    let spec: serde_json::Value =
        serde_json::from_str(include_str!("../../api/openapi.bundled.json"))
            .expect("the bundled API description is JSON");
    let paths = spec["paths"]
        .as_object()
        .expect("the description has paths");
    paths
        .iter()
        .find(|(_, item)| item["post"]["operationId"] == operation_id)
        .map(|(path, _)| path.replace("{dppId}", ID))
        .unwrap_or_else(|| panic!("no POST operation `{operation_id}` in the API description"))
}

#[test]
fn each_lifecycle_command_posts_to_the_route_the_api_description_names() {
    for (command, operation_id) in [("retire", "retireDpp"), ("suspend", "suspendDpp")] {
        let path = described_path(operation_id);
        // Answers `path` and nothing else, so a command that posts anywhere
        // else meets the same `404` the node would give it.
        let origin = static_server(vec![(path.clone(), "{}".to_owned())]);
        let home = configured_home(&origin);

        let run = odal(home.path(), &["passport", command, ID]);

        assert_eq!(
            run.code,
            0,
            "`odal passport {command}` did not reach {path}:\n{}",
            run.output()
        );
    }
}

#[test]
fn amend_sends_the_idempotency_key_to_the_described_route() {
    let path = described_path("amendDpp");
    let (origin, received) = recording_server("201 Created", r#"{"id":"successor-id"}"#);
    let home = configured_home(&origin);
    let patch_file = home.path().join("patch.json");
    std::fs::write(&patch_file, r#"{"productName":"Corrected battery"}"#).unwrap();
    let patch_file = patch_file.to_str().expect("patch file path");

    let run = odal_env(
        home.path(),
        &[
            "--idempotency-key",
            "amend-retry",
            "passport",
            "amend",
            ID,
            "--patch",
            patch_file,
        ],
        &[("ODAL_API_KEY", API_KEY.as_str())],
    );
    let sent = received
        .recv_timeout(Duration::from_secs(5))
        .unwrap_or_else(|_| panic!("the node was never asked: {}", run.output()));

    assert_eq!(run.code, 0, "{}", run.output());
    assert_eq!(sent.method, "POST");
    assert_eq!(sent.path, path);
    assert_eq!(sent.idempotency_key.as_deref(), Some("amend-retry"));
}

/// `odal registry handle` posts to the route the description names, with the
/// handle in the body the route reads, and says what the node answered.
#[test]
fn the_registry_handle_command_posts_to_the_route_the_api_description_names() {
    let path = described_path("recordDppRegistryHandle");
    assert!(
        path.ends_with("/registry/handle"),
        "the described route moved: {path}"
    );
    let origin = static_server(vec![(
        path.clone(),
        format!(
            r#"{{"passportId":"{ID}","correlationId":"CORR-1","recorded":true,"registry":{{"outcome":"processing"}},"note":"the handle is recorded and nothing else"}}"#
        ),
    )]);
    let home = configured_home(&origin);

    let run = odal(home.path(), &["registry", "handle", ID, "CORR-1"]);

    assert_eq!(
        run.code,
        0,
        "`odal registry handle` did not reach {path}:\n{}",
        run.output()
    );
    let output = run.output();
    assert!(output.contains("CORR-1"), "{output}");
    assert!(output.contains("not finished checking"), "{output}");
}

/// `odal registry abandon` posts to the route the description names, with the
/// reason in the body the route reads, and says what the node answered.
#[test]
fn the_registry_abandon_command_posts_to_the_route_the_api_description_names() {
    let path = described_path("abandonDppRegistration");
    assert!(
        path.ends_with("/registry/abandon"),
        "the described route moved: {path}"
    );
    let origin = static_server(vec![(
        path.clone(),
        format!(
            r#"{{"passportId":"{ID}","alreadyAbandoned":false,"note":"the registration is abandoned and the node will no longer try it"}}"#
        ),
    )]);
    let home = configured_home(&origin);

    let run = odal(
        home.path(),
        &[
            "registry",
            "abandon",
            ID,
            "--reason",
            "withdrawn before it was registered",
        ],
    );

    assert_eq!(
        run.code,
        0,
        "`odal registry abandon` did not reach {path}:\n{}",
        run.output()
    );
    let output = run.output();
    assert!(output.contains("Abandoned the registration"), "{output}");
    assert!(output.contains("holds nothing"), "{output}");
}
