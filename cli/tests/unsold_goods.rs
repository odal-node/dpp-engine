//! The CLI sends delivery figures with evidence, and shows core lint counts.

mod helpers;

use helpers::{home_with_node, odal_env, recording_server};
use std::time::Duration;

const ATTACHMENT: &str = r#"{"discardRecordId":"0198f000-0000-7000-8000-000000000001","kind":"deliveryDocumentation","sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","sizeBytes":13,"figure":{"units":12,"grams":8600}}"#;

const RECORDS: &str = r#"[
  {"id":"0198f000-0000-7000-8000-000000000001","record":{"discardedOn":"2026-08-01","treatment":"recycling","weight":{"grams":8600}},"lint":[{"code":"one"},{"code":"two"}]},
  {"id":"0198f000-0000-7000-8000-000000000002","record":{"discardedOn":"2026-08-02","treatment":"reuse","weight":{"grams":12}},"lint":[]}
]"#;

#[test]
fn attach_sends_delivery_figure_multipart_fields() {
    let (origin, received) = recording_server("201 Created", ATTACHMENT);
    let home = home_with_node(&origin);
    let path = home.path().join("delivery-note.pdf");
    std::fs::write(&path, b"delivery note").expect("write the document");
    let run = odal_env(
        home.path(),
        &[
            "unsold-goods",
            "attach",
            "0198f000-0000-7000-8000-000000000001",
            "--kind",
            "deliveryDocumentation",
            "--file",
            path.to_str().expect("a UTF-8 test path"),
            "--units",
            "12",
            "--grams",
            "8600",
        ],
        &[("ODAL_API_KEY", "odal_sk_test")],
    );

    assert_eq!(run.code, 0, "{}", run.output());
    let figure = run
        .stdout
        .lines()
        .find_map(|line| line.strip_prefix("Delivery figure: "))
        .expect("the CLI prints the figure it received");
    let figure: serde_json::Value = serde_json::from_str(figure).expect("a JSON figure");
    assert_eq!(figure["units"], 12);
    assert_eq!(figure["grams"], 8600);
    let request = received
        .recv_timeout(Duration::from_secs(5))
        .expect("the CLI sent its attachment");
    assert_eq!(request.method, "POST");
    assert_eq!(
        request.path,
        "/vault/api/v1/discard-records/0198f000-0000-7000-8000-000000000001/evidence"
    );
    let body = String::from_utf8_lossy(&request.body);
    for (field, value) in [
        ("kind", "deliveryDocumentation"),
        ("units", "12"),
        ("grams", "8600"),
    ] {
        // The value is the whole of its own field: up to the boundary that ends it.
        let part = format!("name=\"{field}\"\r\n\r\n{value}\r\n--");
        assert!(body.contains(&part), "`{field}` is not {value}: {body}");
    }
}

#[test]
fn list_shows_lint_counts_and_json_keeps_the_findings() {
    let (origin, received) = recording_server("200 OK", RECORDS);
    let home = home_with_node(&origin);
    let args = [
        "unsold-goods",
        "list",
        "--start",
        "2026-01-01",
        "--end",
        "2026-12-31",
    ];
    let run = odal_env(home.path(), &args, &[("ODAL_API_KEY", "odal_sk_test")]);
    assert_eq!(run.code, 0, "{}", run.output());
    assert!(run.stdout.contains("LINT"));
    assert!(run.stdout.lines().any(|line| {
        line == format!(
            "{:<36}  {:<10}  {:<18}  {:>10}  {:>8}",
            "0198f000-0000-7000-8000-000000000001", "2026-08-01", "recycling", "8600", "2"
        )
    }));
    assert!(run.stdout.lines().any(|line| {
        line == format!(
            "{:<36}  {:<10}  {:<18}  {:>10}  {:>8}",
            "0198f000-0000-7000-8000-000000000002", "2026-08-02", "reuse", "12", "0"
        )
    }));
    received
        .recv_timeout(Duration::from_secs(5))
        .expect("the CLI requested the list");

    let json_run = odal_env(
        home.path(),
        &[
            "unsold-goods",
            "list",
            "--start",
            "2026-01-01",
            "--end",
            "2026-12-31",
            "--json",
        ],
        &[("ODAL_API_KEY", "odal_sk_test")],
    );
    assert_eq!(json_run.code, 0, "{}", json_run.output());
    let json: serde_json::Value = serde_json::from_str(&json_run.stdout).expect("raw list JSON");
    assert_eq!(json[0]["lint"].as_array().expect("the findings").len(), 2);
}
