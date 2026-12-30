//! The CLI sends delivery figures with evidence, and shows core lint counts.

mod helpers;

use helpers::{API_KEY, home_with_node, odal_env, recording_server, recording_server_bytes};
use std::time::Duration;

const ATTACHMENT: &str = r#"{"discardRecordId":"0198f000-0000-7000-8000-000000000001","kind":"deliveryDocumentation","sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","sizeBytes":13,"figure":{"units":12,"grams":8600}}"#;

const RECORDS: &str = r#"[
  {"id":"0198f000-0000-7000-8000-000000000001","record":{"discardedOn":"2026-08-01","treatment":"recycling","weight":{"grams":8600}},"lint":[{"code":"one"},{"code":"two"}]},
  {"id":"0198f000-0000-7000-8000-000000000002","record":{"discardedOn":"2026-08-02","treatment":"reuse","weight":{"grams":12}},"lint":[]}
]"#;

const DRAFT: &str = r#"{
  "report":{"financialYear":{"start":"2026-01-01","end":"2026-12-31"},"lines":[{"cnCategories":["42"],"description":"Clothing","units":100,"weightKg":100}]},
  "excluded":[{"id":"0198f000-0000-7000-8000-000000000003","why":"missingCnCode"}],
  "lint":[{"code":"report.notice","message":"Review the draft."}],
  "schemaErrors":[],
  "undocumentedDerogations":[{"line":{"cnCategories":["42"],"description":"Clothing"},"records":[{"id":"0198f000-0000-7000-8000-000000000001","missing":[{"anyOf":["qualityAssessmentEvidence"],"basis":"damagedOrContaminated"}]}]}],
  "deliveryComparison":{"documents":1,"withoutFigure":0,"units":{"disclosed":100,"documented":95,"documents":1,"difference":5,"share":0.05,"isWithinTolerance":true},"weight":null,"conflictingDocuments":[]},
  "exempt":false,
  "disclosureDueBy":"2027-04-30"
}"#;

const PUBLISHED_REPORT: &str = r#"{"id":"0198f000-0000-7000-8000-000000000011","financialYear":{"start":"2026-01-01","end":"2026-12-31"},"version":1,"supersedes":null,"publishedOn":"2027-01-02","form":"report","report":{"financialYear":{"start":"2026-01-01","end":"2026-12-31"},"lines":[]}}"#;

const PUBLISHED_LINK: &str = r#"{"id":"0198f000-0000-7000-8000-000000000012","financialYear":{"start":"2025-01-01","end":"2025-12-31"},"version":1,"supersedes":null,"publishedOn":"2026-03-04","form":"sustainabilityReport","sustainabilityReport":{"url":"https://reports.example.test/2025","publishedOn":"2026-03-04"}}"#;

const PUBLICATIONS: &str = r#"[
  {"id":"0198f000-0000-7000-8000-000000000011","financialYear":{"start":"2026-01-01","end":"2026-12-31"},"version":1,"supersedes":null,"publishedOn":"2027-01-02","form":"report","report":{"lines":[]},"changedSincePublication":true},
  {"id":"0198f000-0000-7000-8000-000000000012","financialYear":{"start":"2025-01-01","end":"2025-12-31"},"version":1,"supersedes":null,"publishedOn":"2026-03-04","form":"sustainabilityReport","sustainabilityReport":{"url":"https://reports.example.test/2025","publishedOn":"2026-03-04"},"changedSincePublication":false}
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
        &[("ODAL_API_KEY", API_KEY.as_str())],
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
    let run = odal_env(home.path(), &args, &[("ODAL_API_KEY", API_KEY.as_str())]);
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
        &[("ODAL_API_KEY", API_KEY.as_str())],
    );
    assert_eq!(json_run.code, 0, "{}", json_run.output());
    let json: serde_json::Value = serde_json::from_str(&json_run.stdout).expect("raw list JSON");
    assert_eq!(json[0]["lint"].as_array().expect("the findings").len(), 2);
}

#[test]
fn export_saves_binary_zip_bytes_unchanged() {
    let zip_bytes = b"PK\x03\x04\x00\xff\x80archive bytes".to_vec();
    let (origin, received) = recording_server_bytes("200 OK", "application/zip", zip_bytes.clone());
    let home = home_with_node(&origin);
    let output = home.path().join("discard-records.zip");
    let run = odal_env(
        home.path(),
        &[
            "unsold-goods",
            "export",
            "--from",
            "2026-01-01",
            "--to",
            "2026-12-31",
            "--out",
            output.to_str().expect("a UTF-8 test path"),
        ],
        &[("ODAL_API_KEY", API_KEY.as_str())],
    );

    assert_eq!(run.code, 0, "{}", run.output());
    assert!(run.stdout.contains("Exported discard records"));
    assert_eq!(std::fs::read(&output).expect("exported ZIP"), zip_bytes);
    let request = received
        .recv_timeout(Duration::from_secs(5))
        .expect("the CLI requested the archive");
    assert_eq!(request.method, "GET");
    assert_eq!(
        request.path,
        "/vault/api/v1/discard-records/export?from=2026-01-01&to=2026-12-31"
    );
    assert_eq!(
        request.authorization.as_deref(),
        Some(format!("Bearer {}", *API_KEY).as_str())
    );
}

#[test]
fn export_does_not_create_the_output_file_when_the_node_refuses_the_range() {
    let (origin, _received) = recording_server(
        "422 Unprocessable Entity",
        r#"{"type":"https://problems.odal-node.io/validation","title":"Validation failed","status":422,"detail":"`from` must be on or before `to`."}"#,
    );
    let home = home_with_node(&origin);
    let output = home.path().join("discard-records.zip");
    let run = odal_env(
        home.path(),
        &[
            "unsold-goods",
            "export",
            "--from",
            "2026-12-31",
            "--to",
            "2026-01-01",
            "--out",
            output.to_str().expect("a UTF-8 test path"),
        ],
        &[("ODAL_API_KEY", API_KEY.as_str())],
    );

    assert_ne!(run.code, 0);
    assert!(
        run.stderr.contains("`from` must be on or before `to`."),
        "{}",
        run.output()
    );
    assert!(!output.exists());
}

#[test]
fn erasable_lists_candidates_as_json() {
    let response = r#"[{"sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","basis":"uncited","citedBy":[]}]"#;
    let (origin, received) = recording_server("200 OK", response);
    let home = home_with_node(&origin);
    let run = odal_env(
        home.path(),
        &["unsold-goods", "erasable"],
        &[("ODAL_API_KEY", API_KEY.as_str())],
    );

    assert_eq!(run.code, 0, "{}", run.output());
    assert!(run.stdout.contains("uncited"));
    let request = received
        .recv_timeout(Duration::from_secs(5))
        .expect("the CLI requested the candidate list");
    assert_eq!(request.method, "GET");
    assert_eq!(request.path, "/vault/api/v1/evidence-files/erasable");
}

#[test]
fn erase_refuses_without_yes_before_making_a_request() {
    let (origin, received) = recording_server("200 OK", "[]");
    let home = home_with_node(&origin);
    let run = odal_env(
        home.path(),
        &["unsold-goods", "erase", "aa"],
        &[("ODAL_API_KEY", API_KEY.as_str())],
    );

    assert_ne!(run.code, 0);
    assert!(run.stderr.contains("without --yes"), "{}", run.output());
    assert!(
        received.try_recv().is_err(),
        "refusal must not call the node"
    );
}

#[test]
fn erase_names_the_files_and_says_what_became_of_each() {
    let (origin, received) = recording_server(
        "200 OK",
        r#"{"erased":[{"sha256":"aa","basis":"uncited","citedBy":[],"erasedAt":"2026-12-01T00:00:00Z"}],"kept":["bb"]}"#,
    );
    let home = home_with_node(&origin);
    let run = odal_env(
        home.path(),
        &["unsold-goods", "erase", "aa", "bb", "--yes"],
        &[("ODAL_API_KEY", API_KEY.as_str())],
    );

    assert_eq!(run.code, 0, "{}", run.output());
    let request = received
        .recv_timeout(Duration::from_secs(5))
        .expect("the CLI sent the explicit erase request");
    assert_eq!(request.method, "POST");
    assert_eq!(request.path, "/vault/api/v1/evidence-files/erasable/erase");
    let body: serde_json::Value = serde_json::from_slice(&request.body).expect("JSON request");
    assert_eq!(body, serde_json::json!({ "sha256": ["aa", "bb"] }));
    assert!(run.stdout.contains("Erased aa"), "{}", run.output());
    assert!(run.stdout.contains("Kept bb"), "{}", run.output());
}

#[test]
fn disclosure_draft_sends_the_year_and_prints_core_results() {
    let (origin, received) = recording_server("200 OK", DRAFT);
    let home = home_with_node(&origin);
    let path = home.path().join("disclosure.json");
    std::fs::write(
        &path,
        r#"{"entity":{"name":"Test"},"lineDescriptions":[{"cnCategories":["42"],"description":"Clothing"}],"measuresTaken":"Repair","measuresPlanned":"Plan"}"#,
    )
    .expect("write the draft input");
    let run = odal_env(
        home.path(),
        &[
            "unsold-goods",
            "disclosure",
            "draft",
            "--financial-year-start",
            "2026-01-01",
            "--financial-year-end",
            "2026-12-31",
            "--input",
            path.to_str().expect("a UTF-8 test path"),
        ],
        &[("ODAL_API_KEY", API_KEY.as_str())],
    );

    assert_eq!(run.code, 0, "{}", run.output());
    for section in [
        "Lines:",
        "Excluded records:",
        "missingCnCode",
        "Lint:",
        "Review the draft.",
        "Undocumented derogations:",
        "Delivery comparison:",
        "Schema errors:",
    ] {
        assert!(
            run.stdout.contains(section),
            "missing {section}: {}",
            run.stdout
        );
    }
    let request = received
        .recv_timeout(Duration::from_secs(5))
        .expect("the CLI requested the draft");
    assert_eq!(request.method, "POST");
    assert_eq!(request.path, "/vault/api/v1/unsold-goods/disclosures/draft");
    let body: serde_json::Value = serde_json::from_slice(&request.body).expect("JSON request");
    assert_eq!(body["financialYear"]["start"], "2026-01-01");
    assert_eq!(body["financialYear"]["end"], "2026-12-31");
    assert_eq!(body["entity"]["name"], "Test");
}

#[test]
fn disclosure_draft_json_prints_the_response_body() {
    let (origin, received) = recording_server("200 OK", DRAFT);
    let home = home_with_node(&origin);
    let path = home.path().join("disclosure.json");
    std::fs::write(
        &path,
        r#"{"entity":{"name":"Test"},"lineDescriptions":[],"measuresTaken":"","measuresPlanned":""}"#,
    )
    .expect("write the draft input");
    let run = odal_env(
        home.path(),
        &[
            "unsold-goods",
            "disclosure",
            "draft",
            "--financial-year-start",
            "2026-01-01",
            "--financial-year-end",
            "2026-12-31",
            "--input",
            path.to_str().expect("a UTF-8 test path"),
            "--json",
        ],
        &[("ODAL_API_KEY", API_KEY.as_str())],
    );

    assert_eq!(run.code, 0, "{}", run.output());
    let answer: serde_json::Value = serde_json::from_str(&run.stdout).expect("full draft JSON");
    assert_eq!(answer["report"]["lines"].as_array().unwrap().len(), 1);
    assert_eq!(
        answer["deliveryComparison"]["units"]["isWithinTolerance"],
        true
    );
    received
        .recv_timeout(Duration::from_secs(5))
        .expect("the CLI requested the JSON draft");
}

#[test]
fn disclosure_publish_sends_the_report_and_global_idempotency_key() {
    let (origin, received) = recording_server("201 Created", PUBLISHED_REPORT);
    let home = home_with_node(&origin);
    let path = home.path().join("disclosure.json");
    std::fs::write(
        &path,
        r#"{"entity":{"name":"Test"},"lineDescriptions":[],"measuresTaken":"Repair","measuresPlanned":"Plan"}"#,
    )
    .expect("write the report input");
    let run = odal_env(
        home.path(),
        &[
            "unsold-goods",
            "disclosure",
            "publish",
            "--financial-year-start",
            "2026-01-01",
            "--financial-year-end",
            "2026-12-31",
            "--input",
            path.to_str().expect("a UTF-8 test path"),
            "--supersedes",
            "0198f000-0000-7000-8000-000000000010",
            "--idempotency-key",
            "publish-2026-v2",
        ],
        &[("ODAL_API_KEY", API_KEY.as_str())],
    );

    assert_eq!(run.code, 0, "{}", run.output());
    assert!(
        run.stdout.contains(
            "Published version 1 (report) for 2026-01-01 to 2026-12-31 as \
             0198f000-0000-7000-8000-000000000011."
        ),
        "{}",
        run.stdout
    );
    let request = received
        .recv_timeout(Duration::from_secs(5))
        .expect("the CLI sent its publication");
    assert_eq!(request.method, "POST");
    assert_eq!(request.path, "/vault/api/v1/unsold-goods/disclosures");
    assert_eq!(request.idempotency_key.as_deref(), Some("publish-2026-v2"));
    let body: serde_json::Value = serde_json::from_slice(&request.body).expect("JSON body");
    assert_eq!(body["financialYear"]["start"], "2026-01-01");
    assert_eq!(body["supersedes"], "0198f000-0000-7000-8000-000000000010");
    assert_eq!(body["entity"]["name"], "Test");
}

#[test]
fn disclosure_publish_accepts_a_sustainability_report_link() {
    let (origin, received) = recording_server("201 Created", PUBLISHED_LINK);
    let home = home_with_node(&origin);
    let run = odal_env(
        home.path(),
        &[
            "unsold-goods",
            "disclosure",
            "publish",
            "--financial-year-start",
            "2025-01-01",
            "--financial-year-end",
            "2025-12-31",
            "--sustainability-report-url",
            "https://reports.example.test/2025",
            "--published-on",
            "2026-03-04",
        ],
        &[("ODAL_API_KEY", API_KEY.as_str())],
    );

    assert_eq!(run.code, 0, "{}", run.output());
    let request = received
        .recv_timeout(Duration::from_secs(5))
        .expect("the CLI sent the link publication");
    let body: serde_json::Value = serde_json::from_slice(&request.body).expect("JSON body");
    assert_eq!(
        body["sustainabilityReport"]["url"],
        "https://reports.example.test/2025"
    );
    assert_eq!(body["sustainabilityReport"]["publishedOn"], "2026-03-04");
}

#[test]
fn disclosure_list_renders_versions_and_json_keeps_the_body() {
    let (origin, received) = recording_server("200 OK", PUBLICATIONS);
    let home = home_with_node(&origin);
    let run = odal_env(
        home.path(),
        &["unsold-goods", "disclosure", "list"],
        &[("ODAL_API_KEY", API_KEY.as_str())],
    );
    assert_eq!(run.code, 0, "{}", run.output());
    assert!(run.stdout.contains("FINANCIAL YEAR"));
    assert!(run.stdout.contains("sustainabilityReport"));
    assert!(run.stdout.contains("yes"));
    let request = received
        .recv_timeout(Duration::from_secs(5))
        .expect("the CLI listed disclosures");
    assert_eq!(request.method, "GET");
    assert_eq!(request.path, "/vault/api/v1/unsold-goods/disclosures");
    assert!(request.idempotency_key.is_none());

    let json_run = odal_env(
        home.path(),
        &["unsold-goods", "disclosure", "list", "--json"],
        &[("ODAL_API_KEY", API_KEY.as_str())],
    );
    assert_eq!(json_run.code, 0, "{}", json_run.output());
    let json: serde_json::Value = serde_json::from_str(&json_run.stdout).expect("raw list JSON");
    assert_eq!(json.as_array().unwrap().len(), 2);
    received
        .recv_timeout(Duration::from_secs(5))
        .expect("the CLI requested JSON disclosures");
}
