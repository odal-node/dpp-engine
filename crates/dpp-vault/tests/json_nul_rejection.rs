#![cfg(feature = "integration-tests")]

mod helpers;

use helpers::{TestClient, make_jwt, start_postgres, start_vault};

#[tokio::test(flavor = "multi_thread")]
async fn reported_json_routes_reject_nul_before_their_handlers_run() {
    let pg = start_postgres().await;
    let base = start_vault(pg.dal.clone()).await;
    let client = TestClient::new(&base, make_jwt("00000000-0000-0000-0000-000000000001"));

    let cases = [
        (
            "/api/v1/facilities",
            serde_json::json!({
                "name": "k\0k",
                "identifierScheme": "gln",
                "identifierValue": "4012345000009",
                "country": "DE",
                "isDefault": true
            }),
        ),
        (
            "/api/v1/api-keys",
            serde_json::json!({"name": "k\0k", "scope": "read"}),
        ),
        (
            "/api/v1/operator-identifiers",
            serde_json::json!({
                "scheme": "k\0k",
                "value": "DE123456789",
                "isPrimary": true
            }),
        ),
        (
            "/api/v1/discard-records",
            serde_json::json!({
                "record": {
                    "discardedOn": "2026-08-01",
                    "cnCodes": ["420300"],
                    "description": "k\0k",
                    "units": {"value": 1240},
                    "weight": {"grams": 860500},
                    "packagingIncluded": false,
                    "treatment": "recycling",
                    "receiver": {"name": "Nord Recycling GmbH"}
                }
            }),
        ),
    ];

    for (path, body) in cases {
        let response = client.post_json(path, body).await;
        let status = response.status();
        let content_type = response
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .unwrap_or_default()
            .to_owned();
        let response_body = response.text().await.expect("read response body");

        assert_eq!(
            status,
            reqwest::StatusCode::BAD_REQUEST,
            "{path}: {response_body}"
        );
        assert!(
            content_type.starts_with("application/problem+json"),
            "{path}: unexpected content type {content_type}"
        );
        assert!(
            response_body.contains("NUL characters"),
            "{path}: unexpected response body {response_body}"
        );
    }
}
