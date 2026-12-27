#![cfg(feature = "integration-tests")]
//! Unsold-goods publications are signed or linked, versioned and immutable.

mod helpers;

use base64::Engine as _;
use dpp_types::UnsoldGoodsDisclosureStore;
use helpers::{
    PgContainer, RealSigner, TestClient, make_jwt, make_jwt_scoped, real_signer,
    seed_complete_operator, start_postgres, start_vault_with_signer_and_idempotency,
};
use serde_json::{Value, json};

const OPERATOR: &str = "00000000-0000-0000-0000-000000000077";

struct Setup {
    _pg: PgContainer,
    base: String,
    admin: String,
    write: String,
    signer: RealSigner,
}

async fn setup() -> Setup {
    let pg = start_postgres().await;
    seed_complete_operator(&pg.dal).await;
    let signer = real_signer().await;
    let base =
        start_vault_with_signer_and_idempotency(pg.dal.clone(), signer.identity.clone()).await;
    Setup {
        _pg: pg,
        base,
        admin: make_jwt(OPERATOR),
        write: make_jwt_scoped(OPERATOR, "write"),
        signer,
    }
}

fn report_body(start: &str, end: &str) -> Value {
    json!({
        "financialYear": { "start": start, "end": end },
        "entity": {
            "name": "Test Operator GmbH",
            "identifier": { "type": "euid", "value": "DE-TEST-123" },
            "scope": { "type": "standalone" }
        },
        "lineDescriptions": [{ "cnCategories": ["42"], "description": "Clothing" }],
        "measuresTaken": "Repair and resale options were prioritised.",
        "measuresPlanned": "Forecast demand more closely."
    })
}

fn discard(day: &str) -> Value {
    json!({
        "discardedOn": day,
        "cnCodes": ["420300"],
        "description": "Jackets",
        "units": { "value": 100 },
        "weight": { "grams": 100000 },
        "packagingIncluded": false,
        "treatment": "recycling",
        "receiver": { "name": "Recycler" },
        "reason": "damagedOrContaminated"
    })
}

async fn store_record(setup: &Setup, day: &str) {
    let response = TestClient::new(&setup.base, &setup.write)
        .post_json(
            "/api/v1/discard-records",
            json!({ "record": discard(day), "passportIds": [] }),
        )
        .await;
    assert_eq!(
        response.status().as_u16(),
        201,
        "{}",
        response.text().await.unwrap_or_default()
    );
}

async fn publish_bytes(setup: &Setup, body: &[u8], key: &str, token: &str) -> reqwest::Response {
    reqwest::Client::new()
        .post(format!("{}/api/v1/unsold-goods/disclosures", setup.base))
        .bearer_auth(token)
        .header("Idempotency-Key", key)
        .header(reqwest::header::CONTENT_TYPE, "application/json")
        .body(body.to_vec())
        .send()
        .await
        .expect("publish request")
}

async fn publish(setup: &Setup, body: &Value, key: &str) -> reqwest::Response {
    let bytes = serde_json::to_vec(body).expect("serialize publish body");
    publish_bytes(setup, &bytes, key, &setup.admin).await
}

async fn list(setup: &Setup, token: &str) -> reqwest::Response {
    reqwest::Client::new()
        .get(format!("{}/api/v1/unsold-goods/disclosures", setup.base))
        .bearer_auth(token)
        .send()
        .await
        .expect("list request")
}

#[tokio::test(flavor = "multi_thread")]
async fn report_publication_is_signed_versioned_and_idempotent() {
    let setup = setup().await;
    store_record(&setup, "2026-02-01").await;

    assert_eq!(list(&setup, &setup.write).await.status().as_u16(), 403);
    let mut invalid = report_body("2026-01-01", "2026-12-31");
    invalid["supersedes"] = json!("0198f000-0000-7000-8000-000000000001");
    let refused = publish(&setup, &invalid, "invalid-first").await;
    assert_eq!(refused.status().as_u16(), 422);
    let problem: Value = refused.json().await.expect("a problem document");
    assert!(
        problem["detail"]
            .as_str()
            .is_some_and(|detail| detail.contains("first publication")),
        "{problem}"
    );
    let empty_year = report_body("2025-01-01", "2025-12-31");
    assert_eq!(
        publish(&setup, &empty_year, "invalid-schema")
            .await
            .status()
            .as_u16(),
        422
    );

    let first_body = report_body("2026-01-01", "2026-12-31");
    let first_bytes = serde_json::to_vec(&first_body).expect("serialize first version");
    assert_eq!(
        publish_bytes(&setup, &first_bytes, "write-scope", &setup.write)
            .await
            .status()
            .as_u16(),
        403
    );
    let first = publish_bytes(&setup, &first_bytes, "publish-2026-v1", &setup.admin).await;
    assert_eq!(
        first.status().as_u16(),
        201,
        "{}",
        first.text().await.unwrap_or_default()
    );
    let first: Value = first.json().await.expect("first publication");
    let first_id = first["id"].as_str().expect("publication id").to_owned();
    assert_eq!(first["version"], 1);
    assert_eq!(first["form"], "report");
    assert_eq!(first["report"]["financialYear"]["start"], "2026-01-01");
    assert!(first.get("jws").is_none());

    let stored = dpp_dal::pg::PgUnsoldGoodsDisclosureRepo::new(setup._pg.dal.clone())
        .list()
        .await
        .expect("read the stored signed publication");
    let jws = stored[0].jws.as_deref().expect("stored report JWS");
    let public_key = dpp_crypto::jws::resolve_verification_key(&setup.signer.did_document, jws)
        .expect("the node DID document publishes the signing key");
    dpp_crypto::jws::verify_jws(jws, &public_key)
        .expect("the stored report verifies against the node DID document");
    let payload = jws.split('.').nth(1).expect("JWS payload segment");
    let payload = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(payload)
        .expect("base64url JWS payload");
    let payload: Value = serde_json::from_slice(&payload).expect("signed report payload");
    assert_eq!(payload, first["report"]);

    let replay = publish_bytes(&setup, &first_bytes, "publish-2026-v1", &setup.admin).await;
    assert_eq!(replay.status().as_u16(), 201);
    let replay: Value = replay.json().await.expect("replayed publication");
    assert_eq!(replay["id"], first_id);
    assert_eq!(replay["version"], 1);

    let mut conflicting_replay = first_body.clone();
    conflicting_replay["measuresTaken"] = json!("A different request.");
    assert_eq!(
        publish(&setup, &conflicting_replay, "publish-2026-v1")
            .await
            .status()
            .as_u16(),
        422
    );

    let current = list(&setup, &setup.admin).await;
    assert_eq!(current.status().as_u16(), 200);
    let current: Value = current.json().await.expect("disclosure list");
    assert_eq!(current.as_array().unwrap().len(), 1);
    assert_eq!(current[0]["changedSincePublication"], false);

    store_record(&setup, "2026-03-01").await;
    let current = list(&setup, &setup.admin).await;
    let current: Value = current.json().await.expect("changed disclosure list");
    assert_eq!(current[0]["changedSincePublication"], true);

    assert_eq!(
        publish(&setup, &first_body, "missing-supersedes")
            .await
            .status()
            .as_u16(),
        409
    );
    let mut stale = first_body.clone();
    stale["supersedes"] = json!("0198f000-0000-7000-8000-000000000099");
    assert_eq!(
        publish(&setup, &stale, "stale-supersedes")
            .await
            .status()
            .as_u16(),
        409
    );

    let mut correction = first_body.clone();
    correction["supersedes"] = json!(first_id);
    let second = publish(&setup, &correction, "publish-2026-v2").await;
    assert_eq!(
        second.status().as_u16(),
        201,
        "{}",
        second.text().await.unwrap_or_default()
    );
    let second: Value = second.json().await.expect("corrected publication");
    let second_id = second["id"].as_str().expect("second id");
    assert_ne!(second_id, first_id);
    assert_eq!(second["version"], 2);
    assert_eq!(second["supersedes"], first_id);

    let mut outdated = first_body.clone();
    outdated["supersedes"] = json!(first_id.clone());
    assert_eq!(
        publish(&setup, &outdated, "publish-stale-v1")
            .await
            .status()
            .as_u16(),
        409
    );

    let current = list(&setup, &setup.admin).await;
    let current: Value = current.json().await.expect("versioned disclosure list");
    assert_eq!(current.as_array().unwrap().len(), 2);
    assert_eq!(current[0]["id"], second_id);
    assert_eq!(current[0]["changedSincePublication"], false);
    assert!(current[1].get("changedSincePublication").is_none());
}

#[tokio::test(flavor = "multi_thread")]
async fn sustainability_links_are_one_of_the_two_strict_publication_forms() {
    let setup = setup().await;
    let link = json!({
        "financialYear": { "start": "2025-01-01", "end": "2025-12-31" },
        "sustainabilityReport": {
            "url": "https://reports.example.test/2025",
            "publishedOn": "2026-03-04"
        }
    });
    let response = publish(&setup, &link, "publish-link").await;
    assert_eq!(
        response.status().as_u16(),
        201,
        "{}",
        response.text().await.unwrap_or_default()
    );
    let publication: Value = response.json().await.expect("sustainability publication");
    assert_eq!(publication["form"], "sustainabilityReport");
    assert_eq!(
        publication["sustainabilityReport"]["publishedOn"],
        "2026-03-04"
    );
    assert!(publication.get("report").is_none());

    let mut invalid_url = link.clone();
    invalid_url["financialYear"]["start"] = json!("2024-01-01");
    invalid_url["financialYear"]["end"] = json!("2024-12-31");
    invalid_url["sustainabilityReport"]["url"] = json!("javascript:alert(1)");
    assert_eq!(
        publish(&setup, &invalid_url, "bad-url")
            .await
            .status()
            .as_u16(),
        422
    );

    let mut both = report_body("2024-01-01", "2024-12-31");
    both["sustainabilityReport"] = link["sustainabilityReport"].clone();
    assert_eq!(
        publish(&setup, &both, "both-forms").await.status().as_u16(),
        422
    );

    let neither = json!({ "financialYear": { "start": "2024-01-01", "end": "2024-12-31" } });
    assert_eq!(
        publish(&setup, &neither, "neither-form")
            .await
            .status()
            .as_u16(),
        422
    );

    let response = list(&setup, &setup.admin).await;
    assert_eq!(response.status().as_u16(), 200);
    let publications: Value = response.json().await.expect("all publication forms");
    assert_eq!(publications.as_array().unwrap().len(), 1);
    assert_eq!(publications[0]["changedSincePublication"], false);
}

/// What is refused is named. Two forms share one route, and a mistake in either has to
/// say which member it is.
#[tokio::test(flavor = "multi_thread")]
async fn a_refused_publication_says_what_to_correct() {
    let setup = setup().await;
    let report = report_body("2026-01-01", "2026-12-31");
    let link = json!({
        "financialYear": { "start": "2026-01-01", "end": "2026-12-31" },
        "sustainabilityReport": {
            "url": "https://reports.example.test/2026",
            "publishedOn": "2026-03-04"
        }
    });
    let changed = |body: &Value, place: &str, value: Value| {
        let mut body = body.clone();
        let (parent, member) = place.rsplit_once('/').expect("a pointer");
        body.pointer_mut(parent).expect("an object")[member] = value;
        body
    };

    for (body, named) in [
        (
            changed(&report, "/measureTaken", json!("x")),
            "measureTaken",
        ),
        (changed(&report, "/entity/alias", json!("x")), "alias"),
        (changed(&report, "/financialYear/ends", json!("x")), "ends"),
        (changed(&link, "/financialYear/ends", json!("x")), "ends"),
        (
            changed(&link, "/sustainabilityReport/link", json!("x")),
            "link",
        ),
        (
            changed(
                &link,
                "/sustainabilityReport/publishedOn",
                json!(chrono::Utc::now().date_naive() + chrono::Days::new(3)),
            ),
            "publishedOn",
        ),
        (
            changed(&link, "/entity", report["entity"].clone()),
            "entity",
        ),
        (
            changed(&report, "/financialYear/end", json!("2025-12-31")),
            "financialYear.end",
        ),
        (
            changed(&link, "/financialYear/end", json!("2025-12-31")),
            "financialYear.end",
        ),
        // No record in the year: core's schema asks for at least one line.
        (report.clone(), "lines"),
    ] {
        let refused = publish(&setup, &body, &uuid::Uuid::now_v7().to_string()).await;
        assert_eq!(refused.status().as_u16(), 422, "{named}: {body}");
        let problem: Value = refused.json().await.expect("a problem document");
        assert!(
            problem["detail"]
                .as_str()
                .is_some_and(|detail| detail.contains(named)),
            "`{named}` is not in {problem}"
        );
    }

    let published = list(&setup, &setup.admin).await;
    let published: Value = published.json().await.expect("the list");
    assert_eq!(published, json!([]), "a refusal publishes nothing");
}
