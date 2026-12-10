#![cfg(feature = "integration-tests")]
//! Evidence erasure is explicit, retention-bound and leaves its citations intact.

mod helpers;

use std::io::Read as _;

use chrono::{Duration, Months, NaiveDate, Utc};
use dpp_dal::pg::{PgDiscardRecordRepo, PgEvidenceFileRepo, PgUnsoldGoodsDisclosureRepo};
use dpp_domain::unsold_goods::EnterpriseSize;
use dpp_types::{EvidenceErasureBasis, EvidenceStore};
use helpers::{
    PgContainer, TestClient, make_jwt, make_jwt_scoped, real_signer, seed_complete_operator,
    start_postgres, start_vault_with_signer_and_idempotency,
};
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use zip::ZipArchive;

const OPERATOR: &str = "00000000-0000-0000-0000-000000000077";

struct Setup {
    _pg: PgContainer,
    base: String,
    admin: String,
    write: String,
    _signer: helpers::RealSigner,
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
        _signer: signer,
    }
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

async fn store_record(setup: &Setup, day: &str) -> String {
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
    response
        .json::<Value>()
        .await
        .expect("stored record")
        .get("id")
        .and_then(Value::as_str)
        .expect("record id")
        .to_owned()
}

async fn attach_file(setup: &Setup, record_id: &str, bytes: &[u8]) -> reqwest::Response {
    let form = reqwest::multipart::Form::new()
        .text("kind", "deliveryDocumentation")
        .text("units", "100")
        .text("grams", "100000")
        .part(
            "file",
            reqwest::multipart::Part::bytes(bytes.to_vec()).file_name("delivery-note.pdf"),
        );
    reqwest::Client::new()
        .post(format!(
            "{}/api/v1/discard-records/{record_id}/evidence",
            setup.base
        ))
        .bearer_auth(&setup.write)
        .multipart(form)
        .send()
        .await
        .expect("attach evidence")
}

async fn publish_report(setup: &Setup, year: i32, key: &str) {
    let body = json!({
        "financialYear": {
            "start": format!("{year}-01-01"),
            "end": format!("{year}-12-31")
        },
        "entity": {
            "name": "Test Operator GmbH",
            "identifier": { "type": "euid", "value": "DE-TEST-123" },
            "scope": { "type": "standalone" }
        },
        "lineDescriptions": [{ "cnCategories": ["42"], "description": "Clothing" }],
        "measuresTaken": "Repair and resale options were prioritised.",
        "measuresPlanned": "Forecast demand more closely."
    });
    let response = reqwest::Client::new()
        .post(format!("{}/api/v1/unsold-goods/disclosures", setup.base))
        .bearer_auth(&setup.admin)
        .header("Idempotency-Key", key)
        .json(&body)
        .send()
        .await
        .expect("publish report");
    assert_eq!(
        response.status().as_u16(),
        201,
        "{}",
        response.text().await.unwrap_or_default()
    );
}

/// A day past the five years that run from a disclosure made today. A report is
/// dated by the node's clock when it is published, so a fixed date here would stop
/// being past them once the calendar caught up with it.
fn past_five_years_from_today() -> NaiveDate {
    Utc::now()
        .date_naive()
        .checked_add_months(Months::new(61))
        .expect("a date on the calendar")
}

/// Publish the 2016 year as a link to a sustainability report made on
/// `published_on`, correcting `supersedes` when it is given. The publication's id.
async fn publish_2016_in_a_sustainability_report(
    setup: &Setup,
    published_on: &str,
    supersedes: Option<&str>,
    key: &str,
) -> String {
    let mut body = json!({
        "financialYear": { "start": "2016-01-01", "end": "2016-12-31" },
        "sustainabilityReport": {
            "url": "https://reports.example.test/2016",
            "publishedOn": published_on
        }
    });
    if let Some(id) = supersedes {
        body["supersedes"] = json!(id);
    }
    let response = reqwest::Client::new()
        .post(format!("{}/api/v1/unsold-goods/disclosures", setup.base))
        .bearer_auth(&setup.admin)
        .header("Idempotency-Key", key)
        .json(&body)
        .send()
        .await
        .expect("publish a sustainability report link");
    assert_eq!(
        response.status().as_u16(),
        201,
        "{}",
        response.text().await.unwrap_or_default()
    );
    let publication: Value = response.json().await.expect("publication");
    publication["id"]
        .as_str()
        .expect("publication id")
        .to_owned()
}

async fn find_erasable(
    setup: &Setup,
    today: NaiveDate,
) -> Vec<dpp_vault::handlers::evidence_files::ErasableFile> {
    let dal = setup._pg.dal.clone();
    dpp_vault::handlers::evidence_files::find_erasable_files(
        &PgEvidenceFileRepo::new(dal.clone()),
        &PgDiscardRecordRepo::new(dal.clone()),
        &PgUnsoldGoodsDisclosureRepo::new(dal),
        EnterpriseSize::Large,
        today,
    )
    .await
    .expect("compute eligibility for the supplied test date")
}

#[tokio::test(flavor = "multi_thread")]
async fn published_expired_evidence_is_erased_and_export_keeps_only_its_erasure_record() {
    let setup = setup().await;
    let record_id = store_record(&setup, "2016-02-01").await;
    let bytes = b"evidence whose legal retention has passed";
    let attached = attach_file(&setup, &record_id, bytes).await;
    assert_eq!(attached.status().as_u16(), 201);
    publish_report(&setup, 2016, "erasure-published-year").await;

    let today = past_five_years_from_today();
    let candidates = find_erasable(&setup, today).await;
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].basis, EvidenceErasureBasis::KeepUntilPassed);
    assert_eq!(candidates[0].citations.len(), 1);
    let sha256 = hex::encode(Sha256::digest(bytes));
    assert_eq!(candidates[0].sha256, sha256);

    let evidence = PgEvidenceFileRepo::new(setup._pg.dal.clone());
    let erasure = evidence
        .erase(
            &candidates[0].sha256,
            candidates[0].basis,
            &candidates[0].citations,
        )
        .await
        .expect("erase bytes and append ledger")
        .expect("bytes were erased");
    assert_eq!(erasure.basis, EvidenceErasureBasis::KeepUntilPassed);
    assert!(evidence.get(&sha256).await.expect("read bytes").is_none());
    assert!(
        evidence
            .erasure(&sha256)
            .await
            .expect("read erasure")
            .is_some()
    );
    assert!(evidence.put(&sha256, bytes).await.is_err());

    let export = reqwest::Client::new()
        .get(format!(
            "{}/api/v1/discard-records/export?from=2016-01-01&to=2016-12-31",
            setup.base
        ))
        .bearer_auth(&setup.admin)
        .send()
        .await
        .expect("export retained citation");
    assert_eq!(export.status().as_u16(), 200);
    let mut archive = ZipArchive::new(std::io::Cursor::new(
        export.bytes().await.expect("ZIP response bytes"),
    ))
    .expect("valid ZIP archive");
    assert_eq!(archive.len(), 1, "only the manifest remains");
    let mut manifest_bytes = Vec::new();
    archive
        .by_name("manifest.json")
        .expect("manifest entry")
        .read_to_end(&mut manifest_bytes)
        .expect("read manifest");
    let manifest: Value = serde_json::from_slice(&manifest_bytes).expect("manifest JSON");
    let citation = &manifest["records"][0]["evidence"][0];
    assert_eq!(citation["sha256"], sha256);
    assert!(citation["erasedOn"].is_string());
    assert!(archive.by_name(&format!("files/{sha256}")).is_err());

    let reattach = attach_file(&setup, &record_id, bytes).await;
    assert_eq!(reattach.status().as_u16(), 409);
    let problem: Value = reattach.json().await.expect("erased-file conflict");
    assert!(
        problem["detail"]
            .as_str()
            .unwrap_or_default()
            .starts_with("this document was erased on ")
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn live_and_unpublished_citations_block_erasure_but_uncited_files_have_a_seven_day_grace() {
    let setup = setup().await;
    let expired_record = store_record(&setup, "2016-02-01").await;
    let live_record = store_record(&setup, "2026-02-01").await;
    let shared_bytes = b"file cited by both expired and pending years";
    assert_eq!(
        attach_file(&setup, &expired_record, shared_bytes)
            .await
            .status()
            .as_u16(),
        201
    );
    assert_eq!(
        attach_file(&setup, &live_record, shared_bytes)
            .await
            .status()
            .as_u16(),
        201
    );
    publish_report(&setup, 2016, "erasure-only-expired-year").await;
    let today = past_five_years_from_today();
    let candidates = find_erasable(&setup, today).await;
    assert!(
        candidates.is_empty(),
        "the pending 2026 citation keeps the shared file even though its 2016 citation expired"
    );

    let forbidden = reqwest::Client::new()
        .get(format!("{}/api/v1/evidence-files/erasable", setup.base))
        .bearer_auth(&setup.write)
        .send()
        .await
        .expect("non-admin list request");
    assert_eq!(forbidden.status().as_u16(), 403);

    let list = reqwest::Client::new()
        .get(format!("{}/api/v1/evidence-files/erasable", setup.base))
        .bearer_auth(&setup.admin)
        .send()
        .await
        .expect("admin list request");
    assert_eq!(list.status().as_u16(), 200);
    let listed: Value = list.json().await.expect("eligibility list");
    assert!(listed.as_array().unwrap().is_empty());
}

/// Retention runs five years from the year's latest publication: a correction
/// made later keeps the documents longer, and the first publication's five years
/// passing is not enough.
#[tokio::test(flavor = "multi_thread")]
async fn the_latest_publication_of_the_year_decides_how_long_documents_are_kept() {
    let setup = setup().await;
    let record_id = store_record(&setup, "2016-02-01").await;
    let attached = attach_file(
        &setup,
        &record_id,
        b"evidence held from the latest disclosure",
    )
    .await;
    assert_eq!(attached.status().as_u16(), 201);
    let first =
        publish_2016_in_a_sustainability_report(&setup, "2017-03-01", None, "keep-first").await;
    publish_2016_in_a_sustainability_report(&setup, "2020-03-01", Some(&first), "keep-correction")
        .await;

    // On this day five years after the discard (2021-02-01) and after the first
    // publication (2022-03-01) have passed; five years after the correction
    // (2025-03-01) have not.
    let inside = find_erasable(&setup, NaiveDate::from_ymd_opt(2023, 1, 1).unwrap()).await;
    assert!(
        inside.is_empty(),
        "the correction's five years still hold the document: {inside:?}"
    );

    let after = find_erasable(&setup, NaiveDate::from_ymd_opt(2025, 3, 2).unwrap()).await;
    assert_eq!(
        after.len(),
        1,
        "erasable the day after the correction's five years"
    );
    assert_eq!(after[0].basis, EvidenceErasureBasis::KeepUntilPassed);
}

#[tokio::test(flavor = "multi_thread")]
async fn uncited_files_need_more_than_seven_days_and_erasure_is_idempotent() {
    let setup = setup().await;
    let old_bytes = b"uncited file older than eight days";
    let recent_bytes = b"uncited file only six days old";
    let old_sha = hex::encode(Sha256::digest(old_bytes));
    let recent_sha = hex::encode(Sha256::digest(recent_bytes));
    let now = Utc::now();
    for (sha256, bytes, age_days) in [
        (&old_sha, old_bytes.as_slice(), 8_i64),
        (&recent_sha, recent_bytes.as_slice(), 6_i64),
    ] {
        sqlx::query("INSERT INTO odal.evidence_file (sha256, created_at) VALUES ($1, $2)")
            .bind(sha256)
            .bind(now - Duration::days(age_days))
            .execute(setup._pg.dal.pool())
            .await
            .expect("seed a file hash with the chosen age");
        sqlx::query("INSERT INTO odal.evidence_file_content (sha256, content) VALUES ($1, $2)")
            .bind(sha256)
            .bind(bytes)
            .execute(setup._pg.dal.pool())
            .await
            .expect("seed uncited bytes");
    }

    let erased = reqwest::Client::new()
        .get(format!("{}/api/v1/evidence-files/erasable", setup.base))
        .bearer_auth(&setup.admin)
        .send()
        .await
        .expect("admin list request");
    assert_eq!(erased.status().as_u16(), 200);
    let listed: Value = erased.json().await.expect("eligibility list");
    assert!(
        listed
            .as_array()
            .unwrap()
            .iter()
            .any(|file| file["sha256"] == old_sha)
    );
    assert!(
        !listed
            .as_array()
            .unwrap()
            .iter()
            .any(|file| file["sha256"] == recent_sha)
    );

    let erased = reqwest::Client::new()
        .post(format!(
            "{}/api/v1/evidence-files/erasable/erase",
            setup.base
        ))
        .bearer_auth(&setup.admin)
        .send()
        .await
        .expect("explicit admin erase");
    assert_eq!(erased.status().as_u16(), 200);
    let erased: Value = erased.json().await.expect("erased list");
    assert_eq!(erased.as_array().unwrap().len(), 1);
    assert_eq!(erased[0]["sha256"], old_sha);
    assert_eq!(erased[0]["basis"], "uncited");
    let evidence = PgEvidenceFileRepo::new(setup._pg.dal.clone());
    assert!(
        evidence
            .get(&old_sha)
            .await
            .expect("read erased bytes")
            .is_none()
    );
    assert!(
        evidence
            .erasure(&old_sha)
            .await
            .expect("read erasure")
            .is_some()
    );

    let repeated = reqwest::Client::new()
        .post(format!(
            "{}/api/v1/evidence-files/erasable/erase",
            setup.base
        ))
        .bearer_auth(&setup.admin)
        .send()
        .await
        .expect("repeat erase");
    assert_eq!(repeated.status().as_u16(), 200);
    assert_eq!(
        repeated.json::<Value>().await.expect("empty result"),
        json!([])
    );
}
