#![cfg(feature = "integration-tests")]
//! The authority export is one range-bounded ZIP with a hash-addressed file set.

mod helpers;

use std::io::Read as _;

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

async fn attach_file(setup: &Setup, record_id: &str, bytes: &[u8]) {
    let form = reqwest::multipart::Form::new()
        .text("kind", "deliveryDocumentation")
        .text("units", "100")
        .text("grams", "100000")
        .part(
            "file",
            reqwest::multipart::Part::bytes(bytes.to_vec()).file_name("delivery-note.pdf"),
        );
    let response = reqwest::Client::new()
        .post(format!(
            "{}/api/v1/discard-records/{record_id}/evidence",
            setup.base
        ))
        .bearer_auth(&setup.write)
        .multipart(form)
        .send()
        .await
        .expect("attach evidence");
    assert_eq!(
        response.status().as_u16(),
        201,
        "{}",
        response.text().await.unwrap_or_default()
    );
}

async fn export(setup: &Setup, from: &str, to: &str, token: &str) -> reqwest::Response {
    reqwest::Client::new()
        .get(format!(
            "{}/api/v1/discard-records/export?from={from}&to={to}",
            setup.base
        ))
        .bearer_auth(token)
        .send()
        .await
        .expect("export request")
}

#[tokio::test(flavor = "multi_thread")]
async fn export_is_a_period_bounded_zip_with_one_entry_per_distinct_file() {
    let setup = setup().await;
    let first_id = store_record(&setup, "2026-01-01").await;
    let second_id = store_record(&setup, "2026-12-31").await;
    let outside_id = store_record(&setup, "2027-01-01").await;
    let shared_file = b"shared delivery note\0with binary bytes";
    let outside_file = b"outside the requested period";
    attach_file(&setup, &first_id, shared_file).await;
    attach_file(&setup, &second_id, shared_file).await;
    attach_file(&setup, &outside_id, outside_file).await;

    let response = export(&setup, "2026-01-01", "2026-12-31", &setup.admin).await;
    assert_eq!(response.status().as_u16(), 200);
    assert_eq!(
        response.headers()[reqwest::header::CONTENT_TYPE],
        "application/zip"
    );
    assert_eq!(
        response.headers()[reqwest::header::CONTENT_DISPOSITION],
        "attachment; filename=\"discard-records-2026-01-01-2026-12-31.zip\""
    );
    let bytes = response.bytes().await.expect("ZIP bytes");
    let mut archive = ZipArchive::new(std::io::Cursor::new(bytes)).expect("open ZIP archive");
    assert_eq!(archive.len(), 2, "manifest and one shared file entry");
    assert_eq!(
        archive
            .file_names()
            .filter_map(Result::ok)
            .filter(|name| name.starts_with("files/"))
            .count(),
        1
    );

    let mut manifest_bytes = Vec::new();
    archive
        .by_name("manifest.json")
        .expect("manifest entry")
        .read_to_end(&mut manifest_bytes)
        .expect("read manifest");
    let manifest: Value = serde_json::from_slice(&manifest_bytes).expect("manifest JSON");
    assert_eq!(manifest["from"], "2026-01-01");
    assert_eq!(manifest["to"], "2026-12-31");
    assert!(manifest["generatedAt"].is_string());
    let records = manifest["records"].as_array().expect("record list");
    assert_eq!(records.len(), 2);
    assert_eq!(records[0]["id"], first_id);
    assert_eq!(records[1]["id"], second_id);
    assert_eq!(records[0]["schemaVersion"], "1.0.0");
    assert_eq!(records[0]["record"]["discardedOn"], "2026-01-01");
    assert_eq!(records[0]["passportIds"], json!([]));

    let sha256 = hex::encode(Sha256::digest(shared_file));
    let citation = &records[0]["evidence"][0];
    assert_eq!(citation["sha256"], sha256);
    assert_eq!(citation["kind"], "deliveryDocumentation");
    assert!(citation["attachedAt"].is_string());
    assert_eq!(citation["figure"]["units"], 100);
    assert_eq!(citation["figure"]["grams"], 100000);

    let mut file_bytes = Vec::new();
    archive
        .by_name(&format!("files/{sha256}"))
        .expect("the shared file entry")
        .read_to_end(&mut file_bytes)
        .expect("read file");
    assert_eq!(file_bytes, shared_file);
    assert!(!records.iter().any(|record| record["id"] == outside_id));
}

#[tokio::test(flavor = "multi_thread")]
async fn export_requires_admin_and_rejects_reversed_ranges() {
    let setup = setup().await;

    let forbidden = export(&setup, "2026-01-01", "2026-12-31", &setup.write).await;
    assert_eq!(forbidden.status().as_u16(), 403);

    let reversed = export(&setup, "2026-12-31", "2026-01-01", &setup.admin).await;
    assert_eq!(reversed.status().as_u16(), 422);
    let problem: Value = reversed.json().await.expect("validation problem");
    assert_eq!(problem["detail"], "`from` must be on or before `to`.");
}

#[tokio::test(flavor = "multi_thread")]
async fn export_requires_both_dates_to_be_valid() {
    let setup = setup().await;
    let response = reqwest::Client::new()
        .get(format!(
            "{}/api/v1/discard-records/export?from=not-a-date&to=2026-12-31",
            setup.base
        ))
        .bearer_auth(&setup.admin)
        .send()
        .await
        .expect("export request");
    assert_eq!(response.status().as_u16(), 400);
}

/// A document larger than everything that may wait for the reader arrives whole.
#[tokio::test(flavor = "multi_thread")]
async fn a_large_document_arrives_as_it_was_attached() {
    let setup = setup().await;
    let id = store_record(&setup, "2026-06-01").await;
    // Hashes, so that compression does not make it small again.
    let document: Vec<u8> = (0_u32..160_000)
        .flat_map(|n| Sha256::digest(n.to_le_bytes()))
        .collect();
    attach_file(&setup, &id, &document).await;

    let response = export(&setup, "2026-06-01", "2026-06-01", &setup.admin).await;
    assert_eq!(response.status().as_u16(), 200);
    let bytes = response.bytes().await.expect("the whole archive");
    let mut archive = ZipArchive::new(std::io::Cursor::new(bytes)).expect("open ZIP archive");
    let name = format!("files/{}", hex::encode(Sha256::digest(&document)));
    let mut held = Vec::new();
    archive
        .by_name(&name)
        .expect("the document")
        .read_to_end(&mut held)
        .expect("read it");
    assert!(
        held == document,
        "{} of {} bytes",
        held.len(),
        document.len()
    );
}
