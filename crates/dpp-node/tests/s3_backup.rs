//! Integration test: `S3BackupAdapter` against a real S3-compatible server.
//!
//! Run: `cargo test -p dpp-node --features integration-tests`

#![cfg(feature = "integration-tests")]

mod s3_server;

use chrono::Utc;
use dpp_domain::{
    passport::{ManufacturerInfo, Passport, PassportId},
    ports::backup::BackupCopyPort,
    product_group::ProductGroup,
    status::PassportStatus,
};
use dpp_node::infra::s3_backup::{S3BackupAdapter, S3BackupConfig};
use s3_server::S3Server;

/// A server, and a bucket this test owns on it.
///
/// A bucket per test, so one shared server gives the same isolation a container
/// per test gave. `ensure_bucket` creates it, buckets are cheap, and simple
/// lowercase hex keeps the name inside S3's naming rules.
async fn start_s3() -> (S3Server, String) {
    let bucket = format!("test-backup-{}", uuid::Uuid::new_v4().simple());
    (S3Server::start().await, bucket)
}

fn build_adapter(s3: &S3Server, bucket: &str) -> S3BackupAdapter {
    S3BackupAdapter::new(S3BackupConfig {
        endpoint: Some(s3.endpoint.clone()),
        bucket: bucket.to_owned(),
        access_key_id: s3.access_key.clone(),
        secret_access_key: s3.secret_key.clone(),
        region: "us-east-1".into(),
    })
}

fn make_passport() -> Passport {
    Passport {
        id: PassportId::new(),
        batch_id: None,
        serial_number: None,
        product_name: "Test Battery".into(),
        product_group: ProductGroup::Battery,
        applicable_instruments: Vec::new(),
        granularity: None,
        manufacturer: ManufacturerInfo {
            name: "Test Co".into(),
            address: "Berlin, DE".into(),
            registered_trade_name: None,
            electronic_address: None,
            country: None,
            did_web_url: None,
        },
        materials: vec![],
        co2e_per_unit: None,
        repairability_score: None,
        compliance_result: None,
        lint_result: None,
        product_group_data: None,
        status: PassportStatus::Published,
        qr_code_url: None,
        jws_signature: Some("test.jws.sig".into()),
        public_jws_signature: None,
        disclosure_signatures: Default::default(),
        created_at: Utc::now(),
        updated_at: Utc::now(),
        published_at: Some(Utc::now()),
        placed_on_market_date: None,
        schema_version: "1.0.0".into(),
        retention_locked: true,
        version: 1,
        supersedes_id: None,
        derived_from: Vec::new(),
        component_refs: Vec::new(),
        life_status: None,
        personal_data: Default::default(),
        retention_until: None,
        product_id: None,
        commodity_code: None,
        operator_identifier: None,
        responsible_operator: None,
        facility: None,
        seal: None,
        carrier_serial: None,
    }
}

#[tokio::test]
async fn store_then_verify_integrity() {
    let (s3, bucket) = start_s3().await;
    let adapter = build_adapter(&s3, &bucket);
    adapter.ensure_bucket().await.expect("create bucket");

    let passport = make_passport();
    let receipt = adapter.store(&passport, 10).await.expect("back up");

    assert!(!receipt.content_hash.is_empty());
    assert!(receipt.backup_id.starts_with("passports/"));

    let verification = adapter
        .verify(passport.id, &receipt.content_hash)
        .await
        .expect("verify");

    assert!(verification.integrity_ok);
    assert!(verification.accessible);
}

#[tokio::test]
async fn verify_wrong_hash_returns_not_ok() {
    let (s3, bucket) = start_s3().await;
    let adapter = build_adapter(&s3, &bucket);
    adapter.ensure_bucket().await.expect("create bucket");

    let passport = make_passport();
    adapter.store(&passport, 10).await.expect("back up");

    let v = adapter
        .verify(passport.id, "deadbeefdeadbeef")
        .await
        .expect("verify");
    assert!(!v.integrity_ok);
}

#[tokio::test]
async fn retrieve_returns_original_passport() {
    let (s3, bucket) = start_s3().await;
    let adapter = build_adapter(&s3, &bucket);
    adapter.ensure_bucket().await.expect("create bucket");

    let passport = make_passport();
    adapter.store(&passport, 10).await.expect("back up");

    let retrieved = adapter
        .retrieve(passport.id)
        .await
        .expect("retrieve")
        .expect("should be Some");

    assert_eq!(retrieved.id, passport.id);
    assert_eq!(retrieved.product_name, passport.product_name);
}

#[tokio::test]
async fn retrieve_unknown_passport_returns_none() {
    let (s3, bucket) = start_s3().await;
    let adapter = build_adapter(&s3, &bucket);
    adapter.ensure_bucket().await.expect("create bucket");

    let result = adapter.retrieve(PassportId::new()).await.expect("retrieve");
    assert!(result.is_none());
}
