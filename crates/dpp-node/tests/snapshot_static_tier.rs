//! Integration test: `S3SnapshotStore` against a real S3-compatible server.
//!
//! Run: `cargo test -p dpp-node --features integration-tests`
//!
//! # What this covers that nothing else did
//!
//! `snapshot_outbox.rs` drives the drain against an in-memory store and leaves
//! "does S3 work" to a real-server suite — but until this file, the only one
//! covered `S3BackupAdapter`. The snapshot store's S3 path had no test against
//! a real object store at all, so nothing checked the property the continuity
//! tier rests on: that an **unauthenticated** reader who fetches the stored object
//! over plain HTTP gets bytes whose signed freshness bound still verifies.
//!
//! That reader is the whole point of the tier. It is what `odal snapshot
//! verify` is, and it holds no credential — the node it would have got one
//! from is the thing that is down.
//!
//! # Scope
//!
//! The document here is built in-test rather than through
//! `render_public_snapshot`, which would drag the whole `PassportService`
//! harness into this binary for no gain. That the producer's output is the
//! shape `verify_snapshot_bound` reads is pinned where the producer lives, in
//! `dpp-vault`'s `continuity_snapshot` suite. What is pinned here is the round
//! trip through storage.

#![cfg(feature = "integration-tests")]

mod s3_server;

use chrono::{Duration, SubsecRound as _, Utc};
use dpp_dal::test_harness::temp_keystore_passphrase;
use dpp_node::infra::s3_snapshot::{S3SnapshotConfig, S3SnapshotStore};
use dpp_types::snapshot::{SnapshotMeta, SnapshotStore, snapshot_html_key, snapshot_json_key};
use s3_server::S3Server;

/// A server, and the name of a bucket this test owns on it.
async fn start_s3() -> (S3Server, String) {
    let bucket = format!("test-snapshot-{}", uuid::Uuid::new_v4().simple());
    (S3Server::start().await, bucket)
}

fn config(s3: &S3Server, bucket: &str) -> S3SnapshotConfig {
    S3SnapshotConfig {
        endpoint: Some(s3.endpoint.clone()),
        bucket: bucket.to_owned(),
        access_key_id: s3.access_key.clone(),
        secret_access_key: s3.secret_key.clone(),
        region: "us-east-1".into(),
    }
}

/// Create the bucket and make it world-readable.
///
/// `S3SnapshotStore` has no `ensure_bucket` — the production bucket is created
/// by infrastructure, public by policy, because the tier's readers are
/// anonymous. The test has to reproduce both halves or it would be checking a
/// private bucket and proving nothing about the reader that matters.
async fn ensure_public_bucket(s3: &S3Server, bucket: &str) {
    let client = s3.client();
    create_bucket(&client, bucket).await;
    allow_anonymous_reads(&client, bucket).await;
}

async fn create_bucket(client: &aws_sdk_s3::Client, bucket: &str) {
    client
        .create_bucket()
        .bucket(bucket)
        .send()
        .await
        .expect("create bucket");
}

/// The production bucket's policy: anyone may `GetObject`, nothing else.
async fn allow_anonymous_reads(client: &aws_sdk_s3::Client, bucket: &str) {
    let policy = format!(
        r#"{{"Version":"2012-10-17","Statement":[{{"Effect":"Allow",
            "Principal":{{"AWS":["*"]}},"Action":["s3:GetObject"],
            "Resource":["arn:aws:s3:::{bucket}/*"]}}]}}"#
    );
    client
        .put_bucket_policy()
        .bucket(bucket)
        .policy(policy)
        .send()
        .await
        .expect("make the bucket publicly readable");
}

/// A signed snapshot document and the key that checks it, in the shape
/// `render_public_snapshot` writes: dates in, sign, then attach the proof.
fn signed_snapshot(
    as_of: chrono::DateTime<Utc>,
    valid_until: chrono::DateTime<Utc>,
) -> (
    tempfile::TempDir,
    serde_json::Value,
    dpp_crypto::jws::PublicKey,
) {
    let (dir, passphrase) = temp_keystore_passphrase();
    let store =
        dpp_crypto::keystore::KeyStore::create(dir.path().join("keystore.json"), &passphrase)
            .expect("open keystore");
    store.generate_key("root").expect("generate key");

    let rfc3339 = |t: chrono::DateTime<Utc>| t.to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
    let mut document = serde_json::json!({
        "id": "0198f000-0000-7000-8000-000000000000",
        "productGroup": "battery",
        "asOf": rfc3339(as_of),
        "validUntil": rfc3339(valid_until),
    });
    // The node signs under the absolute DID URL of the key's verification method.
    let thumbprint = store
        .public_key("root")
        .expect("key present")
        .thumbprint_uri()
        .expect("thumbprint");
    let kid = format!(
        "{}#{thumbprint}",
        dpp_vc::did_for("snapshot-test.example.com")
    );
    let proof = dpp_crypto::jws::sign(&store, "root", &document, &kid).expect("sign snapshot");
    document["snapshotJwsSignature"] = serde_json::Value::String(proof.clone());

    let did = dpp_vc::build_did_document(&store, "snapshot-test.example.com", "root")
        .expect("build did document");
    let key = dpp_crypto::jws::resolve_verification_key(&did, &proof)
        .expect("did document carries the signing key");

    (dir, document, key)
}

/// The whole chain an operator's no-node check walks: the real adapter writes
/// to a real bucket, an anonymous HTTP GET reads it back, and the bound still
/// verifies.
#[tokio::test]
async fn a_stored_snapshot_verifies_when_fetched_anonymously() {
    let (s3, bucket) = start_s3().await;
    ensure_public_bucket(&s3, &bucket).await;
    let store = S3SnapshotStore::new(config(&s3, &bucket));

    let as_of = Utc::now().trunc_subsecs(0);
    let valid_until = as_of + Duration::days(7);
    let (_dir, document, key) = signed_snapshot(as_of, valid_until);
    let dpp_id = "0198f000-0000-7000-8000-000000000000";

    store
        .put_public_json(
            dpp_id,
            &serde_json::to_vec(&document).expect("serialise"),
            SnapshotMeta {
                as_of,
                valid_until,
                max_age: std::time::Duration::from_secs(86_400),
            },
        )
        .await
        .expect("store the snapshot");

    // No credential, no SDK — exactly what a holder with no node has.
    let url = format!("{}/{}/{}", s3.endpoint, bucket, snapshot_json_key(dpp_id));
    let response = reqwest::get(&url).await.expect("fetch the stored snapshot");
    assert!(
        response.status().is_success(),
        "an anonymous reader must be able to fetch the object: HTTP {}",
        response.status()
    );

    let headers = response.headers().clone();
    let fetched: serde_json::Value = response.json().await.expect("the object is JSON");

    let bound = dpp_vc::verify_snapshot_bound(&fetched, &key, as_of + Duration::days(1));
    assert!(
        matches!(bound, dpp_vc::SnapshotBound::Current { .. }),
        "a stored snapshot fetched anonymously must still verify, got {bound:?}"
    );

    // The `x-amz-meta-*` pair exists so a reader walking the bucket can see the
    // dates without parsing the body. Nothing signs it, so the only property
    // worth asserting is that it agrees with the claim that *is* signed — a
    // mirror that disagreed would read as tampering to whoever compared them.
    let meta_valid_until = headers
        .get("x-amz-meta-odal-valid-until")
        .and_then(|v| v.to_str().ok())
        .expect("the stored object carries its validUntil in metadata");
    assert_eq!(
        meta_valid_until,
        fetched["validUntil"].as_str().expect("signed validUntil"),
        "the object metadata and the signed claim must name the same instant"
    );
}

/// An anonymous read is refused until the bucket policy allows it.
///
/// Every other test here reads anonymously *after* `ensure_public_bucket`, so a
/// server that let anyone read any bucket would pass them all while proving
/// nothing about the policy the production bucket depends on. This pins the
/// difference on whichever server the suite runs against — a guard against the
/// test double, not the adapter, and it matters because that double has already
/// had to be replaced once.
#[tokio::test]
async fn an_anonymous_read_is_refused_until_the_bucket_policy_allows_it() {
    let (s3, bucket) = start_s3().await;
    let client = s3.client();
    create_bucket(&client, &bucket).await;
    let store = S3SnapshotStore::new(config(&s3, &bucket));

    let as_of = Utc::now().trunc_subsecs(0);
    let valid_until = as_of + Duration::days(7);
    let (_dir, document, _key) = signed_snapshot(as_of, valid_until);
    let dpp_id = "0198f000-0000-7000-8000-000000000002";
    store
        .put_public_json(
            dpp_id,
            &serde_json::to_vec(&document).expect("serialise"),
            SnapshotMeta {
                as_of,
                valid_until,
                max_age: std::time::Duration::from_secs(86_400),
            },
        )
        .await
        .expect("store the snapshot");

    let url = format!("{}/{}/{}", s3.endpoint, bucket, snapshot_json_key(dpp_id));
    let before = reqwest::get(&url).await.expect("fetch").status();
    assert_eq!(
        before,
        reqwest::StatusCode::FORBIDDEN,
        "with no policy the object must not be anonymously readable, or every \
         anonymous read in this suite passes for the server's reasons, not the policy's"
    );

    allow_anonymous_reads(&client, &bucket).await;
    let after = reqwest::get(&url).await.expect("fetch").status();
    assert!(
        after.is_success(),
        "the policy must be what grants the read: HTTP {after}"
    );
}

/// A copy served off the bucket with its proof removed is `Absent`, and
/// `Absent` off the static tier means the bound was stripped.
///
/// 🚨 The failure this tier is exposed to: the dates survive the edit, so
/// anything that read them without checking the proof would report a stale
/// copy as fresh.
#[tokio::test]
async fn a_stored_snapshot_stripped_of_its_proof_is_absent() {
    let (s3, bucket) = start_s3().await;
    ensure_public_bucket(&s3, &bucket).await;
    let store = S3SnapshotStore::new(config(&s3, &bucket));

    let as_of = Utc::now().trunc_subsecs(0);
    let valid_until = as_of + Duration::days(7);
    let (_dir, mut document, key) = signed_snapshot(as_of, valid_until);
    document
        .as_object_mut()
        .expect("object")
        .remove("snapshotJwsSignature");
    let dpp_id = "0198f000-0000-7000-8000-000000000001";

    store
        .put_public_json(
            dpp_id,
            &serde_json::to_vec(&document).expect("serialise"),
            SnapshotMeta {
                as_of,
                valid_until,
                max_age: std::time::Duration::from_secs(86_400),
            },
        )
        .await
        .expect("store the snapshot");

    let url = format!("{}/{}/{}", s3.endpoint, bucket, snapshot_json_key(dpp_id));
    let fetched: serde_json::Value = reqwest::get(&url)
        .await
        .expect("fetch")
        .json()
        .await
        .expect("the object is JSON");

    let bound = dpp_vc::verify_snapshot_bound(&fetched, &key, as_of);

    assert_eq!(
        bound,
        dpp_vc::SnapshotBound::Absent,
        "a stripped proof is Absent, never Current — the dates are still there \
         and nothing vouches for them"
    );
    // The metadata still claims a live window. That is exactly why the
    // signature, not the header, is what a reader must go by.
    assert!(
        fetched["validUntil"].is_string(),
        "the dates survive the edit, which is the point"
    );
}

/// `remove` retires both representations, and a second `remove` is not an
/// error.
///
/// This is the only `delete_object` call in the node, and until this test no
/// suite sent it to a real server — nor `put_public_html`, the page `remove`
/// deletes first. A withdrawn passport depends on it: the static tier must stop
/// serving the copy when the node retires it, or the continuity tier goes on
/// answering for a record that no longer stands.
///
/// Absence is read with the server's credentials, not anonymously: the public
/// policy grants `GetObject` alone, and without `ListBucket` a store may answer
/// `403` rather than `404` for a missing key, which would read the same as a
/// policy failure.
#[tokio::test]
async fn a_removed_snapshot_is_gone_from_the_bucket_and_removing_again_is_fine() {
    let (s3, bucket) = start_s3().await;
    ensure_public_bucket(&s3, &bucket).await;
    let client = s3.client();
    let store = S3SnapshotStore::new(config(&s3, &bucket));

    let as_of = Utc::now().trunc_subsecs(0);
    let valid_until = as_of + Duration::days(7);
    let (_dir, document, _key) = signed_snapshot(as_of, valid_until);
    let dpp_id = "0198f000-0000-7000-8000-000000000003";
    let meta = SnapshotMeta {
        as_of,
        valid_until,
        max_age: std::time::Duration::from_secs(86_400),
    };
    store
        .put_public_json(
            dpp_id,
            &serde_json::to_vec(&document).expect("serialise"),
            meta,
        )
        .await
        .expect("store the JSON snapshot");
    store
        .put_public_html(dpp_id, b"<!doctype html><title>snapshot</title>", meta)
        .await
        .expect("store the HTML snapshot");

    let exists = |key: String| {
        let client = client.clone();
        let bucket = bucket.clone();
        async move {
            match client.head_object().bucket(bucket).key(&key).send().await {
                Ok(_) => true,
                Err(e) if e.as_service_error().is_some_and(|se| se.is_not_found()) => false,
                Err(e) => panic!("HEAD {key} failed for a reason other than absence: {e:?}"),
            }
        }
    };

    assert!(
        exists(snapshot_json_key(dpp_id)).await,
        "the JSON was stored"
    );
    assert!(
        exists(snapshot_html_key(dpp_id)).await,
        "the HTML was stored"
    );

    store.remove(dpp_id).await.expect("remove the snapshot");
    assert!(
        !exists(snapshot_json_key(dpp_id)).await,
        "the signed JSON must be gone after remove"
    );
    assert!(
        !exists(snapshot_html_key(dpp_id)).await,
        "the HTML page must be gone after remove"
    );

    store.remove(dpp_id).await.expect(
        "removing a snapshot that is already gone must succeed — the trait promises idempotence",
    );
}
