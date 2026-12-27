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

use testcontainers::{
    GenericImage, ImageExt,
    core::{Host, ports::ContainerPort},
    runners::AsyncRunner,
};

use chrono::{Duration, SubsecRound as _, Utc};
use dpp_dal::test_harness::temp_keystore_passphrase;
use dpp_node::infra::s3_snapshot::{S3SnapshotConfig, S3SnapshotStore};
use dpp_types::snapshot::{SnapshotMeta, SnapshotStore, snapshot_html_key, snapshot_json_key};

/// The S3 server build this file tests against.
///
/// 🚨 RustFS, not MinIO — neither `docker.io/minio/minio` nor
/// `quay.io/minio/minio` can be pulled any more; `s3_backup.rs` says how that
/// was established. Pinned to the same pair `s3_backup.rs` and the CI workflow
/// use; the three must move together.
const S3_IMAGE: (&str, &str) = ("rustfs/rustfs", "1.0.0");

/// Point this at a running S3 server and the suite uses it instead of starting a
/// container. Same arrangement `s3_backup.rs` uses, for the same reason:
/// nextest gives each test its own process, so an in-process shared container
/// is one container per test again.
const SHARED_ENDPOINT_ENV: &str = "ODAL_TEST_S3_ENDPOINT";

/// The shared server's key pair — same variables `s3_backup.rs` reads.
const SHARED_ACCESS_KEY_ENV: &str = "ODAL_TEST_S3_ACCESS_KEY";
const SHARED_SECRET_KEY_ENV: &str = "ODAL_TEST_S3_SECRET_KEY";

struct S3Server {
    _container: Option<testcontainers::ContainerAsync<GenericImage>>,
    endpoint: String,
    bucket: String,
    access_key: String,
    secret_key: String,
}

fn shared_key(name: &str) -> String {
    std::env::var(name)
        .ok()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| panic!("{SHARED_ENDPOINT_ENV} is set, so {name} must be too"))
}

async fn start_s3() -> S3Server {
    let bucket = format!("test-snapshot-{}", uuid::Uuid::new_v4().simple());

    if let Some(endpoint) = std::env::var(SHARED_ENDPOINT_ENV)
        .ok()
        .filter(|s| !s.is_empty())
    {
        return S3Server {
            _container: None,
            endpoint,
            bucket,
            access_key: shared_key(SHARED_ACCESS_KEY_ENV),
            secret_key: shared_key(SHARED_SECRET_KEY_ENV),
        };
    }

    // A fresh pair per container, so no reusable credential is written down.
    let access_key = uuid::Uuid::new_v4().simple().to_string();
    let secret_key = uuid::Uuid::new_v4().simple().to_string();

    let image = GenericImage::new(S3_IMAGE.0, S3_IMAGE.1)
        .with_exposed_port(ContainerPort::Tcp(9000))
        .with_env_var("RUSTFS_ACCESS_KEY", access_key.clone())
        .with_env_var("RUSTFS_SECRET_KEY", secret_key.clone())
        // No update check reaches the network; `s3_backup.rs` says why this
        // is a host pin and not an environment variable.
        .with_host(
            "version.rustfs.com",
            Host::Addr(std::net::Ipv4Addr::LOCALHOST.into()),
        );

    let container = image.start().await.expect("start the S3 server container");
    let port = container
        .get_host_port_ipv4(9000)
        .await
        .expect("S3 server mapped port");
    let endpoint = format!("http://127.0.0.1:{port}");
    wait_until_ready(&endpoint).await;

    S3Server {
        _container: Some(container),
        endpoint,
        bucket,
        access_key,
        secret_key,
    }
}

/// Poll the server's readiness route for at most 30 seconds, each probe under
/// its own timeout. `s3_backup.rs` says why readiness and why the per-probe
/// bound.
async fn wait_until_ready(endpoint: &str) {
    let url = format!("{endpoint}/health/ready");
    let probe = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(2))
        .build()
        .expect("probe client");
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(30);
    while tokio::time::Instant::now() < deadline {
        if let Ok(r) = probe.get(&url).send().await
            && r.status().is_success()
        {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    }
    panic!("the S3 server at {endpoint} was not ready within 30s");
}

fn config(s3: &S3Server) -> S3SnapshotConfig {
    S3SnapshotConfig {
        endpoint: Some(s3.endpoint.clone()),
        bucket: s3.bucket.clone(),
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
async fn ensure_public_bucket(s3: &S3Server) {
    let client = admin_client(s3);
    create_bucket(&client, s3).await;
    allow_anonymous_reads(&client, s3).await;
}

/// An SDK client holding the server's credentials.
fn admin_client(s3: &S3Server) -> aws_sdk_s3::Client {
    let credentials = aws_sdk_s3::config::Credentials::new(
        s3.access_key.clone(),
        s3.secret_key.clone(),
        None,
        None,
        "static",
    );
    let conf = aws_sdk_s3::config::Builder::new()
        .credentials_provider(credentials)
        .region(aws_sdk_s3::config::Region::new("us-east-1"))
        .behavior_version(aws_sdk_s3::config::BehaviorVersion::latest())
        .endpoint_url(s3.endpoint.clone())
        .force_path_style(true)
        .build();
    aws_sdk_s3::Client::from_conf(conf)
}

async fn create_bucket(client: &aws_sdk_s3::Client, s3: &S3Server) {
    client
        .create_bucket()
        .bucket(&s3.bucket)
        .send()
        .await
        .expect("create bucket");
}

/// The production bucket's policy: anyone may `GetObject`, nothing else.
async fn allow_anonymous_reads(client: &aws_sdk_s3::Client, s3: &S3Server) {
    let policy = format!(
        r#"{{"Version":"2012-10-17","Statement":[{{"Effect":"Allow",
            "Principal":{{"AWS":["*"]}},"Action":["s3:GetObject"],
            "Resource":["arn:aws:s3:::{}/*"]}}]}}"#,
        s3.bucket
    );
    client
        .put_bucket_policy()
        .bucket(&s3.bucket)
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
    let s3 = start_s3().await;
    ensure_public_bucket(&s3).await;
    let store = S3SnapshotStore::new(config(&s3));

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
    let url = format!(
        "{}/{}/{}",
        s3.endpoint,
        s3.bucket,
        snapshot_json_key(dpp_id)
    );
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
    let s3 = start_s3().await;
    let client = admin_client(&s3);
    create_bucket(&client, &s3).await;
    let store = S3SnapshotStore::new(config(&s3));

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

    let url = format!(
        "{}/{}/{}",
        s3.endpoint,
        s3.bucket,
        snapshot_json_key(dpp_id)
    );
    let before = reqwest::get(&url).await.expect("fetch").status();
    assert_eq!(
        before,
        reqwest::StatusCode::FORBIDDEN,
        "with no policy the object must not be anonymously readable, or every \
         anonymous read in this suite passes for the server's reasons, not the policy's"
    );

    allow_anonymous_reads(&client, &s3).await;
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
    let s3 = start_s3().await;
    ensure_public_bucket(&s3).await;
    let store = S3SnapshotStore::new(config(&s3));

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

    let url = format!(
        "{}/{}/{}",
        s3.endpoint,
        s3.bucket,
        snapshot_json_key(dpp_id)
    );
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
    let s3 = start_s3().await;
    ensure_public_bucket(&s3).await;
    let client = admin_client(&s3);
    let store = S3SnapshotStore::new(config(&s3));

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
        let bucket = s3.bucket.clone();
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
