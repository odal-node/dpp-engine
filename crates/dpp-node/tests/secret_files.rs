//! A node given its secrets as files, seen from outside: the started binary,
//! against a real database.

#![cfg(feature = "integration-tests")]

mod node_process;

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use base64::Engine as _;
use dpp_common::secret::NAMES;
use dpp_dal::test_harness::{TestPg, empty_database, start_pg};
use dpp_node::infra::s3_snapshot::{S3SnapshotConfig, S3SnapshotStore};
use dpp_types::snapshot::SnapshotStore as _;
use node_process::{ADMIN_USER, Node, Settings, printed};
use percent_encoding::{NON_ALPHANUMERIC, utf8_percent_encode};
use reqwest::{Method, StatusCode};
use serde_json::{Value, json};
use testcontainers::{
    GenericImage, ImageExt,
    core::{WaitFor, ports::ContainerPort},
    runners::AsyncRunner,
};

/// `value` in a file of `dir` named after `setting`, ending in a line ending as
/// an editor or a secret store leaves it.
fn secret_file(dir: &Path, setting: &str, value: &str) -> String {
    let path: PathBuf = dir.join(setting.to_ascii_lowercase());
    std::fs::write(&path, format!("{value}\n")).expect("write the secret file");
    path.to_str().expect("a UTF-8 path").to_owned()
}

/// A value nothing else in a log could be.
fn unique(kind: &str) -> String {
    format!("{kind}-{}", uuid::Uuid::new_v4().simple())
}

/// Create a battery passport and publish it, and check the signature against the
/// DID document the node serves.
async fn publish_a_passport(node: &Node) {
    // Publish refuses a node whose operator is not set up.
    let (status, answer) = node
        .admin(
            Method::PATCH,
            "/vault/api/v1/operator",
            Some(json!({
                "legalName": "Secrets Ltd",
                "tradeName": "Secrets Ltd",
                "address": "Berlin, DE",
                "country": "DE",
                "contactEmail": "ops@secrets.example",
                "responsibility": { "role": "manufacturer", "basis": "marketSurveillanceArt4" }
            })),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    for (path, body) in [
        (
            "/vault/api/v1/facilities",
            json!({
                "name": "Default Plant", "identifierScheme": "gln",
                "identifierValue": "4012345000009", "country": "DE", "isDefault": true
            }),
        ),
        (
            "/vault/api/v1/operator-identifiers",
            json!({ "scheme": "lei", "value": "529900T8BM49AURSDO55", "isPrimary": true }),
        ),
    ] {
        let (status, answer) = node.admin(Method::POST, path, Some(body)).await;
        assert_eq!(status, StatusCode::CREATED, "{path}: {answer}");
    }
    let (status, created) = node
        .admin(
            Method::POST,
            "/vault/api/v1/dpp",
            Some(json!({
                "productName": "A battery signed from a file",
                "manufacturer": { "name": "Secrets Ltd", "address": "Berlin, DE" },
                "materials": [],
                "productGroupData": {
                    "productGroup": "battery",
                    "productIdentifier": { "scheme": "gs1", "gtin": "09506000134352" },
                    "batteryChemistry": "LFP",
                    "batteryType": "portable",
                    "nominalVoltageV": 48.0,
                    "nominalCapacityAh": 100.0,
                    "expectedLifetimeCycles": 3000,
                    "co2ePerUnitKg": 45.2
                }
            })),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let id = created["id"].as_str().expect("an id");
    let (status, published) = node
        .admin(
            Method::POST,
            &format!("/vault/api/v1/dpp/{id}/publish"),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{published}");

    let jws = published["jwsSignature"].as_str().expect("a signature");
    let did: Value = node
        .http
        .get(node.url("/identity/.well-known/did.json"))
        .send()
        .await
        .expect("the DID document")
        .json()
        .await
        .expect("JSON");
    let key = dpp_crypto::jws::resolve_verification_key(&did, jws)
        .unwrap_or_else(|| panic!("the DID document names no key for the signature: {did}"));
    dpp_crypto::jws::verify_jws(jws, &key).expect("the signature verifies");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_node_given_its_secrets_in_files_only_publishes_a_passport_that_verifies() {
    let pg = start_pg().await;
    let dir = tempfile::tempdir().expect("the secrets folder");
    let admin_password = unique("admin");
    let settings = Settings {
        env: vec![
            (
                "KEY_STORE_PASSPHRASE_FILE",
                secret_file(dir.path(), "KEY_STORE_PASSPHRASE", &unique("passphrase")),
            ),
            (
                "ADMIN_PASSWORD_FILE",
                secret_file(dir.path(), "ADMIN_PASSWORD", &admin_password),
            ),
            (
                "DATABASE_URL_FILE",
                secret_file(dir.path(), "DATABASE_URL", &pg.app_url),
            ),
        ],
        unset: vec!["KEY_STORE_PASSPHRASE", "ADMIN_PASSWORD", "DATABASE_URL"],
        ..Settings::default()
    };
    let mut node = Node::spawn(&pg.app_url, settings);
    node.admin_password = admin_password;
    node.wait_ready().await;

    publish_a_passport(&node).await;
}

/// A login of its own with a password that names it, so that a log can be
/// searched for it. `options` is what `CREATE ROLE` takes beside them.
async fn login(pg: &TestPg, url: &str, options: &str) -> (String, String) {
    let role = format!("odal_secret_{}", uuid::Uuid::new_v4().simple());
    let password = unique("database");
    let admin = sqlx::PgPool::connect(&pg.admin_url)
        .await
        .expect("admin connect");
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        r#"CREATE ROLE "{role}" LOGIN PASSWORD '{password}' {options}"#
    )))
    .execute(&admin)
    .await
    .expect("create the login");
    admin.close().await;
    let mut url = url::Url::parse(url).expect("a database URL");
    url.set_username(&role).expect("a user");
    url.set_password(Some(&password)).expect("a password");
    (url.to_string(), password)
}

fn assert_holds_none_of(log: &str, secrets: &[(&str, String)]) {
    for (setting, value) in secrets {
        // This message is itself a log: it holds neither the value nor its line,
        // and the name in it is the one from the list of settings.
        let listed = NAMES.iter().find(|name| *name == setting);
        let name = listed.expect("a setting that can be read from a file");
        assert!(!log.contains(value), "the value of {name} is in the log");
    }
}

#[cfg(unix)]
fn terminate(node: &mut Node) {
    let signalled = Command::new("kill")
        .args(["-TERM", &node.child.id().to_string()])
        .status()
        .expect("run kill");
    assert!(signalled.success());
    let status = ended(node);
    assert!(status.success(), "{}", node.log());
}

fn ended(node: &mut Node) -> std::process::ExitStatus {
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        if let Some(status) = node.child.try_wait().expect("poll dpp-node") {
            return status;
        }
        assert!(Instant::now() < deadline, "still running:\n{}", node.log());
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// Every level, over a start, a publish, a call to the internal route and a stop.
///
/// The registry and the seal provider are wired on a second node, which publishes
/// nothing: both would otherwise be called over the network.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread")]
async fn no_line_a_node_writes_at_trace_holds_a_secret() {
    // With characters that the address has to carry escaped.
    let nats_stem = unique("nats");
    let nats_password = format!("{nats_stem}@/%");
    let nats = GenericImage::new("nats", "2")
        .with_exposed_port(ContainerPort::Tcp(4222))
        .with_wait_for(WaitFor::message_on_stderr("Server is ready"))
        .with_cmd(["--jetstream", "--user", "odal", "--pass", &nats_password])
        .start()
        .await
        .expect("NATS container");
    let port = nats.get_host_port_ipv4(4222).await.expect("NATS port");
    let escaped = utf8_percent_encode(&nats_password, NON_ALPHANUMERIC).to_string();
    let nats_url = format!("nats://odal:{escaped}@127.0.0.1:{port}");

    let pg = start_pg().await;
    let (database_url, database_password) = login(&pg, &pg.app_url, "IN ROLE odal_app").await;
    let dir = tempfile::tempdir().expect("the secrets folder");
    let secrets = [
        ("KEY_STORE_PASSPHRASE", unique("passphrase")),
        ("ADMIN_PASSWORD", unique("admin")),
        ("DATABASE_URL", database_url),
        ("NATS_URL", nats_url),
        ("MTLS_PROXY_SHARED_SECRET", unique("proxy")),
        ("EU_REGISTRY_CLIENT_SECRET", unique("registry")),
        ("BACKUP_S3_SECRET_ACCESS_KEY", unique("backup")),
        ("SNAPSHOT_S3_SECRET_ACCESS_KEY", unique("snapshot")),
        ("SEAL_EIDEASY_HMAC_KEY", unique("seal")),
    ];
    let value = |name: &str| {
        let (_, value) = secrets.iter().find(|(n, _)| *n == name).expect("listed");
        value.clone()
    };
    let in_files: Vec<(&'static str, String)> = [
        "KEY_STORE_PASSPHRASE_FILE",
        "ADMIN_PASSWORD_FILE",
        "DATABASE_URL_FILE",
        "NATS_URL_FILE",
        "MTLS_PROXY_SHARED_SECRET_FILE",
        "EU_REGISTRY_CLIENT_SECRET_FILE",
        "BACKUP_S3_SECRET_ACCESS_KEY_FILE",
        "SNAPSHOT_S3_SECRET_ACCESS_KEY_FILE",
    ]
    .into_iter()
    .map(|setting| {
        let name = setting.strip_suffix("_FILE").expect("a file form");
        (setting, secret_file(dir.path(), name, &value(name)))
    })
    .collect();
    let unset = vec!["KEY_STORE_PASSPHRASE", "ADMIN_PASSWORD", "DATABASE_URL"];

    // What must be in no line: each value, the passwords inside the two URLs,
    // and the header the admin password travels in.
    let mut forbidden = secrets.to_vec();
    forbidden.push(("DATABASE_URL", database_password));
    forbidden.push(("NATS_URL", nats_password));
    // Whatever way a line escapes the password, this part of it stays as it is.
    forbidden.push(("NATS_URL", nats_stem.replace("nats-", "")));
    forbidden.push((
        "ADMIN_PASSWORD",
        base64::engine::general_purpose::STANDARD
            .encode(format!("{ADMIN_USER}:{}", value("ADMIN_PASSWORD"))),
    ));

    // Stores that answer nothing: each copy is signed, sent and refused here.
    let mut env = in_files.clone();
    for (name, set) in [
        ("LOG_LEVEL", "trace"),
        ("BACKUP_S3_BUCKET", "backup"),
        ("BACKUP_S3_ACCESS_KEY_ID", "backup-key-id"),
        ("BACKUP_S3_ENDPOINT", "http://127.0.0.1:1"),
        ("SNAPSHOT_S3_BUCKET", "snapshot"),
        ("SNAPSHOT_S3_ACCESS_KEY_ID", "snapshot-key-id"),
        ("SNAPSHOT_S3_ENDPOINT", "http://127.0.0.1:1"),
    ] {
        env.push((name, set.to_owned()));
    }
    let mut node = Node::spawn(
        &pg.app_url,
        Settings {
            env,
            unset: unset.clone(),
            ..Settings::default()
        },
    );
    node.admin_password = value("ADMIN_PASSWORD");
    node.wait_ready().await;
    publish_a_passport(&node).await;
    let answer = node
        .http
        .post(node.url("/vault/internal/scan-batch"))
        .header("X-Proxy-Auth", value("MTLS_PROXY_SHARED_SECRET"))
        .header("X-Client-Cert-Subject", "CN=odal-resolver")
        .header("X-Client-Cert-Issuer", "CN=Odal Internal CA")
        .json(&json!({ "scans": [], "qrRenders": [], "flushIntervalSecs": 60 }))
        .send()
        .await
        .expect("the internal route answers");
    assert_eq!(answer.status(), StatusCode::NO_CONTENT);
    // Each client that holds a secret has to have used it, or its lines were
    // never there to search. The S3 library names a key id where it takes the
    // key to sign with. The snapshot store has a test of its own: the node waits
    // half a minute before it writes the first one.
    let used = ["event published to JetStream", "backup-key-id"];
    let deadline = Instant::now() + Duration::from_secs(60);
    while !used.iter().all(|line| node.whole_log().contains(line)) {
        assert!(
            Instant::now() < deadline,
            "not all of {used:?} in:\n{}",
            node.log()
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    terminate(&mut node);
    let log = node.whole_log();
    assert!(log.contains(r#""level":"TRACE""#), "not a trace log");
    assert_holds_none_of(&log, &forbidden);
    assert!(log.contains("NATS_URL holds a login and is not tls://"));

    let other = start_pg().await;
    let mut env = in_files;
    env.retain(|(setting, _)| *setting != "DATABASE_URL_FILE");
    env.push((
        "SEAL_EIDEASY_HMAC_KEY_FILE",
        secret_file(
            dir.path(),
            "SEAL_EIDEASY_HMAC_KEY",
            &value("SEAL_EIDEASY_HMAC_KEY"),
        ),
    ));
    for (name, set) in [
        ("LOG_LEVEL", "trace"),
        ("EU_REGISTRY_CLIENT_ID", "registry-client"),
        ("SEAL_PROVIDER", "eideasy"),
        ("SEAL_EIDEASY_BASE_URL", "https://test.eideasy.com"),
        ("SEAL_EIDEASY_CLIENT_ID", "seal-client"),
        // Nothing leaves this machine, whatever the node asks for.
        ("HTTPS_PROXY", "http://127.0.0.1:1"),
    ] {
        env.push((name, set.to_owned()));
    }
    let mut node = Node::spawn(
        &other.app_url,
        Settings {
            env,
            unset: vec!["KEY_STORE_PASSPHRASE", "ADMIN_PASSWORD"],
            ..Settings::default()
        },
    );
    node.admin_password = value("ADMIN_PASSWORD");
    node.wait_ready().await;
    terminate(&mut node);
    assert_holds_none_of(&node.whole_log(), &forbidden);
}

/// All that is written to it, for a subscriber of this test's own.
#[derive(Clone, Default)]
struct Written(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);

impl std::io::Write for Written {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().expect("the log").extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[tokio::test]
async fn no_line_the_snapshot_store_writes_at_trace_holds_its_key() {
    let written = Written::default();
    let writer = written.clone();
    let _log = tracing::subscriber::set_default(
        tracing_subscriber::fmt()
            .with_max_level(tracing::Level::TRACE)
            .with_writer(move || writer.clone())
            .finish(),
    );
    let key = unique("snapshot");
    let store = S3SnapshotStore::new(S3SnapshotConfig {
        endpoint: Some("http://127.0.0.1:1".into()),
        bucket: "snapshot".into(),
        access_key_id: "snapshot-key-id".into(),
        secret_access_key: key.clone(),
        region: "us-east-1".into(),
    });
    store
        .remove("a-passport")
        .await
        .expect_err("nothing answers there");

    let log = String::from_utf8(written.0.lock().expect("the log").clone()).expect("UTF-8");
    assert!(log.contains("snapshot-key-id"), "the key was never taken");
    assert_holds_none_of(&log, &[("SNAPSHOT_S3_SECRET_ACCESS_KEY", key)]);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_migration_takes_its_login_from_a_file_and_does_not_print_it() {
    let server = start_pg().await;
    let pg = empty_database(&server).await;
    let (url, password) = login(&server, &pg.admin_url, "SUPERUSER").await;
    let dir = tempfile::tempdir().expect("the secrets folder");
    let run = Command::new(env!("CARGO_BIN_EXE_dpp-node"))
        .arg("migrate")
        .current_dir(dir.path())
        .env_clear()
        .env(
            "DATABASE_MIGRATE_URL_FILE",
            secret_file(dir.path(), "DATABASE_MIGRATE_URL", &url),
        )
        .env("LOG_LEVEL", "trace")
        .stdin(Stdio::null())
        .output()
        .expect("run dpp-node migrate");
    let written = printed(&run);
    assert!(run.status.success(), "{written}");
    assert!(written.contains("schema migrations applied"), "{written}");
    assert_holds_none_of(&written, &[("DATABASE_MIGRATE_URL", password)]);
}

/// Several of these have a placeholder to fall back to. A file that cannot be
/// used must stop the node all the same.
#[tokio::test(flavor = "multi_thread")]
async fn an_empty_secret_file_stops_the_node_and_nothing_takes_its_place() {
    let pg = start_pg().await;
    let dir = tempfile::tempdir().expect("the secrets folder");
    let empty = dir.path().join("empty");
    std::fs::write(&empty, "").expect("write the empty file");
    let empty = empty.to_str().expect("a UTF-8 path").to_owned();

    for setting in [
        "ADMIN_PASSWORD_FILE",
        "DATABASE_MIGRATE_URL_FILE",
        "NATS_URL_FILE",
        "MTLS_PROXY_SHARED_SECRET_FILE",
        "EU_REGISTRY_CLIENT_SECRET_FILE",
        "BACKUP_S3_SECRET_ACCESS_KEY_FILE",
        "SNAPSHOT_S3_SECRET_ACCESS_KEY_FILE",
        "SEAL_EIDEASY_HMAC_KEY_FILE",
    ] {
        let mut env = vec![(setting, empty.clone())];
        if setting.starts_with("SEAL_") {
            env.push(("SEAL_PROVIDER", "eideasy".to_owned()));
            env.push((
                "SEAL_EIDEASY_BASE_URL",
                "https://test.eideasy.com".to_owned(),
            ));
            env.push(("SEAL_EIDEASY_CLIENT_ID", "seal-client".to_owned()));
        }
        let mut node = Node::spawn(
            &pg.app_url,
            Settings {
                env,
                unset: vec!["ADMIN_PASSWORD"],
                ..Settings::default()
            },
        );
        let status = ended(&mut node);
        assert!(!status.success(), "{setting}: {}", node.log());
        let refusal = format!("{setting}: the file it names is empty");
        assert!(node.log().contains(&refusal), "{setting}: {}", node.log());
    }
}
