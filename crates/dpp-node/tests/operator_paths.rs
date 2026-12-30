//! The paths an operator takes that no other suite walks: installing a fresh node
//! and onboarding it with `odal`, upgrading a node that already holds passports to
//! this build, watching it, and stopping it.
//!
//! # Why the real binaries
//!
//! Every other suite here builds the router with injected state, and none of
//! these paths survives that. An upgrade is the boot sequence running migrations over a
//! database an older build wrote, then this build reading and writing what it
//! finds. Onboarding is the `odal` binary talking to a running node with the
//! credentials a deployment gives it. Stopping is a signal, which only a process
//! can be sent. So each starts the `dpp-node` binary this package builds, with
//! nothing but the variables a deployment sets, from an empty directory so no
//! `.env` leaks in.
//!
//! The first two used to be release checklist items done by hand, and the last
//! time they were done the upgrade found a defect: 0.15.0 refused every status change on a
//! passport published under 0.14.0, a 500 at the route. It had been on `main`
//! since the dpp-core repin two and a half weeks earlier. A check somebody has to
//! remember is skipped in exactly the release where it matters.
//!
//! # Upgrade fixtures
//!
//! `tests/fixtures/upgrade/v<X.Y.Z>/` holds a database a real X.Y.Z node wrote
//! (`dump.sql`) and what it served publicly (`public.json`), captured by
//! `scripts/capture-upgrade-fixture.sh` when X.Y.Z was tagged.
//! `upgrade_fixture_coverage.rs` fails a release pull request whose predecessor
//! has none.
//!
//! A fixture captured since 0.16.0 also holds the key store that node signed with
//! (`keystore.enc`) and its passphrase (`keystore.passphrase`). The upgraded node
//! opens a copy of that store, and the test checks that the signatures the release
//! stored still verify against the DID document the upgraded node serves. An
//! earlier fixture has no store and is upgraded with a fresh one, with its old key
//! given up as lost.
//!
//! Each fixture has a test of its own, `v<X>_<Y>_<Z>_upgrades_to_this_build`, so
//! each upgrade is held to the slow-test budget alone and a failure names the
//! release. One test over every fixture grew by a node boot per release and went
//! over the budget at the second. `upgrade_fixture_coverage.rs` fails when a
//! fixture has no test here.

#![cfg(feature = "integration-tests")]

#[path = "../../dpp-common/tests/log_process/mod.rs"]
mod log_process;
mod node_process;
mod odal_cli;

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

use dpp_dal::test_harness::{empty_database, start_pg, start_pg_raw};
use dpp_integrator::{
    domain::import_report::{ImportMode, ImportReport},
    infra::job_store::{ImportJob, JobStatus, JobStore},
};
use dpp_node::infra::pg_job_store::PgJobStore;
use dpp_types::webhook::{CreateWebhookRequest, WebhookSubscriptionStore};
use node_process::{ADMIN_USER, FixtureIdentity, Node, Settings, migrate, printed};
use odal_cli::{Odal, bootstrap_args};
use reqwest::{Method, StatusCode};
use serde_json::{Value, json};

fn manifest_dir() -> &'static Path {
    Path::new(env!("CARGO_MANIFEST_DIR"))
}

// ── Migrating before the node ───────────────────────────────────────────────

/// The node cannot repair a schema, so it says what is missing and ends, where it
/// would otherwise fail at whichever query first met the difference. Once the
/// command has run the same node starts, and a second run changes nothing.
#[tokio::test(flavor = "multi_thread")]
async fn a_node_refuses_an_unmigrated_database_and_starts_once_it_is_migrated() {
    let server = start_pg().await;
    let pg = empty_database(&server).await;

    let mut node = Node::spawn(&pg.app_url, Settings::default());
    let status = node.child.wait().expect("dpp-node ends");
    assert!(!status.success(), "{}", node.log());
    assert!(node.log().contains("`dpp-node migrate`"), "{}", node.log());

    let first = printed(&migrate(&pg.admin_url));
    assert!(first.contains("schema migrations applied"), "{first}");
    let mut node = Node::spawn(&pg.app_url, Settings::default());
    node.wait_ready().await;

    let second = printed(&migrate(&pg.admin_url));
    assert!(second.contains("the schema is current"), "{second}");
}

/// An installation keeps the Compose file it was set up with, and an older one gives
/// the node the privileged login and has no `migrate` service.
#[tokio::test(flavor = "multi_thread")]
async fn a_node_given_the_privileged_login_migrates_when_it_starts() {
    let server = start_pg().await;
    let pg = empty_database(&server).await;
    let mut node = Node::spawn(
        &pg.app_url,
        Settings {
            env: vec![("DATABASE_MIGRATE_URL", pg.admin_url.clone())],
            ..Settings::default()
        },
    );
    node.wait_ready().await;

    let after = printed(&migrate(&pg.admin_url));
    assert!(after.contains("the schema is current"), "{after}");
}

/// What a deployment collects from the two is one JSON object to a line.
#[tokio::test(flavor = "multi_thread")]
async fn every_line_of_a_migration_and_of_a_node_start_is_json() {
    let server = start_pg().await;
    let pg = empty_database(&server).await;

    log_process::json_lines(&printed(&migrate(&pg.admin_url)));
    let mut node = Node::spawn(&pg.app_url, Settings::default());
    node.wait_ready().await;
    let lines = log_process::json_lines(&node.whole_log());
    assert!(
        lines
            .iter()
            .any(|line| line["fields"]["message"] == "dpp-node listening"),
        "{}",
        node.log()
    );
}

// ── An import a stop cut off ────────────────────────────────────────────────

/// The job is put in the database as a node killed in the middle of an import
/// leaves it, rather than by killing one there: how far a real import has come
/// when the signal arrives cannot be chosen.
#[tokio::test(flavor = "multi_thread")]
async fn a_node_starting_fails_the_import_a_stop_cut_off() {
    let pg = start_pg().await;
    dpp_dal::pg::PgWebhookRepo::new(pg.dal.clone())
        .create(
            &CreateWebhookRequest {
                url: "https://receiver.example/hook".into(),
                events: vec!["dpp.import.failed".into()],
                description: None,
            },
            "a-signing-secret",
        )
        .await
        .expect("create subscription");
    let store = PgJobStore::new(pg.dal.clone());
    let job_id = uuid::Uuid::now_v7();
    store
        .insert(ImportJob::new(job_id, 150))
        .await
        .expect("insert");
    let report = ImportReport {
        mode: ImportMode::Apply,
        product_group: Some("battery".into()),
        total_rows: 150,
        rows: vec![],
    };
    store.record_report(job_id, report).await.expect("report");
    store
        .set_status(job_id, JobStatus::Processing)
        .await
        .expect("processing");

    let mut node = Node::spawn(&pg.app_url, Settings::default());
    node.wait_ready().await;

    let (_, key) = node
        .admin(
            Method::POST,
            "/vault/api/v1/api-keys",
            Some(json!({"name": "poller", "scope": "read"})),
        )
        .await;
    let key = key["secret"].as_str().expect("the secret, shown once");
    let (status, job) = node
        .with_key(
            key,
            Method::GET,
            &format!("/integrator/api/v1/imports/{job_id}"),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{job}");
    assert_eq!(job["status"], "failed", "{job}");
    let reason = job["result"]["reason"].as_str().expect("a reason");
    assert!(reason.contains("new Idempotency-Key"), "{reason}");

    // Counted in the table: the node's drainer may already have tried the delivery.
    let admin = sqlx::PgPool::connect(&pg.admin_url)
        .await
        .expect("admin connect");
    let queued: Vec<String> = sqlx::query_scalar("SELECT event_type FROM odal.webhook_delivery")
        .fetch_all(&admin)
        .await
        .expect("read the deliveries");
    assert_eq!(queued, ["dpp.import.failed"]);
}

// ── Watching a node ─────────────────────────────────────────────────────────

/// `main` installs the recorder, records the build on it and serves it, which
/// only the started binary shows.
#[tokio::test(flavor = "multi_thread")]
async fn a_node_serves_build_info_on_its_metrics_listener() {
    let server = start_pg().await;
    let pg = empty_database(&server).await;
    let (port, _claim) = node_process::free_port();
    let metrics = format!("127.0.0.1:{port}");
    let settings = Settings {
        env: vec![("METRICS_ADDR", metrics.clone())],
        ..Settings::default()
    };
    let _node = Node::start_with(&pg.app_url, &pg.admin_url, settings).await;

    // The listener is started beside the API, so it may answer a moment later.
    let url = format!("http://{metrics}/metrics");
    let deadline = Instant::now() + Duration::from_secs(10);
    let served = loop {
        match reqwest::get(&url).await {
            Ok(answer) => break answer.text().await.expect("the metrics"),
            Err(e) => assert!(Instant::now() < deadline, "no metrics listener: {e}"),
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    };

    let git_sha = option_env!("GIT_SHA")
        .filter(|sha| !sha.is_empty())
        .unwrap_or("unknown");
    let line = format!(
        r#"build_info{{version="{}",git_sha="{git_sha}"}} 1"#,
        env!("CARGO_PKG_VERSION")
    );
    assert!(
        served.lines().any(|found| found == line),
        "no line `{line}` in:\n{served}"
    );
}

// ── Stopping a node ─────────────────────────────────────────────────────────

/// Send SIGTERM, as `docker stop` and a service manager do.
#[cfg(unix)]
fn terminate(node: &Node) {
    let signalled = Command::new("kill")
        .args(["-TERM", &node.child.id().to_string()])
        .status()
        .expect("run kill");
    assert!(signalled.success());
}

/// The node's exit status, or a failure when it has not ended within `limit`.
#[cfg(unix)]
async fn ended_within(node: &mut Node, limit: Duration) -> std::process::ExitStatus {
    let deadline = Instant::now() + limit;
    loop {
        if let Some(status) = node.child.try_wait().expect("poll dpp-node") {
            return status;
        }
        assert!(Instant::now() < deadline, "still running:\n{}", node.log());
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// A client in the middle of a request when the node is upgraded or its host
/// reboots. The client waits to be asked for the body (`100 Continue`) before the
/// signal is sent, so the handler is running and waiting for certain.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread")]
async fn a_node_asked_to_stop_answers_the_request_it_has_and_exits_cleanly() {
    use base64::Engine as _;
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    let pg = start_pg().await;
    let mut node = Node::spawn(&pg.app_url, Settings::default());
    node.wait_ready().await;
    let address = node.base.trim_start_matches("http://").to_owned();
    let credential = base64::engine::general_purpose::STANDARD
        .encode(format!("{ADMIN_USER}:{}", node.admin_password));
    let body = r#"{"productName":"Stopped halfway"}"#;

    let mut client = tokio::net::TcpStream::connect(&address)
        .await
        .expect("connect");
    let head = format!(
        "POST /vault/api/v1/dpp/validate HTTP/1.1\r\nHost: {address}\r\n\
         Authorization: Basic {credential}\r\nContent-Type: application/json\r\n\
         Content-Length: {}\r\nExpect: 100-continue\r\n\r\n",
        body.len()
    );
    client
        .write_all(head.as_bytes())
        .await
        .expect("send the head");
    let mut asked_for_the_body = [0u8; 25];
    client
        .read_exact(&mut asked_for_the_body)
        .await
        .expect("the node asks for the body");
    assert_eq!(&asked_for_the_body, b"HTTP/1.1 100 Continue\r\n\r\n");

    terminate(&node);
    let deadline = Instant::now() + Duration::from_secs(5);
    while tokio::net::TcpStream::connect(&address).await.is_ok() {
        assert!(
            Instant::now() < deadline,
            "the node still takes connections:\n{}",
            node.log()
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    client
        .write_all(body.as_bytes())
        .await
        .expect("send the body");
    let mut answer = String::new();
    tokio::time::timeout(Duration::from_secs(5), client.read_to_string(&mut answer))
        .await
        .expect("answered in time")
        .expect("the answer arrives whole");
    // An incomplete passport is refused, by the handler and with a full body.
    assert!(
        answer.starts_with("HTTP/1.1 422 ") && answer.contains("application/problem+json"),
        "{answer}\n--- node log ---\n{}",
        node.log()
    );

    let status = ended_within(&mut node, Duration::from_secs(10)).await;
    assert_eq!(status.code(), Some(0), "{}", node.log());
}

/// A database that has stopped answering must not also keep the node from being
/// stopped. A lock on the first table the node reads stands in for it, so the node is
/// held in its start-up for as long as the test wants.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread")]
async fn a_node_waiting_for_its_database_at_start_can_still_be_stopped() {
    use dpp_dal::test_harness::sessions_waiting_for_a_lock;

    let pg = start_pg().await;
    let admin = sqlx::PgPool::connect(&pg.admin_url)
        .await
        .expect("admin connect");
    let mut held = admin.begin().await.expect("begin");
    sqlx::query("LOCK TABLE odal.registry_sync IN ACCESS EXCLUSIVE MODE")
        .execute(&mut *held)
        .await
        .expect("lock the table");

    let mut node = Node::spawn(&pg.app_url, Settings::default());
    let deadline = Instant::now() + Duration::from_secs(30);
    while sessions_waiting_for_a_lock(&pg).await == 0 {
        assert!(Instant::now() < deadline, "never waited:\n{}", node.log());
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    terminate(&node);
    ended_within(&mut node, Duration::from_secs(5)).await;
}

// ── Onboarding a fresh node ─────────────────────────────────────────────────

#[tokio::test(flavor = "multi_thread")]
async fn a_fresh_node_is_onboarded_with_odal() {
    // A node that has never run: the schema comes from its own first boot.
    let pg = start_pg_raw().await;
    let node = Node::start(&pg.app_url, &pg.admin_url).await;
    let odal = Odal::new(&node.admin_password);

    let (_, state) = node
        .admin(Method::GET, "/vault/api/v1/node/state", None)
        .await;
    assert_eq!(
        state["bootstrapped"], false,
        "a fresh node is not bootstrapped: {state}"
    );

    odal.init(&node.base);
    let out = odal.ok(&bootstrap_args());
    assert!(
        out.contains("API key minted"),
        "bootstrap mints the first key:\n{out}"
    );
    let key = odal.saved_key();
    assert!(key.starts_with("odal_sk_"), "the saved key is an API key");
    assert!(!out.contains(&key), "bootstrap printed the key it saved");

    let whoami = odal
        .ok(&["whoami"])
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    assert!(
        whoami.contains("scope : admin"),
        "the first key is the admin key:\n{whoami}"
    );

    let (_, state) = node
        .with_key(&key, Method::GET, "/vault/api/v1/node/state", None)
        .await;
    assert_eq!(state["bootstrapped"], true, "{state}");
    assert_eq!(state["operatorComplete"], true, "{state}");

    odal.ok(&[
        "facility",
        "add",
        "--name",
        "Demo Plant",
        "--scheme",
        "gln",
        "--value",
        "4012345000009",
        "--country",
        "DE",
        "--address",
        "Werkstrasse 2, 10115 Berlin",
        "--default",
    ]);
    odal.ok(&[
        "operator-id",
        "add",
        "--scheme",
        "lei",
        "--value",
        "529900T8BM49AURSDO55",
        "--primary",
    ]);
    // Who is answerable for the product, which the node cannot know and never
    // defaults: a battery's passport obligation is live, and publish is refused
    // without it.
    odal.ok(&[
        "operator",
        "set",
        "--responsible-role",
        "manufacturer",
        "--responsible-basis",
        "marketSurveillanceArt4",
    ]);

    // The key it minted runs the core flow: create and publish a passport.
    let demo = manifest_dir().join("../../ops/demo/passports/01-battery-industrial-nmc.json");
    let body: Value =
        serde_json::from_str(&fs::read_to_string(&demo).expect("read the demo passport"))
            .expect("the demo passport is JSON");
    let (status, created) = node
        .with_key(&key, Method::POST, "/vault/api/v1/dpp", Some(body))
        .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let id = created["id"].as_str().expect("the created passport's id");
    let (status, published) = node
        .with_key(
            &key,
            Method::POST,
            &format!("/vault/api/v1/dpp/{id}/publish"),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{published}");
    assert_eq!(published["status"], "active");
    // What `odal operator set` stated is what the passport says, beside the
    // operator's own details.
    assert_eq!(
        published["responsibleOperator"]["operator"]["role"], "manufacturer",
        "{published}"
    );
    assert_eq!(
        published["responsibleOperator"]["basis"], "marketSurveillanceArt4",
        "{published}"
    );

    // A second bootstrap would mint a key nobody asked for.
    let again = odal.run(&bootstrap_args());
    assert!(
        !again.status.success(),
        "a second bootstrap must be refused"
    );
    assert!(
        printed(&again).contains("already bootstrapped"),
        "and say why:\n{}",
        printed(&again)
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_refused_admin_credential_is_named_as_the_thing_to_check() {
    let pg = start_pg_raw().await;
    let node = Node::start(&pg.app_url, &pg.admin_url).await;
    // Not the password the node was started with.
    let odal = Odal::new("not-the-node-password");
    odal.init(&node.base);

    let refused = odal.run(&bootstrap_args());
    let text = printed(&refused);
    assert!(
        !refused.status.success(),
        "bootstrap with the wrong password must fail:\n{text}"
    );
    assert!(
        text.contains("ADMIN_USERNAME") && text.contains("ADMIN_PASSWORD"),
        "a refused credential names the variables to check:\n{text}"
    );
    assert!(
        !text.contains("could not reach the node"),
        "a node that answered is not reported as unreachable:\n{text}"
    );
}

#[test]
fn a_node_that_does_not_answer_is_still_reported_as_unreachable() {
    let odal = Odal::new("unused");
    // Nothing listens on port 1, so the connection is refused rather than answered.
    odal.init("http://127.0.0.1:1");

    let unreachable = odal.run(&bootstrap_args());
    let text = printed(&unreachable);
    assert!(!unreachable.status.success(), "{text}");
    assert!(
        text.contains("could not reach the node"),
        "a node that does not answer is reported as unreachable:\n{text}"
    );
    assert!(
        !text.contains("ADMIN_PASSWORD"),
        "and the credential is not blamed for it:\n{text}"
    );
}

// ── Upgrading a node that holds passports ───────────────────────────────────

/// The fixture a release left, `tests/fixtures/upgrade/<release>/`.
fn fixture(release: &str) -> PathBuf {
    manifest_dir().join("tests/fixtures/upgrade").join(release)
}

/// The newest migration this build carries, by its number.
fn latest_migration() -> i64 {
    fs::read_dir(manifest_dir().join("../../ops/pg"))
        .expect("read ops/pg")
        .filter_map(|entry| {
            let name = entry.expect("dir entry").file_name().into_string().ok()?;
            name.strip_suffix(".sql")?.split('_').next()?.parse().ok()
        })
        .max()
        .expect("ops/pg holds migrations")
}

impl FixtureIdentity {
    fn of(fixture: &Path, stored_signatures: &[(String, String)]) -> Option<FixtureIdentity> {
        let store = fixture.join("keystore.enc");
        if !store.is_file() {
            return None;
        }
        let passphrase = fs::read_to_string(fixture.join("keystore.passphrase"))
            .expect("a fixture with a key store carries keystore.passphrase")
            .trim()
            .to_owned();
        let (_, jws) = stored_signatures
            .first()
            .expect("a fixture holds a stored signature");
        let header = base64::Engine::decode(
            &base64::engine::general_purpose::URL_SAFE_NO_PAD,
            jws.split('.').next().unwrap_or_default(),
        )
        .expect("a signature header is base64url");
        let header: Value = serde_json::from_slice(&header).expect("a signature header is JSON");
        let did = header["kid"]
            .as_str()
            .and_then(|kid| kid.split_once('#'))
            .and_then(|(did, _)| did.strip_prefix("did:web:"))
            .expect("a stored signature names a did:web key");
        Some(FixtureIdentity {
            store,
            passphrase,
            did_web_base_url: format!("http://{}", did.replace("%3A", ":")),
        })
    }
}

/// The DID document an upgraded node serves, and the one key that signed what the
/// release stored.
struct StoredSigner {
    did: Value,
    key: String,
}

impl StoredSigner {
    /// Serve the node's DID document and check each signature the release made
    /// against it: a store the upgraded node could not open, or one it opened
    /// differently, would leave a document that names another key or none.
    async fn of(
        node: &Node,
        release: &str,
        stored_signatures: &[(String, String)],
    ) -> StoredSigner {
        let response = node
            .http
            .get(node.url("/identity/.well-known/did.json"))
            .send()
            .await
            .expect("DID document read");
        assert_eq!(
            response.status(),
            StatusCode::OK,
            "{release}: the upgraded node serves its DID document"
        );
        let did: Value = response.json().await.expect("DID document body");
        let mut key = None;
        for (id, jws) in stored_signatures {
            let signed_by =
                verified_key(release, &did, &format!("the stored signature of {id}"), jws);
            let first = key.get_or_insert_with(|| signed_by.clone());
            assert_eq!(
                *first, signed_by,
                "{release}: the fixture node signed with one key, and {id} was not signed with it"
            );
        }
        StoredSigner {
            did,
            key: key.expect("a fixture holds a stored signature"),
        }
    }

    /// `jws` verifies against the DID document, and the key is the one that
    /// signed what the release stored.
    fn assert_signed(&self, release: &str, what: &str, jws: &str) {
        let key = verified_key(release, &self.did, what, jws);
        assert_eq!(
            key, self.key,
            "{release}: {what} is signed with a different key than the release's"
        );
    }
}

/// The key `did` names for `jws`, once `jws` verifies against it. Uses the
/// resolution and verification the vault and resolver use, not a verifier of its
/// own.
fn verified_key(release: &str, did: &Value, what: &str, jws: &str) -> String {
    let key = dpp_crypto::jws::resolve_verification_key(did, jws).unwrap_or_else(|| {
        panic!(
            "{release}: the DID document the upgraded node serves names no key for {what}: {did}"
        )
    });
    dpp_crypto::jws::verify_jws(jws, &key).unwrap_or_else(|e| {
        panic!(
            "{release}: {what} does not verify against the DID document the upgraded node \
             serves: {e}"
        )
    });
    base64::Engine::encode(
        &base64::engine::general_purpose::URL_SAFE_NO_PAD,
        key.as_bytes(),
    )
}

#[tokio::test(flavor = "multi_thread")]
async fn v0_14_0_upgrades_to_this_build() {
    upgrade_from(&fixture("v0.14.0")).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn v0_15_0_upgrades_to_this_build() {
    upgrade_from(&fixture("v0.15.0")).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn v0_16_0_upgrades_to_this_build() {
    upgrade_from(&fixture("v0.16.0")).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn v0_17_0_upgrades_to_this_build() {
    upgrade_from(&fixture("v0.17.0")).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn v0_18_0_upgrades_to_this_build() {
    upgrade_from(&fixture("v0.18.0")).await;
}

/// The name a stored signature gives its key: the fragment of its `kid`, or all of it
/// in a release that named the key alone.
fn key_that_signed(jws: &str) -> String {
    let kid = dpp_crypto::jws::extract_kid_from_jws(jws).expect("a stored signature names a key");
    kid.rsplit('#').next().unwrap_or_default().to_owned()
}

async fn upgrade_from(fixture: &Path) {
    let release = fixture
        .file_name()
        .and_then(|n| n.to_str())
        .expect("fixture name");
    let pg = start_pg_raw().await;
    let connect = || {
        sqlx::postgres::PgPoolOptions::new()
            .max_connections(1)
            .connect(&pg.admin_url)
    };
    // Its own connection: a dump empties `search_path` for the session that
    // loads it, and the queries below must not inherit that.
    let loader = connect().await.expect("admin connect");
    let dump = fs::read_to_string(fixture.join("dump.sql")).expect("read dump.sql");
    // Repo-controlled fixture text, captured from a tagged release, not input.
    sqlx::raw_sql(sqlx::AssertSqlSafe(dump))
        .execute(&loader)
        .await
        .unwrap_or_else(|e| panic!("{release}: load dump.sql: {e}"));
    loader.close().await;
    let admin = connect().await.expect("admin connect");

    // What each published passport was signed over, as the release stored it.
    let signed: BTreeMap<String, Value> = sqlx::query_as(
        "SELECT id::text, doc->'productGroupData' FROM odal.passport WHERE retention_locked",
    )
    .fetch_all(&admin)
    .await
    .expect("read the published rows")
    .into_iter()
    .collect();
    assert!(
        !signed.is_empty(),
        "{release}: the fixture holds no published passport"
    );

    // The signatures the release made, as it stored them.
    let stored_signatures: Vec<(String, String)> = sqlx::query_as(
        "SELECT id::text, doc->>'jwsSignature' FROM odal.passport \
         WHERE retention_locked AND doc->>'jwsSignature' IS NOT NULL ORDER BY id",
    )
    .fetch_all(&admin)
    .await
    .expect("read the stored signatures");
    assert_eq!(
        stored_signatures.len(),
        signed.len(),
        "{release}: every published passport carries the signature the release made"
    );

    // A release that kept its key store has it opened by the upgraded node, as an
    // operator's own would be. One that did not is upgraded with a fresh store.
    let identity = FixtureIdentity::of(fixture, &stored_signatures);
    // A node does not start without the key its passports were signed with, unless it
    // is told that the key is lost.
    let env = match &identity {
        Some(_) => vec![],
        None => vec![("LOST_SIGNING_KEY", key_that_signed(&stored_signatures[0].1))],
    };
    let node = Node::start_with(
        &pg.app_url,
        &pg.admin_url,
        Settings {
            identity: identity.as_ref(),
            env,
            ..Settings::default()
        },
    )
    .await;
    let signer = match &identity {
        Some(_) => Some(StoredSigner::of(&node, release, &stored_signatures).await),
        None => None,
    };

    // Booting must leave every stored signature as the release wrote it: the
    // check above verifies the strings read before the boot, so a boot that
    // cleared or rewrote one would otherwise go unseen.
    let after_boot: Vec<(String, String)> = sqlx::query_as(
        "SELECT id::text, doc->>'jwsSignature' FROM odal.passport \
         WHERE retention_locked AND doc->>'jwsSignature' IS NOT NULL ORDER BY id",
    )
    .fetch_all(&admin)
    .await
    .expect("re-read the stored signatures after boot");
    assert_eq!(
        after_boot, stored_signatures,
        "{release}: booting this build leaves every stored signature as the release wrote it"
    );

    let applied: i64 = sqlx::query_scalar("SELECT max(version) FROM _sqlx_migrations")
        .fetch_one(&admin)
        .await
        .expect("read applied migrations");
    assert_eq!(
        applied,
        latest_migration(),
        "{release}: booting this build brings the schema to its newest migration"
    );

    // A public read serves the view frozen at publish, so it must come back
    // byte for byte.
    let public: BTreeMap<String, String> = serde_json::from_str(
        &fs::read_to_string(fixture.join("public.json")).expect("read public.json"),
    )
    .expect("public.json maps passport ids to bodies");
    assert!(!public.is_empty(), "{release}: public.json is empty");
    for (id, body) in &public {
        let response = node
            .http
            .get(node.url(&format!("/vault/public/dpp/{id}")))
            .send()
            .await
            .expect("public read");
        assert_eq!(
            response.status(),
            StatusCode::OK,
            "{release}: public read of {id}"
        );
        assert_eq!(
            &response.text().await.expect("body"),
            body,
            "{release}: the public view of {id} changed across the upgrade"
        );
    }

    // The capture retires a draft, so every fixture holds one. It was never
    // public, so it answers as the draft it was. The releases that wrote these
    // fixtures answered `500` for it, and a public read of one that came back
    // `500` after an upgrade would be the same defect.
    let retired_drafts: Vec<String> = sqlx::query_scalar(
        "SELECT id::text FROM odal.passport \
         WHERE status = 'retired' AND published_at IS NULL ORDER BY id",
    )
    .fetch_all(&admin)
    .await
    .expect("read the retired drafts");
    assert!(
        !retired_drafts.is_empty(),
        "{release}: the fixture holds no retired draft"
    );
    for id in &retired_drafts {
        let response = node
            .http
            .get(node.url(&format!("/vault/public/dpp/{id}")))
            .send()
            .await
            .expect("public read of a retired draft");
        assert_eq!(
            response.status(),
            StatusCode::NOT_FOUND,
            "{release}: public read of the retired draft {id}"
        );
    }

    let primary = apply_documented_migrations(&node, release).await;

    let rows: Vec<(String, String)> =
        sqlx::query_as("SELECT id::text, status FROM odal.passport ORDER BY id")
            .fetch_all(&admin)
            .await
            .expect("list passports");
    for (id, status) in rows {
        let path = format!("/vault/api/v1/dpp/{id}");
        for read in [
            path.clone(),
            format!("{path}/history"),
            format!("{path}/versions"),
        ] {
            let (code, body) = node.admin(Method::GET, &read, None).await;
            assert_eq!(code, StatusCode::OK, "{release}: GET {read}: {body}");
        }
        match status.as_str() {
            "active" => published_lifecycle(&node, &admin, release, &id, &primary).await,
            "suspended" => {
                let (code, body) = node
                    .admin(Method::POST, &format!("{path}/publish"), None)
                    .await;
                assert_eq!(code, StatusCode::OK, "{release}: re-activate {id}: {body}");
            }
            // A draft stored before the upgrade publishes after it: its
            // stored determination carries no `inputHash`, and publish
            // computes the determination again over the content it signs.
            "draft" => {
                let (code, body) = node
                    .admin(Method::POST, &format!("{path}/publish"), None)
                    .await;
                assert_eq!(
                    code,
                    StatusCode::OK,
                    "{release}: publish the draft {id}: {body}"
                );
                assert_eq!(
                    body["status"], "active",
                    "{release}: the draft {id} is active once published: {body}"
                );
                let jws = body["jwsSignature"].as_str().unwrap_or_default();
                assert!(
                    !jws.is_empty(),
                    "{release}: the draft {id} is signed once published: {body}"
                );
                if let Some(signer) = &signer {
                    signer.assert_signed(release, &format!("the published draft {id}"), jws);
                }
            }
            _ => {}
        }
    }

    for (id, data) in &signed {
        let now: Value = sqlx::query_scalar(
            "SELECT doc->'productGroupData' FROM odal.passport WHERE id = $1::uuid",
        )
        .bind(id)
        .fetch_one(&admin)
        .await
        .expect("read a published row");
        assert_eq!(
            &now, data,
            "{release}: {id} was signed over this product group data, and nothing an \
             operator does after an upgrade may rewrite it"
        );
    }
}

/// The changes the CHANGELOG's **Breaking** entries ask an operator to make,
/// made through the API an operator uses, before anything else is asked of the
/// upgraded node. Without them a documented break would read as an upgrade
/// defect. Returns the primary operator identifier they leave in place.
///
/// - A registration names the operator only under a scheme with an EN 18219
///   clause 6 route (dpp-core 0.23.0), so an operator whose primary identifier
///   is a VAT or EORI number makes an LEI primary. Its passports keep the
///   identifier they were signed with; a draft, an amendment's successor
///   among them, is published under the LEI.
/// - A passport states who is answerable for it, from a role and legal basis
///   the operator states once and the node never defaults, so an operator
///   whose product group has a live passport obligation states them.
///   A draft stored before the upgrade takes the statement when it is published.
async fn apply_documented_migrations(node: &Node, release: &str) -> String {
    let (code, body) = node
        .admin(
            Method::PATCH,
            "/vault/api/v1/operator",
            Some(json!({
                "responsibility": { "role": "manufacturer", "basis": "marketSurveillanceArt4" }
            })),
        )
        .await;
    assert_eq!(
        code,
        StatusCode::OK,
        "{release}: state the role and legal basis: {body}"
    );

    const PATH: &str = "/vault/api/v1/operator-identifiers";
    let (code, identifiers) = node.admin(Method::GET, PATH, None).await;
    assert_eq!(
        code,
        StatusCode::OK,
        "{release}: list operator identifiers: {identifiers}"
    );
    let primary = identifiers
        .as_array()
        .into_iter()
        .flatten()
        .find(|identifier| identifier["isPrimary"] == true)
        .unwrap_or_else(|| panic!("{release}: the fixture has no primary identifier"));
    if !matches!(primary["scheme"].as_str(), Some("vat" | "eori")) {
        return primary["value"].as_str().expect("a value").to_owned();
    }
    let lei = "529900T8BM49AURSDO55";
    let (code, body) = node
        .admin(
            Method::POST,
            PATH,
            Some(json!({ "scheme": "lei", "value": lei, "isPrimary": true })),
        )
        .await;
    assert_eq!(
        code,
        StatusCode::CREATED,
        "{release}: make an LEI the primary identifier: {body}"
    );
    lei.to_owned()
}

/// Suspend, re-activate and amend a passport the release published: the
/// changes an operator makes to one, which must all still work. The successor
/// is published under `primary`, the operator's identifier at the time.
async fn published_lifecycle(
    node: &Node,
    admin: &sqlx::PgPool,
    release: &str,
    id: &str,
    primary: &str,
) {
    let path = format!("/vault/api/v1/dpp/{id}");
    let (code, body) = node
        .admin(
            Method::POST,
            &format!("{path}/suspend"),
            Some(json!({ "reason": "upgrade test" })),
        )
        .await;
    assert_eq!(code, StatusCode::OK, "{release}: suspend {id}: {body}");
    let (code, body) = node
        .admin(Method::POST, &format!("{path}/publish"), None)
        .await;
    assert_eq!(code, StatusCode::OK, "{release}: re-activate {id}: {body}");
    let (code, successor) = node
        .admin(
            Method::POST,
            &format!("{path}/amend"),
            Some(json!({
                "patch": { "productName": "Corrected after the upgrade" },
                "reason": "upgrade test",
            })),
        )
        .await;
    assert_eq!(
        code,
        StatusCode::CREATED,
        "{release}: amend {id}: {successor}"
    );
    assert_eq!(
        successor["supersedesId"], id,
        "{release}: the successor points back"
    );
    assert_eq!(
        successor["productName"], "Corrected after the upgrade",
        "{release}: the successor carries the correction it was amended with"
    );
    assert_eq!(
        successor["operatorIdentifier"], primary,
        "{release}: the successor is published under the operator's identifier of the day"
    );
    let status: String = sqlx::query_scalar("SELECT status FROM odal.passport WHERE id = $1::uuid")
        .bind(id)
        .fetch_one(admin)
        .await
        .expect("read the predecessor");
    assert_eq!(
        status, "superseded",
        "{release}: {id} was amended but not superseded, which leaves two live passports"
    );
}
