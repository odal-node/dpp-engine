//! A node moved to other machines, at the same version and under the same domain,
//! seen by whoever reads a passport.
//!
//! Node A is the started binary on its own PostgreSQL, with its secrets in files, a
//! key store, a plugin, and a bucket each for the back-up copies and the continuity
//! snapshots. It is moved as an operator moves it: the database by `pg_dump` and
//! `pg_restore` to a server that has the `odal_app` role and nothing else, the files
//! and the objects by copying. Then every public read of B is compared with A's.
//!
//! The same comparison is run with one piece left behind at a time, and has to name
//! that piece and no other.

#![cfg(feature = "integration-tests")]

mod node_process;
mod s3_server;

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

use base64::Engine as _;
use dpp_dal::pg::{PgDal, PgPassportRepo, PgSnapshotOutboxRepo};
use dpp_dal::test_harness::{MOUNTED_FOLDER, RawPg, start_pg_raw_mounting};
use dpp_domain::ports::{identity::IdentityPort, passport_repo::PassportRepository};
use dpp_node::infra::s3_snapshot::{S3SnapshotConfig, S3SnapshotStore};
use dpp_types::snapshot::{SnapshotOutbox, SnapshotStore};
use dpp_vc::LocalIdentityService;
use ed25519_dalek::Signer as _;
use futures::StreamExt as _;
use node_process::{Node, Settings, migrate, printed};
use reqwest::{Method, StatusCode, header};
use s3_server::{S3Server, allow_anonymous_reads};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use testcontainers::core::ExecCommand;

/// The one domain both nodes are reached under.
const DOMAIN: &str = "https://dpp.move.test";

const DATABASE: &str = "database";
const KEY_STORE: &str = "key store";
const BACK_UPS: &str = "back-up copies";
const SNAPSHOTS: &str = "snapshots";
const PLUGINS: &str = "plugins";

// ── The object store ────────────────────────────────────────────────────────

/// One object, with what a direct reader of it is told.
#[derive(PartialEq)]
struct Object {
    body: Vec<u8>,
    content_type: Option<String>,
    cache_control: Option<String>,
}

/// The S3 server, and a client for what the move does with its objects.
struct S3 {
    server: S3Server,
    client: aws_sdk_s3::Client,
}

impl S3 {
    async fn start() -> S3 {
        let server = S3Server::start().await;
        let client = server.client();
        S3 { server, client }
    }

    /// A new bucket, named for this run.
    async fn bucket(&self, kind: &str) -> String {
        let name = format!("move-{kind}-{}", uuid::Uuid::new_v4().simple());
        self.client
            .create_bucket()
            .bucket(&name)
            .send()
            .await
            .expect("create a bucket");
        name
    }

    /// A new bucket for snapshots, which anyone may read.
    async fn public_bucket(&self) -> String {
        let name = self.bucket("snapshots").await;
        allow_anonymous_reads(&self.client, &name).await;
        name
    }

    async fn keys(&self, bucket: &str) -> Vec<String> {
        let listed = self
            .client
            .list_objects_v2()
            .bucket(bucket)
            .send()
            .await
            .expect("list a bucket");
        assert_ne!(listed.is_truncated(), Some(true), "more than one page");
        listed
            .contents()
            .iter()
            .map(|o| o.key().expect("a key").to_owned())
            .collect()
    }

    async fn objects(&self, bucket: &str) -> BTreeMap<String, Object> {
        let mut objects = BTreeMap::new();
        for key in self.keys(bucket).await {
            let got = self
                .client
                .get_object()
                .bucket(bucket)
                .key(&key)
                .send()
                .await
                .expect("read an object");
            let content_type = got.content_type().map(str::to_owned);
            let cache_control = got.cache_control().map(str::to_owned);
            let body = got.body.collect().await.expect("object body").to_vec();
            objects.insert(
                key,
                Object {
                    body,
                    content_type,
                    cache_control,
                },
            );
        }
        objects
    }

    /// What a visitor, who has no credential, is answered for each object.
    async fn as_a_visitor(&self, bucket: &str) -> BTreeMap<String, Reply> {
        let http = reqwest::Client::new();
        let mut replies = BTreeMap::new();
        for key in self.keys(bucket).await {
            let url = format!("{}/{bucket}/{key}", self.server.endpoint);
            replies.insert(key, get(&http, url, None).await);
        }
        replies
    }

    async fn copy(&self, from: &str, to: &str) {
        for key in self.keys(from).await {
            self.client
                .copy_object()
                .copy_source(format!("{from}/{key}"))
                .bucket(to)
                .key(&key)
                .send()
                .await
                .expect("copy an object");
        }
    }
}

// ── A machine ───────────────────────────────────────────────────────────────

/// What one node's machine holds: a folder, and two buckets.
struct Machine {
    dir: tempfile::TempDir,
    backups: String,
    snapshots: String,
    /// The public half of the key the plugin is signed with.
    publisher: String,
    /// The signing key it is told is lost.
    lost_key: Option<String>,
}

/// A value nothing else in a log could be.
fn unique(kind: &str) -> String {
    format!("{kind}-{}", uuid::Uuid::new_v4().simple())
}

fn write_secret(dir: &Path, setting: &str, value: &str) {
    fs::write(
        dir.join("secrets").join(setting.to_ascii_lowercase()),
        format!("{value}\n"),
    )
    .expect("write a secret file");
}

fn read_secret(dir: &Path, setting: &str) -> String {
    fs::read_to_string(dir.join("secrets").join(setting.to_ascii_lowercase()))
        .expect("read a secret file")
        .trim_end()
        .to_owned()
}

fn copy_folder(from: &Path, to: &Path) {
    fs::create_dir_all(to).expect("create a folder");
    for entry in fs::read_dir(from).expect("read a folder") {
        let entry = entry.expect("a folder entry");
        let target = to.join(entry.file_name());
        if entry.path().is_dir() {
            copy_folder(&entry.path(), &target);
        } else {
            fs::copy(entry.path(), target).expect("copy a file");
        }
    }
}

/// A battery plugin that answers every passport with no determination, and the
/// signature a publisher leaves beside it.
fn signed_plugin(plugins: &Path) -> String {
    let wasm = wat::parse_str(
        r#"(module
          (memory (export "memory") 1)
          (data (i32.const 0) "{\"ok\":{\"complianceStatus\":\"PASSTHROUGH_NO_VALIDATION\"}}")
          (func (export "alloc") (param i32) (result i32) i32.const 4096)
          (func (export "dealloc") (param i32) (param i32))
          (func (export "calculate_metrics") (param i32) (param i32) (result i64) i64.const 55))"#,
    )
    .expect("the plugin assembles");
    let mut seed = [0u8; 32];
    seed[..16].copy_from_slice(uuid::Uuid::new_v4().as_bytes());
    seed[16..].copy_from_slice(uuid::Uuid::new_v4().as_bytes());
    let key = ed25519_dalek::SigningKey::from_bytes(&seed);
    let path = plugins.join("product-group-battery.wasm");
    fs::write(&path, &wasm).expect("write the plugin");
    fs::write(
        path.with_extension("wasm.sig"),
        key.sign(&Sha256::digest(&wasm)).to_bytes(),
    )
    .expect("write its signature");
    hex::encode(key.verifying_key().to_bytes())
}

impl Machine {
    /// Node A's machine, with secrets made up for this run.
    async fn first(s3: &S3) -> Machine {
        let dir = tempfile::tempdir().expect("a machine");
        fs::create_dir(dir.path().join("secrets")).expect("secrets folder");
        fs::create_dir(dir.path().join("plugins")).expect("plugins folder");
        for (setting, value) in [
            ("KEY_STORE_PASSPHRASE", unique("passphrase")),
            ("ADMIN_PASSWORD", unique("admin")),
            ("BACKUP_S3_SECRET_ACCESS_KEY", s3.server.secret_key.clone()),
            (
                "SNAPSHOT_S3_SECRET_ACCESS_KEY",
                s3.server.secret_key.clone(),
            ),
        ] {
            write_secret(dir.path(), setting, &value);
        }
        let publisher = signed_plugin(&dir.path().join("plugins"));
        Machine {
            publisher,
            lost_key: None,
            backups: s3.bucket("backups").await,
            snapshots: s3.public_bucket().await,
            dir,
        }
    }

    /// Another machine, with a copy of this one's files, the two buckets named,
    /// and a database of its own.
    fn moved(&self, database_url: &str, backups: &str, snapshots: &str) -> Machine {
        let dir = tempfile::tempdir().expect("a machine");
        copy_folder(self.dir.path(), dir.path());
        write_secret(dir.path(), "DATABASE_URL", database_url);
        Machine {
            dir,
            backups: backups.to_owned(),
            snapshots: snapshots.to_owned(),
            publisher: self.publisher.clone(),
            lost_key: None,
        }
    }

    fn settings(&self, s3: &S3) -> Settings<'static> {
        let path = |name: &str| {
            let path = self.dir.path().join(name);
            path.to_str().expect("a UTF-8 path").to_owned()
        };
        let secret = |name: &str| path(&format!("secrets/{}", name.to_ascii_lowercase()));
        let mut settings = Settings {
            env: vec![
                ("KEY_STORE_PATH", path("keystore.enc")),
                ("PLUGINS_DIR", path("plugins")),
                ("PLUGIN_SIGNING_KEY", self.publisher.clone()),
                ("DID_WEB_BASE_URL", DOMAIN.to_owned()),
                ("RESOLVER_BASE_URL", DOMAIN.to_owned()),
                ("DATABASE_URL_FILE", secret("DATABASE_URL")),
                ("KEY_STORE_PASSPHRASE_FILE", secret("KEY_STORE_PASSPHRASE")),
                ("ADMIN_PASSWORD_FILE", secret("ADMIN_PASSWORD")),
                ("BACKUP_S3_BUCKET", self.backups.clone()),
                ("BACKUP_S3_ACCESS_KEY_ID", s3.server.access_key.clone()),
                ("BACKUP_S3_ENDPOINT", s3.server.endpoint.clone()),
                (
                    "BACKUP_S3_SECRET_ACCESS_KEY_FILE",
                    secret("BACKUP_S3_SECRET_ACCESS_KEY"),
                ),
                ("SNAPSHOT_S3_BUCKET", self.snapshots.clone()),
                ("SNAPSHOT_S3_ACCESS_KEY_ID", s3.server.access_key.clone()),
                ("SNAPSHOT_S3_ENDPOINT", s3.server.endpoint.clone()),
                (
                    "SNAPSHOT_S3_SECRET_ACCESS_KEY_FILE",
                    secret("SNAPSHOT_S3_SECRET_ACCESS_KEY"),
                ),
            ],
            unset: vec!["DATABASE_URL", "KEY_STORE_PASSPHRASE", "ADMIN_PASSWORD"],
            ..Settings::default()
        };
        if let Some(key) = &self.lost_key {
            settings.env.push(("LOST_SIGNING_KEY", key.clone()));
        }
        settings
    }

    fn spawn(&self, s3: &S3) -> Node {
        let mut node = Node::spawn("", self.settings(s3));
        node.admin_password = read_secret(self.dir.path(), "ADMIN_PASSWORD");
        node
    }

    async fn start(&self, s3: &S3) -> Node {
        let mut node = self.spawn(s3);
        node.wait_ready().await;
        node
    }
}

// ── The databases ───────────────────────────────────────────────────────────

async fn run_in(pg: &RawPg, command: &[&str]) {
    let mut result = pg
        .container
        .exec(ExecCommand::new(command.iter().copied()))
        .await
        .expect("run in the database container");
    let stderr = result.stderr_to_vec().await.expect("stderr");
    let mut code = result.exit_code().await.expect("exit code");
    while code.is_none() {
        tokio::time::sleep(Duration::from_millis(20)).await;
        code = result.exit_code().await.expect("exit code");
    }
    assert_eq!(
        code,
        Some(0),
        "{command:?}: {}",
        String::from_utf8_lossy(&stderr)
    );
}

/// The URLs of another database on the server `url` names.
fn beside(url: &str, database: &str) -> String {
    let (server, _) = url.rsplit_once('/').expect("a database URL");
    format!("{server}/{database}")
}

// ── Seeding node A ──────────────────────────────────────────────────────────

/// An admin request that has to be answered with `expected`. A failure names the
/// problem and not the body, which can hold signatures.
async fn call(
    node: &Node,
    method: Method,
    path: &str,
    body: Option<Value>,
    expected: StatusCode,
) -> Value {
    let (status, answer) = node.admin(method.clone(), path, body).await;
    assert_eq!(status, expected, "{method} {path}: {}", answer["detail"]);
    answer
}

/// A GTIN-14 with its check digit.
fn gtin(item: u32) -> String {
    let digits = format!("095060001{item:04}");
    let sum: u32 = digits
        .bytes()
        .rev()
        .zip([3, 1].into_iter().cycle())
        .map(|(digit, weight)| u32::from(digit - b'0') * weight)
        .sum();
    format!("{digits}{}", (10 - sum % 10) % 10)
}

async fn create(node: &Node, name: &str, gtin: &str, extra: Value) -> String {
    let mut body = json!({
        "productName": name,
        "manufacturer": { "name": "Moving Ltd", "address": "Berlin, DE" },
        "materials": [],
        "productGroupData": {
            "productGroup": "battery",
            "productIdentifier": { "scheme": "gs1", "gtin": gtin },
            "batteryChemistry": "LFP",
            "batteryType": "portable",
            "nominalVoltageV": 48.0,
            "nominalCapacityAh": 100.0,
            "expectedLifetimeCycles": 3000,
            "co2ePerUnitKg": 45.2
        }
    });
    for (field, value) in extra.as_object().expect("an object") {
        body[field] = value.clone();
    }
    let created = call(
        node,
        Method::POST,
        "/vault/api/v1/dpp",
        Some(body),
        StatusCode::CREATED,
    )
    .await;
    created["id"].as_str().expect("an id").to_owned()
}

async fn publish(node: &Node, id: &str) -> Value {
    let path = format!("/vault/api/v1/dpp/{id}/publish");
    call(node, Method::POST, &path, None, StatusCode::OK).await
}

async fn read_passport(node: &Node, id: &str) -> Value {
    let path = format!("/vault/api/v1/dpp/{id}");
    call(node, Method::GET, &path, None, StatusCode::OK).await
}

/// What node A holds that a reader can ask about.
struct Seeded {
    /// Every passport, in whatever state.
    ids: Vec<String>,
    /// The one published before all others.
    first: String,
    draft: String,
    disclosure: String,
    /// The paths the printed labels carry, without the domain.
    labels: Vec<String>,
    /// The GTIN, batch and serial of one product, for the label forms no printed
    /// label of this node has.
    product: (String, String, String),
    gtins: Vec<String>,
}

async fn seed(node: &Node) -> Seeded {
    call(
        node,
        Method::PATCH,
        "/vault/api/v1/operator",
        Some(json!({
            "legalName": "Moving Ltd",
            "tradeName": "Moving Ltd",
            "address": "Berlin, DE",
            "country": "DE",
            "contactEmail": "ops@moving.example",
            "responsibility": { "role": "manufacturer", "basis": "marketSurveillanceArt4" }
        })),
        StatusCode::OK,
    )
    .await;
    for (path, body) in [
        (
            "/vault/api/v1/facilities",
            json!({
                "name": "Plant", "identifierScheme": "gln",
                "identifierValue": "4012345000009", "country": "DE", "isDefault": true
            }),
        ),
        (
            "/vault/api/v1/operator-identifiers",
            json!({ "scheme": "lei", "value": "529900T8BM49AURSDO55", "isPrimary": true }),
        ),
    ] {
        call(node, Method::POST, path, Some(body), StatusCode::CREATED).await;
    }

    let gtins: Vec<String> = (1..=6).map(gtin).collect();
    let batch = "LOT-1";
    let by_serial = create(node, "One unit", &gtins[0], json!({})).await;
    let by_batch = create(node, "One lot", &gtins[0], json!({ "batchId": batch })).await;
    let component = create(node, "A cell", &gtins[1], json!({})).await;
    let first = by_serial.clone();
    publish(node, &first).await;
    publish(node, &by_batch).await;
    let cell = publish(node, &component).await;

    // What was signed so far now verifies only with an archived key.
    call(
        node,
        Method::POST,
        "/vault/api/v1/signing-key/rotate",
        Some(json!({})),
        StatusCode::OK,
    )
    .await;

    let proof = cell["publicJwsSignature"].as_str().expect("a public proof");
    let parent = create(
        node,
        "A pack",
        &gtins[2],
        json!({ "componentRefs": [{
            "uri": format!("{DOMAIN}/dpp/{component}"),
            "publicJwsHash": hex::encode(Sha256::digest(proof.as_bytes())),
        }] }),
    )
    .await;
    publish(node, &parent).await;

    let superseded = create(node, "Before the correction", &gtins[3], json!({})).await;
    publish(node, &superseded).await;
    let successor = call(
        node,
        Method::POST,
        &format!("/vault/api/v1/dpp/{superseded}/amend"),
        Some(json!({ "patch": { "productName": "Corrected" }, "reason": "a correction" })),
        StatusCode::CREATED,
    )
    .await["id"]
        .as_str()
        .expect("an id")
        .to_owned();

    let suspended = create(node, "Recalled", &gtins[4], json!({})).await;
    publish(node, &suspended).await;
    call(
        node,
        Method::POST,
        &format!("/vault/api/v1/dpp/{suspended}/suspend"),
        Some(json!({ "reason": "a recall" })),
        StatusCode::OK,
    )
    .await;
    // A published passport cannot be retired while its retention runs.
    let retired = create(node, "Retired", &gtins[5], json!({})).await;
    call(
        node,
        Method::POST,
        &format!("/vault/api/v1/dpp/{retired}/retire"),
        None,
        StatusCode::OK,
    )
    .await;
    let draft = create(node, "Not yet published", &gtins[0], json!({})).await;

    call(
        node,
        Method::POST,
        "/vault/api/v1/discard-records",
        Some(json!({
            "record": {
                "discardedOn": "2025-06-01",
                "cnCodes": ["420300"],
                "description": "Jackets",
                "units": { "value": 100 },
                "weight": { "grams": 100000 },
                "packagingIncluded": false,
                "treatment": "recycling",
                "receiver": { "name": "Recycler" },
                "reason": "damagedOrContaminated"
            },
            "passportIds": []
        })),
        StatusCode::CREATED,
    )
    .await;
    let disclosure = call(
        node,
        Method::POST,
        "/vault/api/v1/unsold-goods/disclosures",
        Some(json!({
            "financialYear": { "start": "2025-01-01", "end": "2025-12-31" },
            "entity": {
                "name": "Moving Ltd",
                "identifier": { "type": "euid", "value": "DE-TEST-123" },
                "scope": { "type": "standalone" }
            },
            "lineDescriptions": [{ "cnCategories": ["42"], "description": "Clothing" }],
            "measuresTaken": "Repair and resale.",
            "measuresPlanned": "Better forecasts."
        })),
        StatusCode::CREATED,
    )
    .await["id"]
        .as_str()
        .expect("an id")
        .to_owned();

    let published = [
        &by_serial, &by_batch, &component, &parent, &successor, &suspended,
    ];
    let mut labels = Vec::new();
    for id in published {
        let passport = read_passport(node, id).await;
        let carrier = passport["qrCodeUrl"].as_str().expect("a carrier");
        let path = carrier.strip_prefix(DOMAIN).expect("under the domain");
        labels.push(path.to_owned());
    }
    // The node puts a serial of its own on every label.
    let (_, serial) = labels[0].split_once("/21/").expect("a serial on the label");
    let serial = serial.to_owned();
    let ids = published
        .into_iter()
        .chain([&superseded, &retired, &draft])
        .cloned()
        .collect();
    Seeded {
        ids,
        first,
        draft,
        disclosure,
        labels,
        product: (gtins[0].clone(), batch.to_owned(), serial),
        gtins,
    }
}

// ── What a reader gets ──────────────────────────────────────────────────────

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Service {
    Vault,
    Resolver,
}

#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
struct Ask {
    service: Service,
    /// From the service's own root, with any query.
    path: String,
    accept: Option<&'static str>,
}

impl Ask {
    fn name(&self) -> String {
        let service = match self.service {
            Service::Vault => "GET /vault",
            Service::Resolver => "resolver GET ",
        };
        let accept = self.accept.map(|a| format!(" as {a}")).unwrap_or_default();
        format!("{service}{}{accept}", self.path)
    }
}

fn public_reads(seeded: &Seeded) -> BTreeSet<Ask> {
    let mut asks = BTreeSet::new();
    let mut ask = |service, path: String, accept| {
        asks.insert(Ask {
            service,
            path,
            accept,
        });
    };
    let vault = Service::Vault;
    let resolver = Service::Resolver;
    for id in &seeded.ids {
        ask(vault, format!("/public/dpp/{id}"), None);
        ask(vault, format!("/credential/dpp/{id}"), None);
        for accept in [
            "text/html",
            "application/json",
            "application/ld+json",
            "application/jose",
            "application/aas+json",
            "image/png",
        ] {
            ask(resolver, format!("/dpp/{id}"), Some(accept));
        }
        ask(resolver, format!("/dpp/{id}/qr"), None);
    }
    ask(vault, "/api/v1/info".into(), None);
    let disclosures = "/public/unsold-goods/disclosures";
    let disclosure = &seeded.disclosure;
    ask(vault, disclosures.into(), None);
    for part in ["", "/table", "/jws"] {
        ask(vault, format!("{disclosures}/{disclosure}{part}"), None);
    }
    ask(resolver, "/.well-known/gs1resolver".into(), None);

    let (gtin, batch, serial) = &seeded.product;
    let mut labels = seeded.labels.clone();
    labels.extend(seeded.gtins.iter().map(|gtin| format!("/01/{gtin}")));
    // Forms this node prints no label with, which the resolver serves all the same.
    for qualifiers in [
        format!("/10/{batch}"),
        format!("/10/{batch}/21/{serial}"),
        "/22/V1".to_owned(),
        format!("/22/V1/21/{serial}"),
        format!("/22/V1/10/{batch}"),
        format!("/22/V1/10/{batch}/21/{serial}"),
        "/235/X1".to_owned(),
    ] {
        labels.push(format!("/01/{gtin}{qualifiers}"));
    }
    for label in labels {
        ask(resolver, label.clone(), None);
        ask(resolver, label.clone(), Some("application/linkset+json"));

        // The same label, as the resolver asks the vault about it.
        let mut parts = label.trim_start_matches("/01/").split('/');
        let gtin = parts.next().expect("a GTIN");
        let mut query = Vec::new();
        while let (Some(qualifier), Some(value)) = (parts.next(), parts.next()) {
            match qualifier {
                "10" => query.push(format!("batch={value}")),
                "21" => query.push(format!("serial={value}")),
                _ => {}
            }
        }
        let query = if query.is_empty() {
            String::new()
        } else {
            format!("?{}", query.join("&"))
        };
        ask(vault, format!("/public/dpp/by-gtin/{gtin}{query}"), None);
    }
    asks
}

/// Every route the two routers serve to anyone is one the comparison asks, or one
/// left out here for a reason, so that a new public route cannot be forgotten.
fn assert_every_public_route_is_asked(answers: &BTreeMap<Ask, Reply>) {
    // Each says that the process is up, and nothing it holds.
    const LEFT_OUT: [&str; 2] = ["/health", "/ready"];
    let routers = [
        (
            Service::Vault,
            include_str!("../../dpp-vault/src/router.rs"),
        ),
        (
            Service::Resolver,
            include_str!("../../dpp-resolver/src/router.rs"),
        ),
    ];
    for (service, source) in routers {
        // The last router `build` makes is the one open to anyone. The vault's
        // authenticated and internal routes are made before it and nested in it.
        let (_, build) = source.split_once("pub fn build(").expect("a build fn");
        let (build, _) = build.split_once(".with_state(state)").expect("its end");
        let (_, public) = build.rsplit_once("Router::new()").expect("a router");
        let routes: Vec<&str> = public
            .split(".route(")
            .skip(1)
            .map(|rest| rest.split('"').nth(1).expect("a path literal"))
            .collect();
        assert!(!routes.is_empty(), "no route read from a router");
        for route in routes {
            if LEFT_OUT.contains(&route) {
                continue;
            }
            // Answered with something at least once, or comparing it says nothing.
            let asked = answers.iter().any(|(ask, reply)| {
                let path = ask.path.split('?').next().expect("a path");
                ask.service == service
                    && reply.status < 400
                    && route.split('/').count() == path.split('/').count()
                    && route
                        .split('/')
                        .zip(path.split('/'))
                        .all(|(r, p)| r.starts_with('{') || r == p)
            });
            assert!(
                asked,
                "the public route {route} is neither compared nor left out with a reason"
            );
        }
    }
}

#[derive(PartialEq)]
struct Reply {
    status: u16,
    /// The headers that carry meaning. Not the request id, which is new each time.
    headers: BTreeMap<String, Vec<String>>,
    body: Vec<u8>,
}

async fn get(http: &reqwest::Client, url: String, accept: Option<&str>) -> Reply {
    // A problem document carries the request's id, which is new each time unless
    // the caller names one, so every read names the same.
    let mut request = http.get(url).header("x-request-id", "node-move");
    if let Some(accept) = accept {
        request = request.header(header::ACCEPT, accept);
    }
    let response = request.send().await.expect("the request is answered");
    let status = response.status().as_u16();
    let mut headers: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for (name, value) in response.headers() {
        let name = name.as_str();
        if matches!(
            name,
            "content-type" | "content-location" | "location" | "link" | "etag" | "cache-control"
        ) || name.starts_with("x-dpp-")
        {
            let value = String::from_utf8_lossy(value.as_bytes()).into_owned();
            headers.entry(name.to_owned()).or_default().push(value);
        }
    }
    Reply {
        status,
        headers,
        body: response.bytes().await.expect("body").to_vec(),
    }
}

/// A resolver in front of `node`.
async fn resolver(node: &Node) -> String {
    let app = dpp_resolver::router::build(dpp_resolver::state::AppState {
        vault_base_url: node.url("/vault"),
        operator_did_url: node.url("/.well-known/did.json"),
        resolver_base_url: DOMAIN.into(),
        cache: dpp_resolver::infra::cache::Cache::new_noop(),
        http: reqwest::Client::new(),
        scan_counter: None,
    });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let address = listener.local_addr().expect("address");
    tokio::spawn(async move { axum::serve(listener, app).await.expect("serve") });
    format!("http://{address}")
}

/// The product groups the node says it loaded a plugin for, and the compliance
/// trust that follows from them.
async fn plugins(node: &Node) -> Vec<String> {
    let mut plugins: Vec<String> = node
        .whole_log()
        .lines()
        .filter_map(|line| serde_json::from_str::<Value>(line).ok())
        .filter(|line| line["fields"]["message"] == "plugin loaded")
        .map(|line| line["fields"]["product_group"].to_string())
        .collect();
    let state = call(
        node,
        Method::GET,
        "/vault/api/v1/node/state",
        None,
        StatusCode::OK,
    )
    .await;
    plugins.push(format!("compliance {}", state["trustMode"]["compliance"]));
    plugins
}

/// Everything about a node that a move has to carry over.
struct Reading {
    answers: BTreeMap<Ask, Reply>,
    did: Reply,
    did_under_identity: Reply,
    backups: BTreeMap<String, Object>,
    snapshots: BTreeMap<String, Reply>,
    plugins: Vec<String>,
}

async fn read(node: &Node, machine: &Machine, s3: &S3, asks: &BTreeSet<Ask>) -> Reading {
    let resolver = resolver(node).await;
    // A redirect is an answer to compare, not one to follow.
    let http = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .expect("client");
    let answers = futures::stream::iter(asks.iter().map(|ask| {
        let url = match ask.service {
            Service::Vault => node.url(&format!("/vault{}", ask.path)),
            Service::Resolver => format!("{resolver}{}", ask.path),
        };
        let http = &http;
        async move {
            let reply = get(http, url, ask.accept).await;
            assert!(reply.status < 500, "{}: {}", ask.name(), reply.status);
            (ask.clone(), reply)
        }
    }))
    .buffer_unordered(16)
    .collect()
    .await;
    Reading {
        answers,
        did: get(&http, node.url("/.well-known/did.json"), None).await,
        did_under_identity: get(&http, node.url("/identity/.well-known/did.json"), None).await,
        backups: s3.objects(&machine.backups).await,
        snapshots: s3.as_a_visitor(&machine.snapshots).await,
        plugins: plugins(node).await,
    }
}

// ── Comparing ───────────────────────────────────────────────────────────────

/// Every compact JWS in `value`, named by where it is.
fn signatures_in(name: &str, value: &Value, found: &mut Vec<(String, String)>) {
    match value {
        Value::String(text) if is_jws(text) => found.push((name.to_owned(), text.clone())),
        Value::Array(items) => {
            for item in items {
                signatures_in(name, item, found);
            }
        }
        Value::Object(fields) => {
            for (field, value) in fields {
                signatures_in(&format!("{name}, {field}"), value, found);
            }
        }
        _ => {}
    }
}

/// The disclosure's signature is served detached from the report it covers.
fn disclosure_signature(answers: &BTreeMap<Ask, Reply>, id: &str) -> (String, String) {
    let body = |part: &str| {
        let ask = Ask {
            service: Service::Vault,
            path: format!("/public/unsold-goods/disclosures/{id}{part}"),
            accept: None,
        };
        &answers[&ask].body
    };
    let detached = String::from_utf8_lossy(body("/jws"));
    let (header, signature) = detached.split_once("..").expect("a detached signature");
    let report = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(body(""));
    (
        "the disclosure".to_owned(),
        format!("{header}.{report}.{signature}"),
    )
}

fn is_jws(text: &str) -> bool {
    let mut parts = text.split('.');
    let header = parts.next().unwrap_or_default();
    parts.count() == 2
        && base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(header)
            .ok()
            .and_then(|bytes| serde_json::from_slice::<Value>(&bytes).ok())
            .is_some_and(|header| header["alg"].is_string())
}

fn reply_differences(piece: &str, name: &str, a: &Reply, b: &Reply, found: &mut Vec<String>) {
    if a.status != b.status {
        found.push(format!("{piece}: {name}: {} became {}", a.status, b.status));
    } else if a.body != b.body {
        found.push(format!("{piece}: {name}: the body differs"));
    }
    if a.headers != b.headers {
        found.push(format!("{piece}: {name}: the headers differ"));
    }
}

fn object_differences<T: PartialEq>(
    piece: &str,
    a: &BTreeMap<String, T>,
    b: &BTreeMap<String, T>,
    found: &mut Vec<String>,
) {
    for key in a.keys().chain(b.keys()).collect::<BTreeSet<_>>() {
        match (a.get(key), b.get(key)) {
            (Some(_), None) => found.push(format!("{piece}: the object {key} is missing")),
            (None, Some(_)) => found.push(format!("{piece}: the object {key} is new")),
            (a, b) if a != b => found.push(format!("{piece}: the object {key} differs")),
            _ => {}
        }
    }
}

/// What differs between `a` and `b`, each difference led by the piece of a node it
/// is laid to. `signed` is every signature A made. No difference is an empty list.
fn differences(a: &Reading, b: &Reading, signed: &[(String, String)]) -> Vec<String> {
    let mut found = Vec::new();
    let other_keys = a.did != b.did || a.did_under_identity != b.did_under_identity;
    reply_differences(KEY_STORE, "the DID document", &a.did, &b.did, &mut found);
    reply_differences(
        KEY_STORE,
        "the DID document under /identity",
        &a.did_under_identity,
        &b.did_under_identity,
        &mut found,
    );
    let document: Value = serde_json::from_slice(&b.did.body).expect("B's DID document");
    for (name, jws) in signed {
        let verifies = dpp_crypto::jws::resolve_verification_key(&document, jws)
            .is_some_and(|key| dpp_crypto::jws::verify_jws(jws, &key).is_ok());
        if !verifies {
            found.push(format!("{KEY_STORE}: {name} does not verify"));
        }
    }
    for (ask, reply) in &a.answers {
        // The vault serves what the database holds. The resolver also checks it
        // against the DID document, so other keys change its answers too.
        let piece = match ask.service {
            Service::Resolver if other_keys => KEY_STORE,
            _ => DATABASE,
        };
        reply_differences(piece, &ask.name(), reply, &b.answers[ask], &mut found);
    }
    object_differences(BACK_UPS, &a.backups, &b.backups, &mut found);
    object_differences(SNAPSHOTS, &a.snapshots, &b.snapshots, &mut found);
    if a.plugins != b.plugins {
        found.push(format!("{PLUGINS}: {:?} became {:?}", a.plugins, b.plugins));
    }
    found
}

#[track_caller]
fn assert_names_only(piece: &str, found: &[String]) {
    let named: BTreeSet<&str> = found
        .iter()
        .filter_map(|difference| difference.split(':').next())
        .collect();
    assert_eq!(
        named,
        BTreeSet::from([piece]),
        "with the {piece} left behind: {found:#?}"
    );
}

// ── The move ────────────────────────────────────────────────────────────────

/// The one pass the node makes over its snapshot outbox, made while it is stopped:
/// a started node waits half a minute before its first.
async fn write_snapshots(machine: &Machine, s3: &S3, app_url: &str) {
    let dal = PgDal::connect(app_url).await.expect("connect");
    let key_store = dpp_identity_service::key_store::open_or_create(
        machine.dir.path().join("keystore.enc"),
        &read_secret(machine.dir.path(), "KEY_STORE_PASSPHRASE"),
    )
    .expect("A's key store");
    let outbox: Arc<dyn SnapshotOutbox> = Arc::new(PgSnapshotOutboxRepo::new(dal.clone()));
    let repo: Arc<dyn PassportRepository> = Arc::new(PgPassportRepo::new(dal.clone()));
    let store: Arc<dyn SnapshotStore> = Arc::new(S3SnapshotStore::new(S3SnapshotConfig {
        endpoint: Some(s3.server.endpoint.clone()),
        bucket: machine.snapshots.clone(),
        access_key_id: s3.server.access_key.clone(),
        secret_access_key: s3.server.secret_key.clone(),
        region: "us-east-1".into(),
    }));
    let identity: Arc<dyn IdentityPort> = Arc::new(LocalIdentityService::new(
        Arc::new(key_store),
        "root".into(),
        DOMAIN.into(),
    ));
    let drained = dpp_node::infra::snapshot_drain::drain_once(
        &outbox,
        &repo,
        &store,
        &identity,
        DOMAIN,
        100,
        &Default::default(),
    )
    .await;
    assert_eq!((drained.retried, drained.exhausted), (0, 0));
    dal.pool().close().await;
}

/// The log of a node that must not start with `piece` left behind.
async fn refusal(machine: &Machine, s3: &S3, piece: &str) -> String {
    let mut node = Node::spawn("", machine.settings(s3));
    let deadline = Instant::now() + Duration::from_secs(30);
    let status = loop {
        if let Some(status) = node.child.try_wait().expect("poll dpp-node") {
            break status;
        }
        assert!(Instant::now() < deadline, "started without the {piece}");
        tokio::time::sleep(Duration::from_millis(20)).await;
    };
    assert!(!status.success());
    node.whole_log()
}

/// A node that is not given its passphrase file does not start, and says which.
async fn assert_does_not_start_without_the_passphrase(machine: &Machine, s3: &S3) {
    fs::remove_file(machine.dir.path().join("secrets/key_store_passphrase"))
        .expect("leave the passphrase behind");
    let log = refusal(machine, s3, "passphrase").await;
    assert!(log.contains("KEY_STORE_PASSPHRASE_FILE"), "{log}");
}

/// A node whose database names a key it does not hold does not start, makes no new
/// key store, and says how to go on without the key: the name it gives for that.
async fn the_key_a_refusal_names(machine: &Machine, s3: &S3) -> String {
    let key_store = machine.dir.path().join("keystore.enc");
    fs::remove_file(&key_store).expect("leave the key store behind");
    let log = refusal(machine, s3, KEY_STORE).await;
    assert!(log.contains("SIGNING_KEY_MISSING"), "{log}");
    assert!(!key_store.exists(), "a refused start made a new key store");
    let (_, named) = log
        .split_once("LOST_SIGNING_KEY=")
        .unwrap_or_else(|| panic!("the refusal names no key: {log}"));
    named.split_whitespace().next().expect("a name").to_owned()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_node_moved_to_other_machines_serves_the_same_public_reads() {
    let dumps = tempfile::tempdir().expect("a folder for the dump");
    let (pg_a, pg_b, s3) = tokio::join!(
        start_pg_raw_mounting(dumps.path()),
        start_pg_raw_mounting(dumps.path()),
        S3::start()
    );

    // ── Node A ──
    let mut a = Machine::first(&s3).await;
    write_secret(a.dir.path(), "DATABASE_URL", &pg_a.app_url);
    let migrated = migrate(&pg_a.admin_url);
    assert!(migrated.status.success(), "{}", printed(&migrated));
    let node_a = a.start(&s3).await;
    let seeded = seed(&node_a).await;
    let asks = public_reads(&seeded);

    let mut signed = Vec::new();
    let mut history = Value::Null;
    for id in &seeded.ids {
        let passport = read_passport(&node_a, id).await;
        signatures_in(&format!("passport {id}"), &passport, &mut signed);
        if *id == seeded.draft {
            let path = format!("/vault/api/v1/dpp/{id}/history");
            history = call(&node_a, Method::GET, &path, None, StatusCode::OK).await;
        }
    }

    let mut before = read(&node_a, &a, &s3, &asks).await;
    let mut again = read(&node_a, &a, &s3, &asks).await;
    // A writes these in the background, so they are read once it is stopped.
    before.snapshots.clear();
    again.snapshots.clear();
    assert_eq!(differences(&before, &again, &signed), Vec::<String>::new());

    // ── Stop A, and write its snapshots ──
    drop(node_a);
    write_snapshots(&a, &s3, &pg_a.app_url).await;
    before.snapshots = s3.as_a_visitor(&a.snapshots).await;

    assert_every_public_route_is_asked(&before.answers);
    assert!(!before.backups.is_empty(), "A wrote no back-up copy");
    assert!(!before.snapshots.is_empty(), "A wrote no snapshot");
    for (key, reply) in &before.snapshots {
        assert_eq!(reply.status, 200, "a visitor cannot read {key}");
    }
    signed.push(disclosure_signature(&before.answers, &seeded.disclosure));
    for (key, object) in &before.snapshots {
        if let Ok(snapshot) = serde_json::from_slice(&object.body) {
            signatures_in(&format!("snapshot {key}"), &snapshot, &mut signed);
        }
    }
    assert!(
        signed.iter().any(|(name, _)| name.starts_with("snapshot ")),
        "no snapshot carries a signature"
    );
    let keys_used: BTreeSet<String> = signed
        .iter()
        .map(|(_, jws)| jws.split('.').next().expect("a header").to_owned())
        .collect();
    assert!(keys_used.len() > 1, "no signature needs the archived key");

    // ── Move ──
    let dump = format!("{MOUNTED_FOLDER}/node.dump");
    run_in(
        &pg_a,
        &["pg_dump", "-U", "postgres", "-Fc", "-f", &dump, "odal"],
    )
    .await;
    run_in(
        &pg_b,
        &[
            "pg_restore",
            "-U",
            "postgres",
            "--exit-on-error",
            "-d",
            "odal",
            &dump,
        ],
    )
    .await;
    // Beside it, what the cases that leave a piece behind run on.
    for database in ["without_key_store", "without_plugins"] {
        let clone = ["createdb", "-U", "postgres", "-T", "odal", database];
        run_in(&pg_b, &clone).await;
    }
    run_in(&pg_b, &["createdb", "-U", "postgres", "without_database"]).await;

    let backups = s3.bucket("backups").await;
    let snapshots = s3.public_bucket().await;
    s3.copy(&a.backups, &backups).await;
    s3.copy(&a.snapshots, &snapshots).await;

    let on_b = |database: &str| a.moved(&beside(&pg_b.app_url, database), &backups, &snapshots);
    let b = on_b("odal");
    let mut without_key_store = on_b("without_key_store");
    let without_plugins = on_b("without_plugins");
    let without_database = on_b("without_database");
    let without_passphrase = on_b("odal");
    // A's machine is gone: nothing below may lean on it.
    a.dir = tempfile::tempdir().expect("an empty folder");

    let current = printed(&migrate(&beside(&pg_b.admin_url, "odal")));
    assert!(current.contains("the schema is current"), "{current}");

    // ── B, and B with one piece left behind ──
    fs::remove_dir_all(without_plugins.dir.path().join("plugins"))
        .expect("leave the plugins behind");
    fs::create_dir(without_plugins.dir.path().join("plugins")).expect("an empty folder");
    let migrated = migrate(&beside(&pg_b.admin_url, "without_database"));
    assert!(migrated.status.success(), "{}", printed(&migrated));

    without_key_store.lost_key = Some(the_key_a_refusal_names(&without_key_store, &s3).await);
    let case = async |machine: &Machine| {
        let node = machine.start(&s3).await;
        let reading = read(&node, machine, &s3, &asks).await;
        (node, reading)
    };
    let ((node_b, after), (keyless, key_store), (_, plugins), (_, database), ()) = tokio::join!(
        case(&b),
        case(&without_key_store),
        case(&without_plugins),
        case(&without_database),
        assert_does_not_start_without_the_passphrase(&without_passphrase, &s3),
    );
    assert_eq!(differences(&before, &after, &signed), Vec::<String>::new());
    assert_names_only(KEY_STORE, &differences(&before, &key_store, &signed));
    assert_names_only(PLUGINS, &differences(&before, &plugins, &signed));
    assert_names_only(DATABASE, &differences(&before, &database, &signed));

    // No public read of the node comes from a bucket, so a bucket left empty is
    // compared without starting another node.
    let empty = s3.bucket("empty").await;
    let after = Reading {
        backups: s3.objects(&empty).await,
        ..after
    };
    assert_names_only(BACK_UPS, &differences(&before, &after, &signed));
    let after = Reading {
        backups: s3.objects(&backups).await,
        snapshots: s3.as_a_visitor(&empty).await,
        ..after
    };
    assert_names_only(SNAPSHOTS, &differences(&before, &after, &signed));
    // Every object is there, but the bucket's public-read policy was left behind.
    let private = s3.bucket("private").await;
    s3.copy(&snapshots, &private).await;
    let after = Reading {
        snapshots: s3.as_a_visitor(&private).await,
        ..after
    };
    assert_eq!(after.snapshots.len(), before.snapshots.len());
    assert_names_only(SNAPSHOTS, &differences(&before, &after, &signed));

    // ── The key given up as lost: a passport is signed again by publishing it again ──
    let path = format!("/vault/api/v1/dpp/{}/suspend", seeded.first);
    let reason = Some(json!({ "reason": "its signing key is lost" }));
    call(&keyless, Method::POST, &path, reason, StatusCode::OK).await;
    publish(&keyless, &seeded.first).await;
    let http = reqwest::Client::new();
    let url = format!("{}/dpp/{}", resolver(&keyless).await, seeded.first);
    let reply = get(&http, url, Some("application/json")).await;
    assert_eq!(reply.status, 200, "signed again, and still refused");
    // That is the last thing it signed, although other passports were first published
    // later, so it starts without being told of the loss once more.
    drop(keyless);
    without_key_store.lost_key = None;
    without_key_store.start(&s3).await;

    // ── B works ──
    let published = publish(&node_b, &seeded.draft).await;
    let document: Value = serde_json::from_slice(&after.did.body).expect("B's DID document");
    let mut new = Vec::new();
    signatures_in("the draft published on B", &published, &mut new);
    assert!(!new.is_empty(), "B signed nothing");
    for (name, jws) in new {
        let key = dpp_crypto::jws::resolve_verification_key(&document, &jws)
            .unwrap_or_else(|| panic!("{name}: B's DID document names no key for it"));
        assert!(
            dpp_crypto::jws::verify_jws(&jws, &key).is_ok(),
            "{name} does not verify"
        );
    }
    let path = format!("/vault/api/v1/dpp/{}/history", seeded.draft);
    let now = call(&node_b, Method::GET, &path, None, StatusCode::OK).await;
    let (then, now) = (
        history.as_array().expect("A's entries"),
        now.as_array().expect("B's entries"),
    );
    assert!(!then.is_empty() && now.len() > then.len());
    assert!(
        &now[..then.len()] == then.as_slice(),
        "A's entries come first"
    );
}
