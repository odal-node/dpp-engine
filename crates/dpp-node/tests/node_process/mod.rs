//! A real `dpp-node` process, for the suites that start the binary rather than build
//! its router: what they test is `main` putting the parts together.
//!
//! It is started with nothing but the variables a deployment sets, from an empty
//! directory so no `.env` leaks in.

// Each suite uses its own part of this.
#![allow(dead_code)]

#[cfg(feature = "core-plugin-tests")]
pub mod core_plugins;

use std::fs;
use std::net::{TcpListener, UdpSocket};
use std::path::PathBuf;
use std::process::{Child, Command, Output, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant};

use reqwest::{Method, StatusCode};
use serde_json::{Value, json};

/// The local admin every node here is started with. Its password is new each time.
pub const ADMIN_USER: &str = "node-process-admin";

/// A port for a node to listen on.
///
/// Not one the system hands out. A node opens its port about a second after it is
/// started, and until then the system gives the same number to any connection a test
/// opens. These are below the numbers it uses for that. Each test process begins the
/// search at a place of its own, and tries a number once. Two processes can still come
/// to the same number, so it is given out with a claim on it, held for as long as the
/// node may listen there.
fn free_port() -> (u16, UdpSocket) {
    const PORTS: std::ops::Range<u32> = 10_000..20_000;
    static TRIED: AtomicU32 = AtomicU32::new(0);
    let from = std::process::id().wrapping_mul(16);
    let count = PORTS.end - PORTS.start;
    std::iter::repeat_with(|| TRIED.fetch_add(1, Ordering::Relaxed))
        .take(count as usize)
        .map(|nth| (PORTS.start + from.wrapping_add(nth) % count) as u16)
        .find_map(|port| Some((port, claim(port)?)))
        .expect("a free port")
}

/// Claim `port` against every other test process, if nothing listens on it.
///
/// The claim is the UDP port of the same number. A node uses only the TCP one, one
/// process at a time can hold it, and the system takes it back when that process ends.
/// Without it, two tests that both found the port free started a node each, and the one
/// whose node could not listen talked to the other's.
pub fn claim(port: u16) -> Option<UdpSocket> {
    let claim = UdpSocket::bind(("0.0.0.0", port)).ok()?;
    TcpListener::bind(("0.0.0.0", port)).ok()?;
    Some(claim)
}

/// The key store a release left beside its dump, and the DID its signatures name.
///
/// Releases captured before the script kept the store have none. The DID is
/// read from the stored signatures rather than recorded a second time: a
/// signature's `kid` is `<did>#<key id>`, and a DID document is only found for
/// it when the upgraded node is configured with the same `did:web` host, as an
/// operator upgrading in place is.
pub struct FixtureIdentity {
    pub store: PathBuf,
    pub passphrase: String,
    pub did_web_base_url: String,
}

/// What a node is started with beyond the database and the defaults.
#[derive(Default)]
pub struct Settings<'a> {
    /// The key store and DID of an earlier release.
    pub identity: Option<&'a FixtureIdentity>,
    /// Further variables. One named here replaces the default.
    pub env: Vec<(&'static str, String)>,
}

/// A `dpp-node` process started the way a deployment starts one.
pub struct Node {
    pub child: Child,
    pub base: String,
    pub admin_password: String,
    _port: UdpSocket,
    dir: tempfile::TempDir,
    pub http: reqwest::Client,
}

impl Node {
    /// Migrate the database, then start the binary against it and wait until it reports
    /// ready. The two are separate, as in the Compose file: the node is never given
    /// the login that may change the schema.
    pub async fn start(app_url: &str, admin_url: &str) -> Node {
        Node::start_with(app_url, admin_url, Settings::default()).await
    }

    /// As `start`, with `settings`.
    pub async fn start_with(app_url: &str, admin_url: &str, settings: Settings<'_>) -> Node {
        let migrated = migrate(admin_url);
        assert!(migrated.status.success(), "{}", printed(&migrated));
        let mut node = Node::spawn(app_url, settings);
        node.wait_ready().await;
        node
    }

    /// Start the binary and do not wait for it. Given `DATABASE_MIGRATE_URL` in
    /// `settings`, the node migrates the database itself. A key store given there is
    /// copied into the node's own temporary directory first, so nothing a node does can
    /// rewrite the committed file.
    pub fn spawn(app_url: &str, settings: Settings<'_>) -> Node {
        let dir = tempfile::tempdir().expect("node dir");
        let (port, claim) = free_port();
        let base = format!("http://127.0.0.1:{port}");
        let admin_password = uuid::Uuid::new_v4().to_string();
        fs::create_dir(dir.path().join("plugins")).expect("plugins dir");
        let log = fs::File::create(dir.path().join("node.log")).expect("node log");
        let key_store = dir.path().join("keystore.enc");
        let (passphrase, did_web_base_url) = match settings.identity {
            Some(identity) => {
                fs::copy(&identity.store, &key_store).expect("copy the fixture's key store");
                (
                    identity.passphrase.clone(),
                    identity.did_web_base_url.clone(),
                )
            }
            None => (uuid::Uuid::new_v4().to_string(), base.clone()),
        };
        let child = Command::new(env!("CARGO_BIN_EXE_dpp-node"))
            .current_dir(dir.path())
            .env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap_or_default())
            .env("DATABASE_URL", app_url)
            .env("KEY_STORE_PATH", &key_store)
            .env("KEY_STORE_PASSPHRASE", passphrase)
            .env("DID_WEB_BASE_URL", did_web_base_url)
            .env("RESOLVER_BASE_URL", "http://127.0.0.1:1")
            .env("PORT", port.to_string())
            .env("NODE_PORT", port.to_string())
            .env("METRICS_ADDR", "")
            .env("PLUGINS_DIR", dir.path().join("plugins"))
            .env("ADMIN_USERNAME", ADMIN_USER)
            .env("ADMIN_PASSWORD", &admin_password)
            .envs(settings.env)
            .stdin(Stdio::null())
            .stdout(log.try_clone().expect("node log"))
            .stderr(log)
            .spawn()
            .expect("spawn dpp-node");
        Node {
            child,
            base,
            admin_password,
            _port: claim,
            dir,
            http: reqwest::Client::new(),
        }
    }

    pub async fn wait_ready(&mut self) {
        let deadline = Instant::now() + Duration::from_secs(60);
        loop {
            if let Some(status) = self.child.try_wait().expect("poll dpp-node") {
                panic!("dpp-node exited during boot ({status}):\n{}", self.log());
            }
            // Each probe is bounded, so a connection that hangs cannot carry the
            // loop past its deadline.
            if let Ok(resp) = self
                .http
                .get(self.url("/vault/ready"))
                .timeout(Duration::from_secs(5))
                .send()
                .await
                && resp.status().is_success()
            {
                return;
            }
            assert!(
                Instant::now() < deadline,
                "dpp-node was not ready within 60s:\n{}",
                self.log()
            );
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
    }

    pub fn url(&self, path: &str) -> String {
        format!("{}{path}", self.base)
    }

    /// The tail of the node's own output, for a failure message.
    pub fn log(&self) -> String {
        let log = fs::read_to_string(self.dir.path().join("node.log")).unwrap_or_default();
        let lines: Vec<&str> = log.lines().collect();
        lines[lines.len().saturating_sub(40)..].join("\n")
    }

    /// A request as the local admin.
    pub async fn admin(
        &self,
        method: Method,
        path: &str,
        body: Option<Value>,
    ) -> (StatusCode, Value) {
        let request = self
            .http
            .request(method.clone(), self.url(path))
            .basic_auth(ADMIN_USER, Some(&self.admin_password));
        self.send(request, &method, path, body).await
    }

    /// What a node must know about its operator before it publishes.
    pub async fn state_the_operator(&self) {
        for (method, path, body) in [
            (
                Method::PATCH,
                "/vault/api/v1/operator",
                json!({
                    "legalName": "Example GmbH",
                    "contactEmail": "dpp@example.com",
                    "address": "Example Str. 1, Berlin",
                    "country": "DE",
                    "responsibility": { "role": "manufacturer", "basis": "marketSurveillanceArt4" },
                }),
            ),
            (
                Method::POST,
                "/vault/api/v1/facilities",
                json!({
                    "name": "Default Plant",
                    "identifierScheme": "gln",
                    "identifierValue": "4012345000009",
                    "country": "DE",
                    "isDefault": true,
                }),
            ),
            (
                Method::POST,
                "/vault/api/v1/operator-identifiers",
                json!({ "scheme": "lei", "value": "529900T8BM49AURSDO55", "isPrimary": true }),
            ),
        ] {
            let (status, answer) = self.admin(method, path, Some(body)).await;
            assert!(status.is_success(), "{path}: {status} {answer}");
        }
    }

    /// A request with an API key.
    pub async fn with_key(
        &self,
        key: &str,
        method: Method,
        path: &str,
        body: Option<Value>,
    ) -> (StatusCode, Value) {
        let request = self
            .http
            .request(method.clone(), self.url(path))
            .bearer_auth(key);
        self.send(request, &method, path, body).await
    }

    /// Whatever else an upgrade may legitimately change, a server error is
    /// never one of them, so every request here fails on a 5xx.
    async fn send(
        &self,
        request: reqwest::RequestBuilder,
        method: &Method,
        path: &str,
        body: Option<Value>,
    ) -> (StatusCode, Value) {
        let request = match body {
            Some(body) => request.json(&body),
            None => request,
        };
        let response = request.send().await.expect("request reaches the node");
        let status = response.status();
        let text = response.text().await.expect("response body");
        assert!(
            !status.is_server_error(),
            "{method} {path} returned {status}: {text}\n--- node log ---\n{}",
            self.log()
        );
        (status, serde_json::from_str(&text).unwrap_or(Value::Null))
    }
}

impl Drop for Node {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// `dpp-node migrate`, given the one variable the Compose file gives it.
pub fn migrate(admin_url: &str) -> Output {
    let dir = tempfile::tempdir().expect("an empty directory");
    Command::new(env!("CARGO_BIN_EXE_dpp-node"))
        .arg("migrate")
        .current_dir(dir.path())
        .env_clear()
        .env("DATABASE_MIGRATE_URL", admin_url)
        .stdin(Stdio::null())
        .output()
        .expect("run dpp-node migrate")
}

pub fn printed(output: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}
