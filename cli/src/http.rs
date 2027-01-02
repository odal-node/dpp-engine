//! HTTP client wrapper (`OdalClient`) that authenticates to the node with an
//! API key (`Bearer`) or the local-admin credential (`Basic`).

use anyhow::Result;
use base64::Engine;
use reqwest::{Client, StatusCode, header::AUTHORIZATION};

/// How long one evidence upload may take end to end. A 25 MiB file in 120
/// seconds needs about 213 KiB/s. Every other request keeps the client's
/// 10-second limit.
const EVIDENCE_UPLOAD_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(120);

/// How long one archive may take to arrive. It holds every document of its period, each
/// up to 25 MiB, so it can be gigabytes.
const ARCHIVE_DOWNLOAD_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(60 * 60);

/// The `--idempotency-key` value for this invocation, set once from the parsed
/// arguments in `main`.
///
/// A process global rather than a threaded parameter, following
/// `config::set_active_profile_override`: `load_client()` has forty-odd call
/// sites and takes no arguments, and a flag that is fixed for the life of the
/// process is exactly what that idiom is for.
static IDEMPOTENCY_KEY: std::sync::OnceLock<Option<String>> = std::sync::OnceLock::new();

/// Record the `--idempotency-key` flag. Called once, from `main`.
pub fn set_idempotency_key(key: Option<String>) {
    IDEMPOTENCY_KEY.get_or_init(|| key.filter(|s| !s.trim().is_empty()));
}

/// The key for this invocation, if one was given.
pub fn idempotency_key() -> Option<&'static str> {
    IDEMPOTENCY_KEY.get()?.as_deref()
}

/// The key for one item of a multi-item command, or `None` when no key was
/// given.
///
/// A bulk import creates many passports from one invocation, and sending the
/// same key for each would be wrong twice over: the second row would be refused
/// as a reused key with a different body, and if it were not, every row after
/// the first would replay row one's response. Suffixing the index makes each
/// row its own idempotent request — so re-running a partially-failed import
/// skips exactly the rows that landed.
///
/// This relies on the row order being stable across runs, which it is: rows are
/// created in file order.
fn indexed_idempotency_key(index: usize) -> Option<String> {
    idempotency_key().map(|k| format!("{k}#{index}"))
}

/// The node's definite no to a write. It stored nothing, so whoever sends something
/// else next starts afresh. Any other failure leaves that open.
#[derive(Debug)]
pub struct Refused(String);

impl std::fmt::Display for Refused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Refused {}

/// The error for a write the node answered with `status`, which is no success.
pub fn write_failed(what: &str, status: StatusCode, body: &str) -> anyhow::Error {
    let said = format!("{what}: {}", describe_error(status, body));
    // A conflict can be the same request, still running.
    if status.is_client_error() && status != StatusCode::CONFLICT {
        Refused(said).into()
    } else {
        anyhow::anyhow!(said)
    }
}

/// A request that got no answer: nothing is listening, the name did not
/// resolve, or the node took too long.
///
/// One type so every command says the same thing. Before it, `bootstrap` said
/// "could not reach the node", `whoami` printed the HTTP library's own
/// `error sending request for url` with its cause chain, and `status` printed a
/// bare "unreachable". Each also suggested `odal up`, which starts a **local**
/// stack, whether or not the profile named a local node.
#[derive(Debug)]
pub struct NodeUnreachable {
    origin: String,
    reason: String,
    /// Whether the node is on this machine, which decides what is worth
    /// suggesting.
    local: bool,
    /// No connection was made, so the request never left this machine. A timeout
    /// once connected may come after the node acted on it.
    sent_nothing: bool,
}

impl NodeUnreachable {
    /// `None` for a transport error that is not "no answer" — a body that would
    /// not decode, a redirect loop — which is reported as it came.
    fn from_transport(e: &reqwest::Error) -> Option<Self> {
        if !(e.is_connect() || e.is_timeout()) {
            return None;
        }
        let url = e.url()?;
        Some(Self {
            origin: url.origin().ascii_serialization(),
            reason: transport_reason(e),
            local: is_loopback(url),
            sent_nothing: e.is_connect(),
        })
    }
}

/// Whether a request that failed with `e`, an error from sending it, may still have
/// reached the node. Only a failed connection sent nothing; a timeout or a dropped
/// connection can come after the node acted on the request.
pub fn may_have_reached_the_node(e: &anyhow::Error) -> bool {
    !e.downcast_ref::<NodeUnreachable>()
        .is_some_and(|unreachable| unreachable.sent_nothing)
}

/// Whether this invocation was given an `--idempotency-key`.
pub fn idempotency_key_given() -> bool {
    idempotency_key().is_some()
}

impl std::fmt::Display for NodeUnreachable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "could not reach the node at {} ({}). ",
            self.origin, self.reason
        )?;
        if self.local {
            write!(f, "Is it running? Start the local stack with `odal up`.")
        } else {
            write!(
                f,
                "Check the node URL in this profile (`odal profile show`) and that this machine can reach it."
            )
        }
    }
}

impl std::error::Error for NodeUnreachable {}

/// Why there was no answer, in a few words, read from the error's cause chain.
fn transport_reason(e: &reqwest::Error) -> String {
    if e.is_timeout() {
        return "timed out".to_owned();
    }
    let refused = std::iter::successors(Some(e as &(dyn std::error::Error + 'static)), |err| {
        err.source()
    })
    .any(|err| {
        err.downcast_ref::<std::io::Error>()
            .is_some_and(|io| io.kind() == std::io::ErrorKind::ConnectionRefused)
    });
    if refused {
        return "connection refused".to_owned();
    }
    // The outermost message is reqwest's own, and it appends the request URL, so
    // a host name such as `tls.example.com` would match the keywords below. Only
    // the sources under it are read for the reason.
    let causes: Vec<String> =
        std::iter::successors(std::error::Error::source(e), |err| err.source())
            .map(|err| err.to_string())
            .collect();
    reason_from_causes(&causes)
}

/// The reason for [`transport_reason`], from the messages of the error's causes,
/// outermost first.
///
/// A TLS handshake failure (expired, untrusted or wrong-host certificate) is a
/// connect error, and the TLS library's cause ("invalid peer certificate:
/// Expired") is the one part an operator can act on, so it is kept. Matching is
/// on the lowercased text; the message shown keeps its original case.
fn reason_from_causes(causes: &[String]) -> String {
    let lowered: Vec<String> = causes.iter().map(|c| c.to_ascii_lowercase()).collect();
    let mentions = |words: &[&str]| {
        lowered
            .iter()
            .any(|cause| words.iter().any(|word| cause.contains(word)))
    };
    let innermost = causes.last().map(|c| c.trim()).unwrap_or_default();

    if mentions(&["certificate"]) {
        format!("TLS certificate rejected: {innermost}")
    } else if mentions(&["tls", "handshake"]) {
        format!("TLS handshake failed: {innermost}")
    } else if mentions(&["dns", "lookup"]) {
        "DNS lookup failed".to_owned()
    } else if innermost.is_empty() {
        "connection failed".to_owned()
    } else {
        format!("connection failed: {innermost}")
    }
}

/// `send`, reporting a request that got no answer as [`NodeUnreachable`]
/// instead of the HTTP library's own error.
trait SendToNode {
    async fn send_to_node(self) -> Result<reqwest::Response>;
}

impl SendToNode for reqwest::RequestBuilder {
    async fn send_to_node(self) -> Result<reqwest::Response> {
        self.send()
            .await
            .map_err(|e| match NodeUnreachable::from_transport(&e) {
                Some(unreachable) => anyhow::Error::new(unreachable),
                None => anyhow::Error::new(e),
            })
    }
}

/// Shared HTTP client wrapper that authenticates with the vault via an
/// `Authorization` header.
///
/// The scheme is part of the credential, not an implementation detail: the
/// node routes by scheme and will only try the API-key providers for `Bearer`
/// and the local-admin provider for `Basic`. Sending the local-admin
/// credential as `Bearer` authenticates as nothing at all. (There is no
/// unsigned/dev-JWT fallback: the node accepts only real API keys and
/// local-admin Basic auth.)
pub struct OdalClient {
    inner: Client,
    /// Complete `Authorization` header value, scheme included.
    authorization: String,
}

impl OdalClient {
    pub fn new(api_key: impl Into<String>) -> Self {
        Self {
            inner: Client::builder()
                .timeout(std::time::Duration::from_secs(10))
                .build()
                .unwrap(),
            authorization: format!("Bearer {}", api_key.into()),
        }
    }

    /// Build a client that authenticates with the node's **local admin**
    /// credential — `Authorization: Basic base64(user:pass)`, which the node's
    /// `LocalAuthProvider` accepts. Used during first-run setup before any API
    /// key exists.
    pub fn with_local_admin(user: &str, pass: &str) -> Self {
        let token =
            base64::engine::general_purpose::STANDARD.encode(format!("{user}:{pass}").as_bytes());
        Self {
            inner: Client::builder()
                .timeout(std::time::Duration::from_secs(10))
                .build()
                .unwrap(),
            authorization: format!("Basic {token}"),
        }
    }

    /// GET `url` with the client's credential. Returns the response body as a string.
    pub async fn get(&self, url: &str) -> Result<(StatusCode, String)> {
        let resp = self
            .inner
            .get(url)
            .header(AUTHORIZATION, &self.authorization)
            .send_to_node()
            .await?;
        let status = resp.status();
        let body = resp.text().await?;
        Ok((status, body))
    }

    /// GET an archive with the client's credential. Returns its bytes unchanged.
    pub async fn get_archive(&self, url: &str) -> Result<(StatusCode, Vec<u8>)> {
        let resp = self.archive_request(url).send_to_node().await?;
        let status = resp.status();
        let body = resp.bytes().await?.to_vec();
        Ok((status, body))
    }

    fn archive_request(&self, url: &str) -> reqwest::RequestBuilder {
        self.inner
            .get(url)
            .timeout(ARCHIVE_DOWNLOAD_TIMEOUT)
            .header(AUTHORIZATION, &self.authorization)
    }

    /// POST JSON `payload` to `url` with the client's credential.
    pub async fn post_json(
        &self,
        url: &str,
        payload: &serde_json::Value,
    ) -> Result<(StatusCode, String)> {
        let resp = self
            .inner
            .post(url)
            .header(AUTHORIZATION, &self.authorization)
            .json(payload)
            .send_to_node()
            .await?;
        let status = resp.status();
        let body = resp.text().await?;
        Ok((status, body))
    }

    /// POST JSON `payload` to a route that **creates** something, carrying the
    /// invocation's `--idempotency-key` when one was given.
    ///
    /// Deliberately a separate method rather than a flag on [`Self::post_json`].
    /// The node refuses a key on a route that is idempotent by shape — a `400`,
    /// not a silent no-op — so sending it on every POST would break `validate`,
    /// `publish` and every lifecycle transition. Which routes accept one is a
    /// property of the route, so the call site is where it belongs.
    pub async fn post_json_creating(
        &self,
        url: &str,
        payload: &serde_json::Value,
    ) -> Result<(StatusCode, String)> {
        self.post_json_keyed(url, payload, idempotency_key().map(str::to_owned))
            .await
    }

    /// As [`Self::post_json_creating`], under a key of the caller's own: the console
    /// makes many things in one invocation.
    pub async fn post_json_creating_as(
        &self,
        url: &str,
        payload: &serde_json::Value,
        key: &str,
    ) -> Result<(StatusCode, String)> {
        self.post_json_keyed(url, payload, Some(key.to_owned()))
            .await
    }

    /// As [`Self::post_json_creating`], for one item of a multi-item command —
    /// each row of a bulk import gets its own derived key.
    pub async fn post_json_creating_indexed(
        &self,
        url: &str,
        payload: &serde_json::Value,
        index: usize,
    ) -> Result<(StatusCode, String)> {
        self.post_json_keyed(url, payload, indexed_idempotency_key(index))
            .await
    }

    async fn post_json_keyed(
        &self,
        url: &str,
        payload: &serde_json::Value,
        key: Option<String>,
    ) -> Result<(StatusCode, String)> {
        let mut request = self
            .inner
            .post(url)
            .header(AUTHORIZATION, &self.authorization)
            .json(payload);
        if let Some(key) = key {
            request = request.header("Idempotency-Key", key);
        }
        let resp = request.send_to_node().await?;
        let status = resp.status();
        let body = resp.text().await?;
        Ok((status, body))
    }

    /// POST raw JSON `bytes` to `url` with the client's credential, sent verbatim (no
    /// reserialisation) — so a server-side content check sees exactly what
    /// was on disk.
    pub async fn post_bytes(&self, url: &str, bytes: Vec<u8>) -> Result<(StatusCode, String)> {
        let resp = self
            .inner
            .post(url)
            .header(AUTHORIZATION, &self.authorization)
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .body(bytes)
            .send_to_node()
            .await?;
        let status = resp.status();
        let body = resp.text().await?;
        Ok((status, body))
    }

    /// POST with an empty body to `url` with the client's credential — for endpoints
    /// that take no request payload.
    pub async fn post_empty(&self, url: &str) -> Result<(StatusCode, String)> {
        self.post_empty_inner(url, None).await
    }

    /// As [`Self::post_empty`], for a bodyless route that **creates** something,
    /// carrying the invocation's `--idempotency-key` when one was given.
    ///
    /// The same split as [`Self::post_json`] / [`Self::post_json_creating`], and
    /// it exists for the same reason: whether a key may be sent is a property of
    /// the route, so the call site decides. Without this, a bodyless create had
    /// no way to send one at all — `post_empty` was the only option and it
    /// attaches no header, so `--idempotency-key` was silently dropped on every
    /// such route.
    ///
    /// Safe to key precisely because the body is empty. The node fingerprints
    /// the raw body under `RoutePolicy::verbatim()`, and an empty body is
    /// byte-identical on every retry — unlike [`Self::upload_file`], whose
    /// multipart boundary changes per request and so cannot be keyed at all.
    pub async fn post_empty_creating(&self, url: &str) -> Result<(StatusCode, String)> {
        self.post_empty_inner(url, idempotency_key().map(str::to_owned))
            .await
    }

    async fn post_empty_inner(
        &self,
        url: &str,
        key: Option<String>,
    ) -> Result<(StatusCode, String)> {
        let mut request = self
            .inner
            .post(url)
            .header(AUTHORIZATION, &self.authorization);
        if let Some(key) = key {
            request = request.header("Idempotency-Key", key);
        }
        let resp = request.send_to_node().await?;
        let status = resp.status();
        let body = resp.text().await?;
        Ok((status, body))
    }

    /// PUT JSON `payload` to `url` with the client's credential.
    pub async fn put_json(
        &self,
        url: &str,
        payload: &serde_json::Value,
    ) -> Result<(StatusCode, String)> {
        let resp = self
            .inner
            .put(url)
            .header(AUTHORIZATION, &self.authorization)
            .json(payload)
            .send_to_node()
            .await?;
        let status = resp.status();
        let body = resp.text().await?;
        Ok((status, body))
    }

    /// PATCH JSON `payload` to `url` with the client's credential.
    pub async fn patch_json(
        &self,
        url: &str,
        payload: &serde_json::Value,
    ) -> Result<(StatusCode, String)> {
        let resp = self
            .inner
            .patch(url)
            .header(AUTHORIZATION, &self.authorization)
            .json(payload)
            .send_to_node()
            .await?;
        let status = resp.status();
        let body = resp.text().await?;
        Ok((status, body))
    }

    /// DELETE `url` with the client's credential.
    pub async fn delete(&self, url: &str) -> Result<(StatusCode, String)> {
        let resp = self
            .inner
            .delete(url)
            .header(AUTHORIZATION, &self.authorization)
            .send_to_node()
            .await?;
        let status = resp.status();
        let body = resp.text().await?;
        Ok((status, body))
    }

    /// Upload a file as `multipart/form-data` (field name `file`) to `url` with
    /// the client's credential — the shape the integrator's
    /// `POST /api/v1/import/{product group}` expects. The filename is preserved so the
    /// server can detect CSV vs XLSX.
    ///
    /// # No `Idempotency-Key`, deliberately
    ///
    /// The route accepts one, but this client cannot usefully send it.
    /// `reqwest::multipart::Form` mints a fresh boundary per request, and the
    /// node fingerprints the **raw** body — so two attempts at the same upload
    /// differ in bytes and the retry would be refused as a reused key with a
    /// different body. Attaching one here would turn a retryable failure into a
    /// guaranteed `422`.
    ///
    /// A client that controls its own encoding can reuse a boundary and get the
    /// protection; this one cannot without hand-rolling multipart.
    pub async fn upload_file(
        &self,
        url: &str,
        filename: &str,
        bytes: Vec<u8>,
    ) -> Result<(StatusCode, String)> {
        let part = reqwest::multipart::Part::bytes(bytes).file_name(filename.to_owned());
        let form = reqwest::multipart::Form::new().part("file", part);
        let resp = self
            .inner
            .post(url)
            .header(AUTHORIZATION, &self.authorization)
            .multipart(form)
            .send_to_node()
            .await?;
        let status = resp.status();
        let body = resp.text().await?;
        Ok((status, body))
    }

    /// Attach a document to a discard record: a `kind` part, optional `units`
    /// and `grams` counts, then the `file` part. Carries no idempotency key, for
    /// the reason [`Self::upload_file`] gives: a fresh boundary per request.
    pub async fn upload_evidence(
        &self,
        url: &str,
        kind: &str,
        filename: &str,
        bytes: Vec<u8>,
        units: Option<u64>,
        grams: Option<u64>,
    ) -> Result<(StatusCode, String)> {
        let part = reqwest::multipart::Part::bytes(bytes).file_name(filename.to_owned());
        let mut form = reqwest::multipart::Form::new().text("kind", kind.to_owned());
        if let Some(units) = units {
            form = form.text("units", units.to_string());
        }
        if let Some(grams) = grams {
            form = form.text("grams", grams.to_string());
        }
        let form = form.part("file", part);
        let resp = self
            .inner
            .post(url)
            .timeout(EVIDENCE_UPLOAD_TIMEOUT)
            .header(AUTHORIZATION, &self.authorization)
            .multipart(form)
            .send_to_node()
            .await?;
        let status = resp.status();
        let body = resp.text().await?;
        Ok((status, body))
    }

    /// Upload a signed plugin as `multipart/form-data` — a `wasm` file part
    /// (filename preserved so the node can derive the product group) plus a `sig` part
    /// carrying the detached Ed25519 signature. Mirrors `POST /api/v1/plugins`.
    ///
    /// # No `Idempotency-Key`, deliberately
    ///
    /// `POST /api/v1/plugins` is in the node's keyed set, so unlike most routes
    /// it would accept one — but for the same reason [`Self::upload_file`]
    /// cannot send one, neither can this. `reqwest::multipart::Form` mints a
    /// fresh boundary per request and the node fingerprints the raw body, so a
    /// retry differs in bytes and would be refused as a reused key with a
    /// changed body: a retryable failure turned into a guaranteed rejection.
    ///
    /// Stated here rather than left to be re-derived, because the absence of a
    /// key on a keyed route otherwise reads as the oversight it was on
    /// `POST /api/v1/dpp/{dppId}/evidence`.
    pub async fn install_plugin(
        &self,
        url: &str,
        wasm_filename: &str,
        wasm: Vec<u8>,
        sig: Vec<u8>,
    ) -> Result<(StatusCode, String)> {
        let wasm_part = reqwest::multipart::Part::bytes(wasm).file_name(wasm_filename.to_owned());
        let sig_part = reqwest::multipart::Part::bytes(sig);
        let form = reqwest::multipart::Form::new()
            .part("wasm", wasm_part)
            .part("sig", sig_part);
        let resp = self
            .inner
            .post(url)
            .header(AUTHORIZATION, &self.authorization)
            .multipart(form)
            .send_to_node()
            .await?;
        let status = resp.status();
        let body = resp.text().await?;
        Ok((status, body))
    }

    /// GET `url` without auth (used for public health endpoints).
    pub async fn get_public(&self, url: &str) -> Result<(StatusCode, String)> {
        let resp = self.inner.get(url).send_to_node().await?;
        let status = resp.status();
        let body = resp.text().await?;
        Ok((status, body))
    }
}

/// A client for the ports of this machine's own containers: no credential, no proxy
/// whatever the shell names, and little patience, because it is asked again and again.
pub fn local_client() -> Client {
    Client::builder()
        .timeout(std::time::Duration::from_secs(2))
        .no_proxy()
        .build()
        .unwrap()
}

/// Load the active profile and build an authenticated client from its API
/// key — the standard startup glue every stateless command and console menu
/// action needs before it can talk to the node.
pub fn load_client() -> Result<(OdalClient, crate::config::Config)> {
    let (client, cfg) = load_client_unchecked()?;
    // A fresh install has no profile and no credential. Reaching the node in
    // that state earns a 401, and the CLI then reports a credential problem to
    // someone who has not configured anything yet — the one thing they cannot
    // act on. An API key from the environment with no profile is a legitimate
    // 12-factor deployment, so the absence of *both* is what identifies this.
    if cfg.api_key.is_empty() && !crate::config::has_profiles() {
        anyhow::bail!(crate::config::NO_PROFILE_HINT);
    }
    require_secure_transport(&cfg.vault_url)?;
    require_secure_transport(&cfg.integrator_url())?;
    Ok((client, cfg))
}

/// Refuse a node URL that would carry a credential over plain HTTP to another
/// machine. Plain HTTP is accepted only for a loopback host, where nothing
/// between the CLI and the node can read the header.
pub fn require_secure_transport(url: &str) -> Result<()> {
    let parsed =
        reqwest::Url::parse(url).map_err(|e| anyhow::anyhow!("`{url}` is not a URL: {e}"))?;
    match parsed.scheme() {
        "https" => Ok(()),
        "http" if is_loopback(&parsed) => Ok(()),
        _ => anyhow::bail!(
            "refusing to send a credential to {url} over plain HTTP; use https, \
             or plain HTTP to localhost only"
        ),
    }
}

/// Whether `url` names this machine: the host is `localhost` or a loopback
/// address, as opposed to a host that merely contains one of those words.
fn is_loopback(url: &reqwest::Url) -> bool {
    matches!(url.host_str(), Some("localhost" | "127.0.0.1" | "[::1]"))
}

/// The local-admin client for the vault at `vault_url`, refused over plain HTTP
/// to a remote host.
///
/// The Basic credential is the node's own admin password, so it gets the check
/// every API-key command gets in [`load_client`]. Bootstrap and guided setup
/// build this client themselves and never pass through that function, so without
/// the check here they would send the password in cleartext to a remote node.
pub fn local_admin_client(vault_url: &str, user: &str, pass: &str) -> Result<OdalClient> {
    require_secure_transport(vault_url)?;
    Ok(OdalClient::with_local_admin(user, pass))
}

/// Load the active profile and build a client **without** requiring that
/// anything be configured.
///
/// For the two commands that authenticate nothing: `odal status` reads public
/// `/health` endpoints and `odal schema check` reads `/health` plus a public
/// upstream. On an unconfigured machine, probing the localhost defaults is a
/// truthful answer rather than a misleading one.
pub fn load_client_unchecked() -> Result<(OdalClient, crate::config::Config)> {
    let cfg = crate::config::Config::load()?;
    let client = OdalClient::new(&cfg.api_key);
    Ok((client, cfg))
}

/// Parsed subset of an RFC 9457 problem body — just enough to render a human
/// sentence instead of the raw JSON.
#[derive(serde::Deserialize)]
struct ProblemBody {
    title: String,
    detail: Option<String>,
    /// The node's per-field extension member. Absent on older nodes and on
    /// problems that are not about fields, which is why it defaults rather
    /// than being required.
    #[serde(default)]
    errors: Vec<ProblemFieldError>,
}

#[derive(serde::Deserialize)]
struct ProblemFieldError {
    field: String,
    message: String,
}

/// Render a non-2xx response as a human-readable message. Every node service
/// (vault/identity/integrator/resolver) replies with an RFC 9457 problem body
/// on error — this extracts `title`/`detail` from it. Falls back to the raw
/// (truncated) body for anything that isn't that shape.
///
/// When the body carries the `errors` member, the per-field failures are
/// rendered one per line instead of as `detail`'s semicolon-joined sentence.
/// The result is multi-line: callers embedding it inside a wider line should
/// pass it through [`crate::stateless::render::indent_continuation`].
///
/// Whatever answered wrote these words, and every command prints them, so nothing in
/// them but a new line steers the terminal.
pub fn describe_error(status: StatusCode, body: &str) -> String {
    let said = match serde_json::from_str::<ProblemBody>(body) {
        Ok(p) if !p.errors.is_empty() => render_field_errors(&p),
        Ok(p) => match p.detail.filter(|d| !d.is_empty()) {
            Some(d) => format!("{} — {d}", p.title),
            None => p.title,
        },
        Err(_) => format!(
            "HTTP {status}: {}",
            crate::stateless::render::truncate(body, 300)
        ),
    };
    let lines: Vec<String> = said
        .split('\n')
        .map(crate::stateless::render::plain)
        .collect();
    lines.join("\n")
}

/// One line per rejected field, with any clause every message repeats lifted
/// out and stated once.
///
/// The repetition is not incidental. A `FieldError` has to stand alone — the
/// domain cannot know whether it will be read beside its siblings — so a rule
/// that explains itself, like the Battery Regulation's mandatory-content
/// check, appends the same justifying sentence to all thirty of its errors.
/// Read as a list, that is thirty copies of one sentence; printing it once at
/// the end says the same thing and leaves the per-field half legible.
fn render_field_errors(p: &ProblemBody) -> String {
    let shared = shared_trailing_clause(&p.errors);

    let mut out = format!(
        "{} — {} field{} rejected:",
        p.title,
        p.errors.len(),
        if p.errors.len() == 1 { "" } else { "s" }
    );
    for e in &p.errors {
        let message = shared
            .as_deref()
            .and_then(|s| e.message.strip_suffix(s))
            .map_or(e.message.as_str(), |m| m.trim_end().trim_end_matches(';'));
        if e.field.is_empty() {
            out.push_str(&format!("\n  {message}"));
        } else {
            out.push_str(&format!("\n  {}  {message}", e.field));
        }
    }
    if let Some(s) = shared {
        out.push_str(&format!("\n  (each of the above: {s})"));
    }
    out
}

/// The final `"; "`-separated clause, when every message ends with the same
/// one and has something else in front of it. `None` otherwise — including for
/// a single error, where there is nothing to share.
fn shared_trailing_clause(errors: &[ProblemFieldError]) -> Option<String> {
    if errors.len() < 2 {
        return None;
    }
    let last = |m: &str| m.rsplit("; ").next().map(str::to_owned);
    let candidate = last(&errors[0].message)?;
    // A message that is *only* the shared clause has no per-field half left to
    // print, so lifting it out would lose information rather than tidy it.
    let holds = errors.iter().all(|e| {
        last(&e.message).as_deref() == Some(candidate.as_str()) && e.message.len() > candidate.len()
    });
    holds.then_some(candidate)
}

#[cfg(test)]
mod transport {
    use super::{ARCHIVE_DOWNLOAD_TIMEOUT, local_admin_client, require_secure_transport};

    /// Bootstrap and guided setup send the node's admin password, and they build
    /// their client here rather than through `load_client`, so the same rule is
    /// pinned on this path: no admin client for plain HTTP to a remote host.
    #[test]
    fn the_admin_password_goes_over_https_or_to_localhost_only() {
        assert!(local_admin_client("https://node.example/vault", "admin", "pw").is_ok());
        assert!(local_admin_client("http://localhost:8001/vault", "admin", "pw").is_ok());
        assert!(local_admin_client("http://node.example/vault", "admin", "pw").is_err());
    }

    /// The client gives every request 10 seconds, end to end. A year's documents take
    /// longer to arrive.
    #[test]
    fn an_archive_has_longer_to_arrive_than_other_answers() {
        let client = local_admin_client("http://localhost:8001/vault", "admin", "pw")
            .expect("a client for localhost");
        let request = client
            .archive_request("http://localhost:8001/vault/export")
            .build()
            .expect("a request");
        assert_eq!(request.timeout(), Some(&ARCHIVE_DOWNLOAD_TIMEOUT));
    }

    #[test]
    fn a_credential_goes_over_https_or_to_localhost_only() {
        assert!(require_secure_transport("https://node.example/vault").is_ok());
        assert!(require_secure_transport("http://localhost:8001/vault").is_ok());
        assert!(require_secure_transport("http://127.0.0.1:8001/vault").is_ok());
        assert!(require_secure_transport("http://[::1]:8001/vault").is_ok());
        assert!(require_secure_transport("http://node.example/vault").is_err());
        assert!(require_secure_transport("http://10.0.0.5:8001/vault").is_err());
        assert!(require_secure_transport("not a url").is_err());
    }
}

#[cfg(test)]
mod idempotency_key_derivation {
    //! The derivation is tested rather than the global, because a `OnceLock`
    //! can only be set once per process and every test shares one.

    /// Mirrors [`super::indexed_idempotency_key`] for a known base, so the rule
    /// itself is asserted without touching the global.
    fn derive(base: &str, index: usize) -> String {
        format!("{base}#{index}")
    }

    /// The property a bulk import depends on: every row gets a distinct key.
    /// One key for the whole loop would be refused at row two as a reuse with a
    /// different body — and if it were not, every row would replay row one.
    #[test]
    fn each_row_gets_its_own_key() {
        let keys: Vec<String> = (0..5).map(|i| derive("run-1", i)).collect();
        let unique: std::collections::BTreeSet<&String> = keys.iter().collect();
        assert_eq!(unique.len(), keys.len(), "row keys must not collide");
    }

    /// And the same row of the same run derives the same key, which is what
    /// makes re-running a partially failed import skip the rows that landed.
    #[test]
    fn the_same_row_of_the_same_run_is_stable() {
        assert_eq!(derive("run-1", 3), derive("run-1", 3));
        assert_ne!(derive("run-1", 3), derive("run-2", 3));
        assert_ne!(derive("run-1", 3), derive("run-1", 4));
    }

    /// A base carrying the separator must not let one run's row collide with
    /// another's. `#` is not valid in the bases we generate, but the keys are
    /// user-supplied, so this records what happens rather than assuming.
    #[test]
    fn a_separator_in_the_base_still_yields_distinct_row_keys() {
        assert_ne!(derive("a#1", 2), derive("a", 12));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // The node routes by Authorization scheme: `Bearer` only ever reaches the
    // API-key providers, `Basic` only ever reaches the local-admin provider.
    // Sending the local-admin credential as `Bearer` therefore authenticates
    // as nothing, which breaks first-run bootstrap — the one flow that has no
    // API key yet to fall back on.
    #[test]
    fn credentials_carry_the_scheme_the_node_routes_on() {
        let key = crate::test_support::new_api_key();
        let api_key = OdalClient::new(&key);
        assert_eq!(api_key.authorization, format!("Bearer {key}"));

        let password = crate::test_support::new_password();
        let admin = OdalClient::with_local_admin("alice", &password);
        let expected =
            base64::engine::general_purpose::STANDARD.encode(format!("alice:{password}"));
        assert_eq!(admin.authorization, format!("Basic {expected}"));
    }

    #[test]
    fn describe_error_extracts_title_and_detail() {
        let body = r#"{"type":"https://problems.odal-node.io/not-found","title":"Not Found","status":404,"detail":"passport abc123 does not exist"}"#;
        assert_eq!(
            describe_error(StatusCode::NOT_FOUND, body),
            "Not Found — passport abc123 does not exist"
        );
    }

    #[test]
    fn describe_error_lets_no_answer_steer_the_terminal() {
        let problem = r#"{"title":"No\u001b[2J","detail":"a\nb\u0007","status":400}"#;
        let field =
            r#"{"title":"No","status":422,"errors":[{"field":"x\u001b[H","message":"\u009bbad"}]}"#;
        for (body, words) in [
            (problem, "No[2J — a\nb"),
            (field, "x[H  bad"),
            ("\u{1b}]0;title\u{7}", "]0;title"),
        ] {
            let said = describe_error(StatusCode::BAD_REQUEST, body);
            assert!(said.contains(words), "{said:?}");
            assert!(
                !said.chars().any(|c| c.is_control() && c != '\n'),
                "{said:?}"
            );
        }
    }

    #[test]
    fn describe_error_falls_back_when_detail_absent() {
        let body = r#"{"type":"https://problems.odal-node.io/bad-request","title":"Bad Request","status":400}"#;
        assert_eq!(describe_error(StatusCode::BAD_REQUEST, body), "Bad Request");
    }

    #[test]
    fn describe_error_falls_back_for_non_problem_bodies() {
        let msg = describe_error(StatusCode::BAD_GATEWAY, "<html>502 Bad Gateway</html>");
        assert!(msg.starts_with("HTTP 502 Bad Gateway: "));
        assert!(msg.contains("<html>502 Bad Gateway</html>"));
    }

    /// The shape a battery publish rejection actually arrives in: many fields,
    /// every message carrying the same justifying clause. One line per field,
    /// the shared clause stated once — not a single four-thousand-character
    /// line, which is what `detail` alone produced.
    #[test]
    fn field_errors_render_one_line_each_with_the_shared_clause_lifted_out() {
        let clause = "a passport omitting it does not carry the content the Battery \
                      Regulation requires of this category";
        let fields = ["batteryModelId", "manufacturingPlace", "cathodeMaterial"];
        let errors: Vec<_> = fields
            .iter()
            .map(|f| {
                serde_json::json!({
                    "field": format!("/productGroupData/{f}"),
                    "message": format!(
                        "'{f}' is mandatory for a 'industrial' battery and is absent; {clause}"
                    ),
                })
            })
            .collect();
        let body = serde_json::json!({
            "type": "https://problems.odal-node.io/unprocessable-entity",
            "title": "Unprocessable Entity",
            "status": 422,
            "detail": "joined; sentence",
            "errors": errors,
        })
        .to_string();

        let msg = describe_error(StatusCode::UNPROCESSABLE_ENTITY, &body);
        let lines: Vec<&str> = msg.lines().collect();

        assert_eq!(lines[0], "Unprocessable Entity — 3 fields rejected:");
        assert_eq!(
            lines[1],
            "  /productGroupData/batteryModelId  'batteryModelId' is mandatory for a 'industrial' battery and is absent"
        );
        assert_eq!(lines.len(), 5, "3 fields + header + shared clause: {msg}");
        assert_eq!(lines[4], format!("  (each of the above: {clause})"));
        assert!(
            !lines[1].contains("does not carry"),
            "the shared clause must not also be repeated per field"
        );
    }

    /// One error has no sibling to share a clause with, so nothing is lifted —
    /// pulling the tail off a lone message would only make it less complete.
    #[test]
    fn a_single_field_error_keeps_its_whole_message() {
        let body = serde_json::json!({
            "type": "https://problems.odal-node.io/unprocessable-entity",
            "title": "Unprocessable Entity",
            "status": 422,
            "errors": [{ "field": "/gtin", "message": "check digit is wrong; recompute it" }],
        })
        .to_string();

        let msg = describe_error(StatusCode::UNPROCESSABLE_ENTITY, &body);
        assert_eq!(
            msg,
            "Unprocessable Entity — 1 field rejected:\n  /gtin  check digit is wrong; recompute it"
        );
    }

    /// An older node, or any problem that is not about fields, must render
    /// exactly as it did before the extension member existed.
    #[test]
    fn a_body_without_the_errors_member_renders_as_before() {
        let body = r#"{"type":"https://problems.odal-node.io/not-found","title":"Not Found","status":404,"detail":"passport abc123 does not exist"}"#;
        assert_eq!(
            describe_error(StatusCode::NOT_FOUND, body),
            "Not Found — passport abc123 does not exist"
        );
    }

    #[test]
    fn describe_error_truncates_a_huge_fallback_body() {
        let body = "x".repeat(1000);
        let msg = describe_error(StatusCode::INTERNAL_SERVER_ERROR, &body);
        assert!(
            msg.len() < 350,
            "expected a truncated message, got {} chars",
            msg.len()
        );
        assert!(msg.ends_with('…'));
    }

    fn causes(messages: &[&str]) -> Vec<String> {
        messages.iter().map(|m| (*m).to_owned()).collect()
    }

    #[test]
    fn an_expired_certificate_keeps_the_cause_the_operator_needs() {
        let chain = causes(&[
            "error trying to connect",
            "tls handshake eof",
            "invalid peer certificate: Expired",
        ]);
        assert_eq!(
            reason_from_causes(&chain),
            "TLS certificate rejected: invalid peer certificate: Expired"
        );
    }

    #[test]
    fn an_untrusted_issuer_and_a_wrong_host_name_are_named_the_same_way() {
        assert_eq!(
            reason_from_causes(&causes(&[
                "error trying to connect",
                "invalid peer certificate: UnknownIssuer",
            ])),
            "TLS certificate rejected: invalid peer certificate: UnknownIssuer"
        );
        assert_eq!(
            reason_from_causes(&causes(&[
                "error trying to connect",
                "invalid peer certificate: NotValidForName",
            ])),
            "TLS certificate rejected: invalid peer certificate: NotValidForName"
        );
    }

    #[test]
    fn a_handshake_failure_without_a_certificate_is_called_one() {
        assert_eq!(
            reason_from_causes(&causes(&["error trying to connect", "tls handshake eof"])),
            "TLS handshake failed: tls handshake eof"
        );
    }

    #[test]
    fn a_name_that_does_not_resolve_stays_a_dns_failure() {
        assert_eq!(
            reason_from_causes(&causes(&[
                "dns error",
                "failed to lookup address information"
            ])),
            "DNS lookup failed"
        );
    }

    #[test]
    fn an_unrecognised_chain_keeps_its_innermost_message() {
        assert_eq!(
            reason_from_causes(&causes(&[
                "error trying to connect",
                "socket closed early",
                "  peer reset the stream  ",
            ])),
            "connection failed: peer reset the stream"
        );
    }

    #[test]
    fn an_empty_chain_is_a_plain_connection_failure() {
        assert_eq!(reason_from_causes(&[]), "connection failed");
    }
}
