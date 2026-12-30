//! The one way this workspace makes an outbound HTTP request to a target it did
//! not choose.
//!
//! # Why this module exists
//!
//! [`url_guard`] already defines *which* targets are refused. It was
//! being applied unevenly: some call sites used the resolving, fetch-time guard
//! and a client with redirects disabled and a body cap; others used the
//! IP-literal-only check and a bare `reqwest::get`. Those are not two opinions
//! about risk — the weaker combination does not guard anything a hostname can
//! express, because [`url_guard::validate_public_https_url`] passes every
//! `Host::Domain` unchecked and the default redirect policy will follow a public
//! host into the internal network on the second hop.
//!
//! So the guard is not the thing that was missing; *using it* was. This module
//! makes the correct combination the shortest path to an outbound request, and
//! `outbound-check` in the justfile keeps `reqwest::get` and `Client::new()` out
//! of service `src/` so a future call site cannot quietly reintroduce the weaker
//! one.
//!
//! # What "guarded" means here
//!
//! Four properties, and each rules out a specific bypass:
//!
//! - **[`url_guard::assert_public_target`] before the request** — requires
//!   `https` and re-resolves the host now, so a name that resolves to loopback,
//!   RFC1918, link-local or a cloud metadata address is refused. The IP-literal
//!   checks cannot do this; only the resolving one holds for a hostname. The client
//!   refuses plain HTTP as well, so that rule does not rest on the guard alone.
//! - **Redirects are not followed.** The guard checks the host it was given, so
//!   a followed redirect escapes it. A public host answering `302` to
//!   `https://169.254.169.254/…` is otherwise a complete bypass of the point
//!   above.
//! - **A response body cap**, enforced by streaming rather than after the fact,
//!   so a hostile or broken target cannot make the node buffer without bound.
//! - **A request timeout**, so a target that accepts the connection and never
//!   answers cannot pin a task and a connection indefinitely.
//!
//! # What this module deliberately does not cover
//!
//! Outbound targets the **operator chose** — webhook receivers, the QTSP, the EU
//! registry — are a different trust class and keep their own clients. The
//! webhook drain in particular has a documented `allow_private` opt-out so a
//! self-hoster can deliver to their own internal receiver, and that opt-out
//! would be wrong here: these targets are named by a stranger.
//!
//! # DNS rebinding is closed by pinning, not by checking twice
//!
//! A guard that resolves, approves and then discards the answer constrains
//! nothing: the client resolves the name again to connect, and a zero-TTL record
//! alternating a public and an internal answer passes the first resolution and
//! connects on the second. Re-resolving at fetch time closes the window between
//! *create-time* validation and use — which is real and worth having — and not
//! the window between the check and the connection.
//!
//! So [`url_guard::resolve_public_target`] returns the addresses it approved,
//! and the request is issued on a client pinned to them via `resolve_to_addrs`.
//! The check now constrains the connection that actually happens.
//!
//! What remains, and is inherent: the guard approves an address, not an
//! identity. A host that is public at check time and whose *address* is later
//! reassigned to an internal network is still reachable. TLS certificate
//! validation is the control for that, and it is on.

use std::time::Duration;

use futures::StreamExt;
use reqwest::Client;
use serde_json::Value;

use crate::url_guard;

/// How long a guarded fetch may take, from resolving the name to the last byte of the
/// body, unless its caller says otherwise.
///
/// Short on purpose: every caller treats a failure as "unverifiable" and fails
/// closed, so waiting longer buys nothing and costs a held task. That holds for the
/// small documents [`fetch_json`] reads. [`fetch_text`] takes its own deadline.
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(5);

/// Default response cap. Generous for a DID document or a published passport's
/// public view, and small enough that a hostile target cannot use it as a
/// memory-growth lever.
pub const DEFAULT_MAX_BODY: usize = 256 * 1024;

/// What a request asks for when its caller names no media type: anything.
const ANY_MEDIA_TYPE: &str = "*/*";

/// Why a guarded fetch did not produce a document.
///
/// Callers fail closed on all of these, but they are distinguished so a log line
/// can say which — "the guard refused this target" and "the target was down" are
/// very different things to an operator reading them at 3 a.m.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FetchError {
    /// The target failed [`url_guard::assert_public_target`].
    Refused(String),
    /// Transport failure, timeout, or a non-2xx status.
    Unreachable(String),
    /// The body exceeded the cap, or did not parse as JSON.
    Body(String),
}

impl std::fmt::Display for FetchError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Refused(r) => write!(f, "target refused by the outbound guard: {r}"),
            Self::Unreachable(r) => write!(f, "target unreachable: {r}"),
            Self::Body(r) => write!(f, "response body rejected: {r}"),
        }
    }
}

impl std::error::Error for FetchError {}

/// What every client here has, except that it may still use plain HTTP. Each function
/// that hands a client out adds `https_only`. The tests below do not, since the servers
/// they start speak HTTP.
fn guarded_builder() -> reqwest::ClientBuilder {
    Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        // A system or environment proxy would connect to a host the guard never
        // approved, so it is never used for these requests.
        .no_proxy()
        .timeout(DEFAULT_TIMEOUT)
}

/// Build the client every guarded fetch uses.
///
/// Constructed here rather than accepted from a caller so the redirect and
/// timeout policy cannot be weakened by sharing a general-purpose client with
/// laxer settings — the failure mode that produced the two unguarded call sites
/// this module replaces.
///
/// Prefer [`guarded_client`], which builds this once per process.
#[must_use]
pub fn build_guarded_client() -> Client {
    // A builder failure here means no TLS backend, which is a broken build rather than
    // a runtime condition. `Client::new()` panics on the same condition.
    guarded_builder()
        .https_only(true)
        .build()
        .expect("reqwest client cannot be constructed")
}

/// The process-wide guarded client. Cloning a `reqwest::Client` shares one
/// connection pool, so callers should clone this rather than build their own.
pub fn guarded_client() -> Client {
    static CLIENT: std::sync::OnceLock<Client> = std::sync::OnceLock::new();
    CLIENT.get_or_init(build_guarded_client).clone()
}

/// Fetch `url` as JSON with every guard in this module's docs applied.
///
/// # Errors
/// [`FetchError`] — refused by the guard, unreachable/non-2xx, or a body that
/// exceeded `max_bytes` or did not parse. Every variant is fail-closed: a caller
/// must never treat any of them as a pass.
pub async fn fetch_json(client: &Client, url: &str, max_bytes: usize) -> Result<Value, FetchError> {
    fetch_json_as(client, url, ANY_MEDIA_TYPE, max_bytes).await
}

/// [`fetch_json`], asking for the representation `media_type` names.
///
/// For a URL that answers more than one kind of JSON, where the default may not
/// be the one the caller reads.
///
/// # Errors
/// As [`fetch_json`].
pub async fn fetch_json_as(
    client: &Client,
    url: &str,
    media_type: &str,
    max_bytes: usize,
) -> Result<Value, FetchError> {
    // The guard hands back the addresses it approved, and the request is pinned
    // to them (see `guarded_get` and `pinned_client`). Discarding them and
    // passing only the URL — which is what `assert_public_target` does — leaves
    // the client to resolve the name a second time, and a zero-TTL record
    // alternating a public and an internal answer passes the first resolution
    // and connects on the second.
    let resp = guarded_get(client, url, media_type, DEFAULT_TIMEOUT).await?;
    read_capped_json(resp, max_bytes).await
}

/// Guard `url`, then hand back a client that can only reach the addresses the
/// guard approved.
///
/// [`fetch_json`] is the whole story for a `GET` that returns JSON. This exists
/// for the callers that are not that: a webhook delivery is a `POST` carrying
/// signed headers and an opaque body, so it cannot borrow `fetch_json`'s request
/// — but it needs exactly the same binding between the address that was checked
/// and the address that is connected to.
///
/// Without this, such a caller's only option was [`url_guard::assert_public_target`],
/// which resolves, approves and *discards*; the client then resolves the name a
/// second time to connect, and a zero-TTL record alternating a public and an
/// internal answer passes the first resolution and connects on the second. That
/// is the gap this closes, and it is the one the guard's own documentation
/// names.
///
/// `shared` is returned as-is when the host is an IP literal — there is no name
/// to rebind, so the caller keeps its connection pool. For a named host the
/// returned client is per-call and does not pool; see [`pinned_client`] for why
/// that cost is accepted.
///
/// # Errors
///
/// [`FetchError::Refused`] when the guard rejects the target, or when a pinned
/// client cannot be built.
pub async fn pinned_client_for(shared: &Client, url: &str) -> Result<Client, FetchError> {
    let target = url_guard::resolve_public_target(url)
        .await
        .map_err(FetchError::Refused)?;
    if target.is_literal() {
        return Ok(shared.clone());
    }
    pinned_client(&target)
}

/// A client that can only connect to the addresses the guard already approved.
///
/// `resolve_to_addrs` overrides resolution for this one host, so the connection
/// goes to a checked address rather than to whatever the name answers with a
/// moment later. That is the whole of the rebinding fix: the check stops being
/// advice about a resolution nobody makes and becomes a constraint on the one
/// that happens.
///
/// The cost is a client per request for named hosts, which means no connection
/// reuse for them. Accepted deliberately: every caller of this module fetches a
/// DID document or a public passport view — low-frequency, one-shot lookups
/// where a fresh connection is not the expensive part. IP-literal targets skip
/// this entirely and keep the shared pool, since there is no name to rebind.
fn pinned_client(target: &url_guard::CheckedTarget) -> Result<Client, FetchError> {
    pinned_builder(target)
        .https_only(true)
        .build()
        .map_err(|e| FetchError::Unreachable(format!("could not build a pinned client: {e}")))
}

/// [`guarded_builder`], pinned to the addresses of `target`.
fn pinned_builder(target: &url_guard::CheckedTarget) -> reqwest::ClientBuilder {
    guarded_builder()
        // All of them in one call: `resolve` replaces the entry for the host, so
        // calling it per address would keep the last one only. That one is IPv6 for
        // a host with both kinds, and unreachable where there is no IPv6 route.
        .resolve_to_addrs(&target.host, &target.addrs)
}

/// Read at most `max_bytes`, then parse.
///
/// Refuses rather than truncates: a truncated document would fail to parse
/// anyway, and an explicit refusal is the honest log line.
async fn read_capped_json(resp: reqwest::Response, max_bytes: usize) -> Result<Value, FetchError> {
    let buf = read_capped(resp, max_bytes).await?;
    serde_json::from_slice(&buf).map_err(|e| FetchError::Body(e.to_string()))
}

/// Read at most `max_bytes` of the body, refusing rather than truncating.
///
/// Shared by [`fetch_json`] and [`fetch_text`] so the cap cannot be enforced two
/// ways — the reason this is a function and not two loops.
async fn read_capped(resp: reqwest::Response, max_bytes: usize) -> Result<Vec<u8>, FetchError> {
    let mut buf: Vec<u8> = Vec::new();
    let mut stream = resp.bytes_stream();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.map_err(|e| FetchError::Unreachable(e.to_string()))?;
        if buf.len() + chunk.len() > max_bytes {
            return Err(FetchError::Body(format!(
                "response exceeded the {max_bytes}-byte cap"
            )));
        }
        buf.extend_from_slice(&chunk);
    }
    Ok(buf)
}

/// Fetch `url` as UTF-8 text with every guard in this module's docs applied.
///
/// [`fetch_json`]'s twin for documents that are not JSON. It exists because the
/// EU Trusted Lists are XML, and the alternative — building a client in the
/// calling crate — is exactly what `scripts/outbound-check.sh` forbids, since
/// such a client has none of the guards above.
///
/// # `max_bytes` is the caller's, and [`DEFAULT_MAX_BODY`] will not do here
///
/// The default cap is 256 KiB, which suits the small documents the other
/// callers fetch. It is **too small for a trusted list**: the EU list of trusted
/// lists is around 480 KiB and national lists have been measured from roughly
/// 140 KiB to over 600 KiB. A caller must pass a cap it has chosen for the
/// documents it actually expects, and should keep that cap as tight as those
/// documents allow — it is the only bound on how much memory a hostile response
/// can make this process allocate.
///
/// # `deadline` is the caller's too
///
/// It covers the whole fetch, resolving the name included, so it has to follow from
/// the cap: [`DEFAULT_TIMEOUT`] is not long enough for a document of several megabytes
/// on an ordinary connection, and one cut off partway is reported as unreachable.
///
/// # Errors
/// [`FetchError`] — refused by the guard, unreachable/non-2xx, over the cap or the
/// deadline, or not valid UTF-8. Every variant is fail-closed: a caller must never
/// treat any of them as a pass.
pub async fn fetch_text(
    client: &Client,
    url: &str,
    max_bytes: usize,
    deadline: Duration,
) -> Result<String, FetchError> {
    let resp = guarded_get(client, url, ANY_MEDIA_TYPE, deadline).await?;
    let buf = read_capped(resp, max_bytes).await?;
    String::from_utf8(buf).map_err(|e| FetchError::Body(format!("body is not UTF-8: {e}")))
}

/// Guard `url`, pin the client to the approved addresses, and `GET` it.
///
/// The shared half of [`fetch_json`] and [`fetch_text`]. Extracted so the
/// guard-then-pin sequence has one implementation: the whole point of pinning is
/// that the address checked is the address connected to, and a second copy of
/// that sequence is a second chance to get it subtly wrong.
async fn guarded_get(
    _client: &Client,
    url: &str,
    media_type: &str,
    deadline: Duration,
) -> Result<reqwest::Response, FetchError> {
    // Guard before the request, not after — and before any DNS the client would
    // do, so a refusal costs nothing.
    let (target, remaining) = guard_within(deadline, url_guard::resolve_public_target(url)).await?;

    // Neither branch uses the caller's client. A named host gets one pinned to the
    // approved addresses, and an address literal gets the shared client. Both refuse
    // redirects. A caller's client may follow them, and a redirect would send the
    // request to a destination the guard never checked.
    let pinned;
    let shared;
    let client = if target.is_literal() {
        shared = guarded_client();
        &shared
    } else {
        pinned = pinned_client(&target)?;
        &pinned
    };
    get_within(client, url, media_type, remaining).await
}

/// Run the guard on the caller's time: what it approved, and what is left of
/// `deadline` for the request.
///
/// The guard resolves the name. A resolver that does not answer would otherwise hold
/// the fetch open before the request's own timeout had started.
async fn guard_within<T>(
    deadline: Duration,
    guard: impl Future<Output = Result<T, String>>,
) -> Result<(T, Duration), FetchError> {
    let started = tokio::time::Instant::now();
    let approved = tokio::time::timeout(deadline, guard)
        .await
        .map_err(|_| FetchError::Unreachable("the name did not resolve in time".to_owned()))?
        .map_err(FetchError::Refused)?;
    Ok((approved, deadline.saturating_sub(started.elapsed())))
}

/// `GET` a target the guard has approved, asking for `media_type`. `deadline` replaces the
/// client's own timeout, and runs until the body has been read.
async fn get_within(
    client: &Client,
    url: &str,
    media_type: &str,
    deadline: Duration,
) -> Result<reqwest::Response, FetchError> {
    let resp = client
        .get(url)
        .header(reqwest::header::ACCEPT, media_type)
        .timeout(deadline)
        .send()
        .await
        .map_err(|e| FetchError::Unreachable(e.to_string()))?;
    if !resp.status().is_success() {
        return Err(FetchError::Unreachable(format!("HTTP {}", resp.status())));
    }
    Ok(resp)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The guard runs before the request, so an internal target is refused
    /// without any network access at all — which is also why this test needs
    /// none.
    #[tokio::test]
    async fn internal_targets_are_refused_before_the_request() {
        let client = build_guarded_client();
        for url in [
            "https://127.0.0.1/.well-known/did.json",
            "https://[::1]/.well-known/did.json",
            "https://10.0.0.5/dpp/x",
            "https://169.254.169.254/latest/meta-data",
            "https://localhost:8080/.well-known/did.json",
            "http://example.com/.well-known/did.json", // plain http
            "not a url",
        ] {
            let err = fetch_json(&client, url, DEFAULT_MAX_BODY)
                .await
                .expect_err("an internal or non-https target must be refused");
            assert!(
                matches!(err, FetchError::Refused(_)),
                "{url} must be refused by the guard, got {err:?}"
            );
        }
    }

    /// Spawn a loopback axum server and return its base URL.
    ///
    /// The two tests below drive the *client* half of the guard, so they need a
    /// server the guard never inspects — which is the point: a hostile public
    /// host is one `assert_public_target` has already approved.
    async fn spawn(app: axum::Router) -> String {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("addr");
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        format!("http://{addr}")
    }

    /// The guarded client without its HTTPS rule, for the servers [`spawn`] starts.
    fn http_client() -> Client {
        guarded_builder().build().expect("a client")
    }

    /// The guard refuses plain HTTP, and so does every client handed out: a request that
    /// reached one without the guard would still not leave in the clear. The server is
    /// there and answers, so what refuses is the client.
    #[tokio::test]
    async fn no_client_handed_out_speaks_plain_http() {
        let app = axum::Router::new().route("/", axum::routing::get(|| async { "ok" }));
        let base = spawn(app).await;
        assert!(http_client().get(&base).send().await.is_ok());

        let pinned = pinned_client(&url_guard::CheckedTarget {
            host: "pinned.example".into(),
            port: 443,
            addrs: vec!["127.0.0.1:443".parse().expect("addr")],
        })
        .expect("a client");
        for client in [build_guarded_client(), guarded_client(), pinned] {
            let refused = client.get(&base).send().await.expect_err("plain HTTP");
            assert!(
                refused.is_builder(),
                "refused before it connected: {refused:?}"
            );
        }
    }

    /// **The caller's deadline is the one that counts, up to the last byte.**
    ///
    /// Both directions, on a body that arrives after 300 ms: a client whose own
    /// timeout is shorter must not cut it off, and a shorter deadline must.
    #[tokio::test]
    async fn the_callers_deadline_replaces_the_clients_and_covers_the_body() {
        let app = axum::Router::new().route(
            "/",
            axum::routing::get(|| async {
                axum::body::Body::from_stream(futures::stream::once(async {
                    tokio::time::sleep(Duration::from_millis(300)).await;
                    Ok::<_, std::convert::Infallible>("slow")
                }))
            }),
        );
        let base = spawn(app).await;
        let client = Client::builder()
            .timeout(Duration::from_millis(50))
            .build()
            .expect("client");

        let resp = get_within(&client, &base, ANY_MEDIA_TYPE, Duration::from_secs(10))
            .await
            .expect("the deadline allows for it");
        let body = read_capped(resp, 1024).await.expect("the body as well");
        assert_eq!(body, b"slow");

        let cut_off =
            match get_within(&client, &base, ANY_MEDIA_TYPE, Duration::from_millis(100)).await {
                Ok(resp) => read_capped(resp, 1024).await.map(|_| ()),
                Err(e) => Err(e),
            };
        assert!(
            matches!(cut_off, Err(FetchError::Unreachable(_))),
            "a deadline that has passed must end the fetch: {cut_off:?}"
        );
    }

    /// **Resolving the name is part of the deadline.** A resolver that never answers
    /// ends the fetch, one that is slow leaves the request that much less, and a
    /// refusal is still reported as one.
    #[tokio::test]
    async fn resolving_the_name_is_on_the_callers_time() {
        let limit = Duration::from_millis(400);

        let never = guard_within(limit, std::future::pending::<Result<(), String>>()).await;
        assert!(
            matches!(never, Err(FetchError::Unreachable(_))),
            "{never:?}"
        );

        let (_, remaining) = guard_within(limit, async {
            tokio::time::sleep(Duration::from_millis(100)).await;
            Ok(())
        })
        .await
        .expect("it answers in time");
        assert!(
            remaining <= Duration::from_millis(300),
            "the lookup's time was not counted: {remaining:?} left"
        );

        let refused = guard_within(limit, async { Err::<(), _>("not public".to_owned()) }).await;
        assert!(
            matches!(refused, Err(FetchError::Refused(_))),
            "{refused:?}"
        );
    }

    /// The control a redirect defeats. Without it the guard is a first-hop
    /// check, and a public host answering `302` walks the node into its own
    /// network — which is why this asserts the client surfaces the 302 rather
    /// than resolving it. Every client this module hands out is built from one of these two.
    #[tokio::test]
    async fn a_redirect_is_not_followed() {
        use axum::response::IntoResponse as _;

        let app = axum::Router::new().route(
            "/",
            axum::routing::get(|| async {
                (
                    axum::http::StatusCode::FOUND,
                    [(
                        axum::http::header::LOCATION,
                        "http://169.254.169.254/latest",
                    )],
                )
                    .into_response()
            }),
        );
        let base = spawn(app).await;

        // The guard is bypassed deliberately here: the target is loopback, which
        // `fetch_json` would (correctly) refuse, and the behaviour under test is
        // the client policy that applies *after* a target has been approved.
        let pinned = pinned_builder(&url_guard::CheckedTarget {
            host: "pinned.example".into(),
            port: 443,
            addrs: vec!["127.0.0.1:443".parse().expect("addr")],
        });
        for client in [guarded_builder(), pinned] {
            let resp = client
                .build()
                .expect("a client")
                .get(&base)
                .send()
                .await
                .expect("the redirect response itself arrives");
            assert_eq!(
                resp.status(),
                302,
                "the client must surface the redirect, not follow it"
            );
        }
    }

    /// The type a caller names is the one the server is asked for.
    #[tokio::test]
    async fn the_media_type_asked_for_reaches_the_server() {
        let app = axum::Router::new().route(
            "/",
            axum::routing::get(async |headers: axum::http::HeaderMap| {
                axum::Json(serde_json::json!({
                    "accept": headers["accept"].to_str().expect("ascii")
                }))
            }),
        );
        let base = spawn(app).await;

        // Past the guard, as above: the target is loopback.
        for media_type in [ANY_MEDIA_TYPE, "application/ld+json"] {
            let resp = get_within(&http_client(), &base, media_type, DEFAULT_TIMEOUT)
                .await
                .expect("response");
            let doc = read_capped_json(resp, DEFAULT_MAX_BODY)
                .await
                .expect("json");
            assert_eq!(doc["accept"], media_type);
        }
    }

    #[tokio::test]
    async fn a_body_over_the_cap_is_refused() {
        // The second route sends its body in two parts, each of them under the cap.
        let app = axum::Router::new()
            .route("/", axum::routing::get(|| async { "a".repeat(513) }))
            .route(
                "/parts",
                axum::routing::get(|| async {
                    axum::body::Body::from_stream(futures::stream::iter([
                        Ok::<_, std::convert::Infallible>("a".repeat(256)),
                        Ok("a".repeat(257)),
                    ]))
                }),
            )
            .route("/full", axum::routing::get(|| async { "a".repeat(512) }));
        let base = spawn(app).await;
        let read = async |path: &str| {
            let resp = http_client()
                .get(format!("{base}{path}"))
                .send()
                .await
                .expect("response");
            read_capped(resp, 512).await
        };

        for path in ["/", "/parts"] {
            let err = read(path)
                .await
                .expect_err("513 bytes must not pass a cap of 512");
            assert_eq!(
                err,
                FetchError::Body("response exceeded the 512-byte cap".into()),
                "{path}"
            );
        }
        assert_eq!(
            read("/full")
                .await
                .expect("the cap itself is allowed")
                .len(),
            512
        );
    }

    /// A body inside the cap parses normally — so the cap is a cap, not a
    /// blanket refusal. A passport of 200 KiB is one of them.
    #[tokio::test]
    async fn a_body_within_the_cap_parses() {
        let app = axum::Router::new().route(
            "/",
            axum::routing::get(|| async {
                axum::Json(serde_json::json!({
                    "id": "did:web:x",
                    "text": "a".repeat(200 * 1024),
                }))
            }),
        );
        let base = spawn(app).await;

        let resp = http_client().get(&base).send().await.expect("response");
        let doc = read_capped_json(resp, DEFAULT_MAX_BODY)
            .await
            .expect("a body under the cap parses");
        assert_eq!(doc["id"], "did:web:x");
    }

    /// The guard hands back what it approved. Discarding it is what made the
    /// check advisory — the caller then passed only a URL and the client
    /// resolved the name again.
    #[tokio::test]
    async fn the_guard_returns_the_addresses_it_checked() {
        let t = url_guard::resolve_public_target("https://1.1.1.1/x")
            .await
            .expect("a public literal is allowed");
        assert_eq!(t.port, 443);
        assert_eq!(t.addrs.len(), 1);
        assert_eq!(t.addrs[0].ip().to_string(), "1.1.1.1");
        assert!(t.is_literal(), "an IP literal has no name to rebind");
    }

    /// A refused target returns no addresses to pin, so there is no path from a
    /// rejection to a connection.
    #[tokio::test]
    async fn a_refused_target_yields_no_addresses() {
        for url in [
            "https://127.0.0.1/x",
            "https://169.254.169.254/latest",
            "http://example.com/x",
        ] {
            assert!(
                url_guard::resolve_public_target(url).await.is_err(),
                "{url} must be refused"
            );
            let client = pinned_client_for(&guarded_client(), url).await;
            assert!(
                matches!(client, Err(FetchError::Refused(_))),
                "{url} must not get a client: {client:?}"
            );
            let text = fetch_text(&guarded_client(), url, 512, DEFAULT_TIMEOUT).await;
            assert!(
                matches!(text, Err(FetchError::Refused(_))),
                "{url}: {text:?}"
            );
        }
    }

    /// Pinning is only skipped where there is nothing to pin. A named host must
    /// take the pinned path, or the rebinding window reopens for exactly the
    /// inputs it exists to cover.
    #[tokio::test]
    async fn a_named_host_is_not_treated_as_a_literal() {
        // Resolution of a real name is environment-dependent, so this asserts
        // the classification rather than performing a lookup.
        let named = url_guard::CheckedTarget {
            host: "issuer.example".into(),
            port: 443,
            addrs: vec!["93.184.216.34:443".parse().expect("addr")],
        };
        assert!(!named.is_literal());
        assert!(pinned_client(&named).is_ok(), "a named host must pin");
    }

    /// The guard approves every address of a host, and the client may use every one
    /// of them. A host with an IPv4 and an IPv6 address has to stay reachable from a
    /// machine that has a route to only one of the two.
    #[tokio::test]
    async fn a_pinned_client_can_connect_to_any_approved_address() {
        let app = axum::Router::new().route("/", axum::routing::get(|| async { "ok" }));
        let live: std::net::SocketAddr = spawn(app)
            .await
            .trim_start_matches("http://")
            .parse()
            .expect("the test server's address");
        // Loopback too, so nothing leaves the machine, and nothing listens on it.
        let dead = std::net::SocketAddr::new([127, 0, 0, 2].into(), live.port());

        for addrs in [vec![live, dead], vec![dead, live]] {
            let target = url_guard::CheckedTarget {
                host: "pinned.example".into(),
                port: live.port(),
                addrs: addrs.clone(),
            };
            let answer = pinned_builder(&target)
                .build()
                .expect("a client")
                .get(format!("http://pinned.example:{}/", live.port()))
                .send()
                .await;
            assert!(answer.is_ok(), "approved {addrs:?}: {answer:?}");
        }
    }

    #[test]
    fn fetch_error_displays_which_control_refused() {
        assert!(
            FetchError::Refused("host is a non-public address".into())
                .to_string()
                .contains("outbound guard")
        );
        assert!(
            FetchError::Unreachable("HTTP 500".into())
                .to_string()
                .contains("unreachable")
        );
        assert!(
            FetchError::Body("too big".into())
                .to_string()
                .contains("body")
        );
    }
}
