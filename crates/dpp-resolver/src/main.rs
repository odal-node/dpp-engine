//! Entry point for the standalone `dpp-resolver` binary.
//!
//! Sets up per-IP rate limiting, Redis cache, Prometheus metrics, and the
//! Axum router, then binds and serves on `0.0.0.0:{PORT}`.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::process::ExitCode;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::Context;
use axum::{
    Router,
    extract::{ConnectInfo, Request, State},
    http::{StatusCode, header},
    middleware::Next,
    response::{IntoResponse, Response},
    routing::get,
};
use metrics_exporter_prometheus::{PrometheusBuilder, PrometheusHandle};
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;

use dpp_common::{http_problem::Problem, shutdown};
use dpp_resolver::{config::Config, infra::cache::Cache, router, state::AppState};

/// Minimal per-IP fixed-window rate limiter for the public resolver. Lives in
/// the native binary only (the WASM/edge target relies on the edge platform's
/// own rate limiting), so the shared router and `AppState` stay untouched.
/// Hard cap on the number of per-IP buckets. Spoofed `X-Forwarded-For` floods
/// produce a fresh, never-expiring bucket per request; the expiry-only `retain`
/// can't bound that, so once the map exceeds this size it is cleared outright to
/// keep memory bounded regardless of input.
const MAX_BUCKETS: usize = 50_000;

/// How much smaller the expiry sweep's threshold is than the hard cap.
///
/// The sweep runs first and drops only *expired* buckets; the cap is the
/// backstop for when none are. Derived rather than a second constant so the two
/// cannot drift, and so a test can shrink both together — `MAX_BUCKETS /
/// SWEEP_DIVISOR` is exactly the 10,000 that was hardcoded here.
const SWEEP_DIVISOR: usize = 5;

struct RateLimiter {
    max: u32,
    window: Duration,
    /// Whether to count the address the one proxy in front of this service put at
    /// the end of `X-Forwarded-For`, instead of the TCP peer. Only safe when that
    /// proxy is the sole way in and sets the header (replacing it or appending to
    /// it). Off by default.
    trust_forwarded_for: bool,
    /// Hard cap on bucket count. Always [`MAX_BUCKETS`] in production —
    /// [`RateLimiter::new`] is the only constructor a binary calls.
    ///
    /// A field rather than a constant read directly so the bound can be proven
    /// against a small cap. The property under test is "the map never exceeds
    /// its cap", which does not depend on the cap being 50,000 — and driving
    /// 55,000 iterations through a debug build to assert it cost 50 seconds,
    /// making it the slowest test in the workspace by a factor of ~500.
    max_buckets: usize,
    buckets: Mutex<HashMap<IpAddr, (Instant, u32)>>,
    /// When the expiry sweep last ran. The sweep scans the whole map under the
    /// lock, so once the map is past its threshold it runs at most once per
    /// window rather than on every request.
    last_sweep: Mutex<Instant>,
}

impl RateLimiter {
    fn new(max: u32, window: Duration, trust_forwarded_for: bool) -> Self {
        Self {
            max,
            window,
            trust_forwarded_for,
            max_buckets: MAX_BUCKETS,
            buckets: Mutex::new(HashMap::new()),
            last_sweep: Mutex::new(Instant::now()),
        }
    }

    /// Shrink the bucket cap. Test-only: no binary path sets this.
    #[cfg(test)]
    fn with_max_buckets(mut self, max_buckets: usize) -> Self {
        self.max_buckets = max_buckets;
        self
    }

    /// Returns `true` if the request from `ip` is within the limit.
    fn check(&self, ip: IpAddr) -> bool {
        let now = Instant::now();
        let mut buckets = self.buckets.lock().unwrap();
        // Bound memory: drop expired buckets once the map grows large. A bucket
        // that has expired is unused whether or not it is still stored, so one
        // sweep per window reclaims everything the next window would.
        let mut last_sweep = self.last_sweep.lock().unwrap();
        if buckets.len() > self.max_buckets / SWEEP_DIVISOR
            && now.duration_since(*last_sweep) >= self.window
        {
            buckets.retain(|_, (start, _)| now.duration_since(*start) < self.window);
            *last_sweep = now;
        }
        drop(last_sweep);
        // Hard cap: under a flood of fresh (spoofed) IPs none are expired, so the
        // expiry retain above can't shrink the map. Clear it to stay bounded, but
        // reclaim expired buckets first: the gated sweep may not have run this
        // window, and clearing a map that expiry could have shrunk would reset
        // the counters of clients still inside their window.
        if buckets.len() > self.max_buckets {
            buckets.retain(|_, (start, _)| now.duration_since(*start) < self.window);
            *self.last_sweep.lock().unwrap() = now;
        }
        if buckets.len() > self.max_buckets {
            buckets.clear();
        }
        let entry = buckets.entry(ip).or_insert((now, 0));
        if now.duration_since(entry.0) >= self.window {
            *entry = (now, 0);
        }
        entry.1 += 1;
        entry.1 <= self.max
    }
}

fn client_ip(req: &Request, trust_forwarded_for: bool) -> IpAddr {
    // Only honour `X-Forwarded-For` when explicitly enabled (the resolver binds
    // 0.0.0.0 and may be directly reachable; an attacker can otherwise rotate the
    // header to mint a fresh bucket per request and bypass the limiter).
    //
    // The address counted is the LAST entry of the LAST header line: what the one
    // proxy in front of this service added, by replacing the client's value or by
    // appending to it. The first entry is the one a client writes, so counting it
    // would let a client choose its bucket behind any proxy that appends.
    // An unreadable entry is not guessed at: the peer's bucket is shared, never
    // chosen by the client.
    if trust_forwarded_for
        && let Some(last) = req
            .headers()
            .get_all("x-forwarded-for")
            .iter()
            .next_back()
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.rsplit(',').next())
            .and_then(|s| s.trim().parse::<IpAddr>().ok())
    {
        return last;
    }
    req.extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|c| c.0.ip())
        .unwrap_or(IpAddr::from([0, 0, 0, 0]))
}

async fn rate_limit_mw(
    State(limiter): State<Arc<RateLimiter>>,
    req: Request,
    next: Next,
) -> Response {
    // Never rate-limit health/readiness probes.
    let path = req.uri().path();
    if path == "/health" || path == "/ready" {
        return next.run(req).await;
    }
    if !limiter.check(client_ip(&req, limiter.trust_forwarded_for)) {
        metrics::counter!("rate_limit_rejections_total").increment(1);
        return (
            [(header::RETRY_AFTER, "60")],
            Problem::new(StatusCode::TOO_MANY_REQUESTS, "Too Many Requests").with_detail(
                "This address has sent more requests than it may in one minute. Try again \
                 when `Retry-After` has passed.",
            ),
        )
            .into_response();
    }
    next.run(req).await
}

#[tokio::main]
async fn main() -> ExitCode {
    // First: `.env` may hold `LOG_LEVEL` and `LOG_FORMAT`.
    dotenvy::dotenv().ok();
    dpp_common::telemetry::run(serve()).await
}

async fn serve() -> anyhow::Result<()> {
    let cfg = Config::from_env().context("Failed to load configuration")?;

    // Install the Prometheus recorder so the resolver's own counters
    // (`jws_verify_total`, `cache_requests_total`, …) are actually collected.
    // Without this they are silent no-ops — the public-facing tamper signal would
    // be lost (RT2-6). Served on a dedicated private listener (RT2-7).
    let prometheus_handle = Arc::new(
        PrometheusBuilder::new()
            .install_recorder()
            .context("Failed to install Prometheus metrics recorder")?,
    );
    dpp_common::metrics::record_build_info();
    spawn_metrics_server(cfg.metrics_addr.clone(), prometheus_handle);

    tracing::info!(
        redis_url = %dpp_common::config::redact_url_credentials(&cfg.redis_url),
        "connecting to Redis"
    );

    let cache =
        Cache::new(&cfg.redis_url, cfg.cache_ttl_secs).context("Failed to create Redis pool")?;

    // SSRF hardening. The DID-fetch target is operator-config-bound today,
    // but disabling redirect-following means even a future change that lets
    // passport data influence the DID URL — or a malicious operator DID host —
    // cannot bounce the resolver into an internal service via a 30x redirect.
    // (Private-IP blocking is deliberately NOT applied: the self-hosted/dev model
    // legitimately resolves the vault and DID over localhost.)
    let http = reqwest::Client::builder()
        .timeout(Duration::from_secs(5))
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .context("Failed to build HTTP client")?;

    let vault_base_url =
        std::env::var("VAULT_BASE_URL").unwrap_or_else(|_| "http://vault:8001".into());

    // The operator's did:web document (the signer's public key). Defaults to the
    // identity service co-located with the vault: `<host>/identity/.well-known/did.json`.
    let operator_did_url = std::env::var("OPERATOR_DID_URL").unwrap_or_else(|_| {
        let host = vault_base_url
            .strip_suffix("/vault")
            .unwrap_or(&vault_base_url);
        format!("{host}/identity/.well-known/did.json")
    });
    tracing::info!(
        operator_did_url,
        "verifying passport signatures against operator DID"
    );

    // Scan telemetry (privacy-safe aggregate resolution counts). Off unless
    // SCAN_INGEST_URL is configured: the resolver then accumulates counts in
    // memory and a background task flushes them to the node's internal,
    // mTLS-gated ingest endpoint. Unset (dev/test) means the resolver counts
    // nothing and behaves exactly as before.
    let scans_closed = CancellationToken::new();
    let (scan_counter, scan_flush) = match std::env::var("SCAN_INGEST_URL") {
        Ok(url) if !url.trim().is_empty() => {
            let flush_client =
                build_scan_flush_client().context("Failed to build scan-telemetry flush client")?;
            let interval_secs: u64 = std::env::var("SCAN_FLUSH_INTERVAL_SECS")
                .ok()
                .and_then(|v| v.parse().ok())
                .unwrap_or(300);
            let interval = Duration::from_secs(interval_secs);
            // The counter is built with the cadence rather than told it later:
            // every batch it drains declares the interval, which is what lets the
            // node judge staleness instead of assuming a value it cannot see.
            let counter = Arc::new(
                dpp_resolver::infra::scan_counter::ScanCounter::with_flush_interval(interval),
            );
            let flush = dpp_resolver::infra::scan_counter::spawn_scan_flush(
                counter.clone(),
                flush_client,
                url,
                interval,
                scans_closed.clone(),
            );
            tracing::info!(interval_secs, "scan telemetry enabled");
            (Some(counter), Some(flush))
        }
        _ => {
            tracing::info!("scan telemetry disabled (SCAN_INGEST_URL unset)");
            (None, None)
        }
    };

    let state = AppState {
        vault_base_url,
        operator_did_url,
        resolver_base_url: cfg.resolver_base_url.clone(),
        cache,
        http,
        scan_counter,
    };

    // Per-IP rate limit (default 120 requests/minute; override with RATE_LIMIT_RPM,
    // which `Config::from_env` has already refused to start on if it is not a count).
    let rpm = cfg.rate_limit_rpm;
    // Only trust X-Forwarded-For when running behind a known proxy that is the
    // sole way in and sets it. Off by default — the resolver binds 0.0.0.0 and may
    // be directly reachable, where the header is fully attacker-controlled.
    let trust_forwarded_for = std::env::var("TRUST_FORWARDED_FOR")
        .map(|v| v.eq_ignore_ascii_case("true") || v == "1")
        .unwrap_or(false);
    let limiter = Arc::new(RateLimiter::new(
        rpm,
        Duration::from_secs(60),
        trust_forwarded_for,
    ));
    tracing::info!(
        rpm,
        trust_forwarded_for,
        "resolver rate limit (requests/min per IP)"
    );

    let app =
        router::build(state).layer(axum::middleware::from_fn_with_state(limiter, rate_limit_mw));
    let addr = format!("0.0.0.0:{}", cfg.port);
    let listener = TcpListener::bind(&addr)
        .await
        .with_context(|| format!("Failed to bind to {addr}"))?;

    tracing::info!(addr, "dpp-resolver listening");
    // Asked to stop, the resolver accepts no new connection, answers the requests it
    // has, and then sends the scans it still holds in memory.
    let stop = CancellationToken::new();
    shutdown::cancel_on_signal(&stop).context("Failed to listen for a stop signal")?;
    let serving = async {
        axum::serve(
            listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .with_graceful_shutdown(stop.clone().cancelled_owned())
        .await
        .context("Server error")?;
        scans_closed.cancel();
        if let Some(flush) = scan_flush {
            flush.await.context("The scan flush task failed")?;
        }
        anyhow::Ok(())
    };
    shutdown::finish_within(shutdown::STOP_LIMIT, &stop, serving).await?;
    tracing::info!("dpp-resolver stopped");

    Ok(())
}

/// Build the reqwest client used to flush scan telemetry to the node's internal
/// ingest endpoint. When `SCAN_FLUSH_CLIENT_IDENTITY` points at a PEM bundle
/// (private key + certificate chain), the client presents it for mTLS — the
/// terminating proxy verifies `CN=odal-resolver`. Without it (local dev over
/// plain HTTP), a plain client is returned.
fn build_scan_flush_client() -> anyhow::Result<reqwest::Client> {
    let mut builder = reqwest::Client::builder().timeout(Duration::from_secs(10));
    if let Ok(path) = std::env::var("SCAN_FLUSH_CLIENT_IDENTITY")
        && !path.trim().is_empty()
    {
        let pem = std::fs::read(&path)
            .with_context(|| format!("reading scan-flush client identity PEM: {path}"))?;
        let identity =
            reqwest::Identity::from_pem(&pem).context("parsing scan-flush client identity PEM")?;
        builder = builder.identity(identity);
    }
    builder.build().context("building scan-flush client")
}

/// Spawn the Prometheus `/metrics` server on a dedicated private listener.
/// A bind/serve failure is logged but never takes the resolver down; `None` disables.
fn spawn_metrics_server(addr: Option<String>, handle: Arc<PrometheusHandle>) {
    match addr {
        Some(addr) => {
            tokio::spawn(async move {
                if let Err(e) = serve_metrics(&addr, handle).await {
                    tracing::error!(error = %e, "metrics server stopped");
                }
            });
        }
        None => tracing::info!("metrics endpoint disabled (METRICS_ADDR empty)"),
    }
}

async fn serve_metrics(addr: &str, handle: Arc<PrometheusHandle>) -> anyhow::Result<()> {
    let app = Router::new().route(
        "/metrics",
        get(move || {
            let h = handle.clone();
            async move { h.render() }
        }),
    );
    let listener = TcpListener::bind(addr)
        .await
        .with_context(|| format!("metrics: failed to bind {addr}"))?;
    tracing::info!(addr, "metrics endpoint listening (private)");
    axum::serve(listener, app)
        .await
        .context("metrics server error")?;
    Ok(())
}

#[cfg(test)]
mod security_regression {
    //! **RT2-3**: the resolver rate limiter must not be bypassable, nor grow
    //! memory without bound, via a rotating/spoofed `X-Forwarded-For` header.
    use super::*;
    use axum::body::Body;

    fn req_with_xff(xff: &str, socket: SocketAddr) -> Request {
        let mut req = Request::builder()
            .uri("/dpp/x")
            .header("x-forwarded-for", xff)
            .body(Body::empty())
            .unwrap();
        req.extensions_mut().insert(ConnectInfo(socket));
        req
    }

    #[test]
    fn xff_ignored_when_not_trusted() {
        let socket: SocketAddr = "203.0.113.7:443".parse().unwrap();
        let req = req_with_xff("10.0.0.1", socket);
        // Default (untrusted): the spoofed header is ignored, socket IP wins.
        assert_eq!(client_ip(&req, false), socket.ip());
    }

    #[test]
    fn xff_honoured_when_trusted() {
        let socket: SocketAddr = "203.0.113.7:443".parse().unwrap();
        let req = req_with_xff("10.0.0.1", socket);
        assert_eq!(client_ip(&req, true), "10.0.0.1".parse::<IpAddr>().unwrap());
    }

    /// A request carrying one `X-Forwarded-For` header line per entry, in order.
    fn req_with_xff_lines(lines: &[&str], socket: SocketAddr) -> Request {
        let mut builder = Request::builder().uri("/dpp/x");
        for line in lines {
            builder = builder.header("x-forwarded-for", *line);
        }
        let mut req = builder.body(Body::empty()).unwrap();
        req.extensions_mut().insert(ConnectInfo(socket));
        req
    }

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    const PEER: &str = "203.0.113.7:443";

    /// The entry a client writes comes first and the proxy adds its own after it,
    /// so counting the first entry lets a client pick its own rate-limit bucket by
    /// writing the header. Measured: Caddy with `trusted_proxies`, and nginx with
    /// `$proxy_add_x_forwarded_for`, both forward `<client's value>, <peer>`.
    #[test]
    fn the_entry_a_proxy_appended_is_counted_not_the_one_a_client_wrote() {
        let req = req_with_xff("6.6.6.6, 192.0.2.44", PEER.parse().unwrap());
        assert_eq!(client_ip(&req, true), ip("192.0.2.44"));
    }

    /// A proxy that replaces the header, as Caddy's `reverse_proxy` does by
    /// default, leaves one entry, and that entry is the client.
    #[test]
    fn a_single_entry_is_the_client() {
        let req = req_with_xff("192.0.2.44", PEER.parse().unwrap());
        assert_eq!(client_ip(&req, true), ip("192.0.2.44"));
    }

    /// Some proxies add their entry as a further header line instead of joining
    /// the existing one, and `HeaderMap::get` would return the client's line.
    #[test]
    fn the_last_header_line_is_the_one_the_proxy_added() {
        let req = req_with_xff_lines(&["6.6.6.6", "192.0.2.44"], PEER.parse().unwrap());
        assert_eq!(client_ip(&req, true), ip("192.0.2.44"));
    }

    #[test]
    fn the_last_entry_of_the_last_line_wins() {
        let req = req_with_xff_lines(
            &["6.6.6.6, 7.7.7.7", "8.8.8.8, 192.0.2.44 "],
            PEER.parse().unwrap(),
        );
        assert_eq!(client_ip(&req, true), ip("192.0.2.44"));
    }

    #[test]
    fn an_ipv6_entry_is_counted() {
        let req = req_with_xff("6.6.6.6, 2001:db8::7", PEER.parse().unwrap());
        assert_eq!(client_ip(&req, true), ip("2001:db8::7"));
    }

    /// An entry that is not an address is not guessed at. The peer's bucket is the
    /// safe direction: it can only be shared, never chosen by the client.
    #[test]
    fn an_unreadable_last_entry_falls_back_to_the_peer() {
        for header in [
            "192.0.2.44, not-an-ip",
            "192.0.2.44,",
            "192.0.2.44:8443",
            "",
        ] {
            let req = req_with_xff(header, PEER.parse().unwrap());
            assert_eq!(client_ip(&req, true), ip("203.0.113.7"), "{header:?}");
        }
    }

    #[test]
    fn no_header_means_the_peer() {
        let mut req = Request::builder()
            .uri("/dpp/x")
            .body(Body::empty())
            .unwrap();
        req.extensions_mut()
            .insert(ConnectInfo(PEER.parse::<SocketAddr>().unwrap()));
        assert_eq!(client_ip(&req, true), ip("203.0.113.7"));
    }

    /// A limited router with a two-request budget, the middleware in front of a
    /// handler that always answers, and a helper that sends one request through it.
    ///
    /// The `client_ip` tests above stop short of `rate_limit_mw`: a change that
    /// stopped the middleware calling it would leave them green while every client
    /// behind one proxy shared a single budget.
    fn limited_app(trust_forwarded_for: bool) -> Router {
        let limiter = Arc::new(RateLimiter::new(
            2,
            Duration::from_secs(60),
            trust_forwarded_for,
        ));
        Router::new()
            .route("/dpp/x", get(|| async { "ok" }))
            .layer(axum::middleware::from_fn_with_state(limiter, rate_limit_mw))
    }

    async fn status_for(app: &Router, forwarded_for: &str) -> StatusCode {
        use tower::ServiceExt;
        let proxy: SocketAddr = "198.51.100.1:443".parse().unwrap();
        app.clone()
            .oneshot(req_with_xff(forwarded_for, proxy))
            .await
            .unwrap()
            .status()
    }

    #[tokio::test]
    async fn clients_behind_one_proxy_get_separate_budgets_when_forwarding_is_trusted() {
        let app = limited_app(true);
        assert_eq!(status_for(&app, "192.0.2.1").await, StatusCode::OK);
        assert_eq!(status_for(&app, "192.0.2.1").await, StatusCode::OK);
        assert_eq!(
            status_for(&app, "192.0.2.1").await,
            StatusCode::TOO_MANY_REQUESTS,
            "a third request from one client is over its budget of two"
        );
        // Another client behind the same proxy, on the same peer address, still
        // has its own budget.
        assert_eq!(status_for(&app, "192.0.2.2").await, StatusCode::OK);
    }

    #[tokio::test]
    async fn a_forwarded_address_buys_no_second_budget_when_forwarding_is_not_trusted() {
        let app = limited_app(false);
        assert_eq!(status_for(&app, "192.0.2.1").await, StatusCode::OK);
        assert_eq!(status_for(&app, "192.0.2.2").await, StatusCode::OK);
        assert_eq!(
            status_for(&app, "192.0.2.3").await,
            StatusCode::TOO_MANY_REQUESTS,
            "three different forwarded addresses share the proxy's budget of two"
        );
    }

    #[tokio::test]
    async fn a_client_over_its_budget_gets_a_problem_document_that_says_when_to_return() {
        use tower::ServiceExt;
        let app = limited_app(true);
        for _ in 0..2 {
            assert_eq!(status_for(&app, "192.0.2.1").await, StatusCode::OK);
        }
        let proxy: SocketAddr = "198.51.100.1:443".parse().unwrap();
        let refused = app.oneshot(req_with_xff("192.0.2.1", proxy)).await.unwrap();
        assert_eq!(refused.status(), StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(refused.headers()[header::RETRY_AFTER], "60");
        assert_eq!(
            refused.headers()[header::CONTENT_TYPE],
            "application/problem+json"
        );
        let body = axum::body::to_bytes(refused.into_body(), 4096)
            .await
            .unwrap();
        let problem: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(problem["status"], 429);
    }

    #[test]
    fn bucket_map_stays_bounded_under_fresh_ip_flood() {
        // A flood of distinct, never-expiring IPs must not grow the map without
        // bound; the hard cap clears it well before it can exhaust memory.
        //
        // Driven against a small cap. The property is that the map never
        // exceeds `max_buckets`, which holds at any cap — and asserting it at
        // the production 50,000 meant 55,000 iterations through a debug build,
        // 50 seconds, and the slowest test in the workspace by ~500x. The cap's
        // production *value* is pinned separately below.
        const CAP: usize = 50;
        let limiter = RateLimiter::new(1, Duration::from_secs(3600), false).with_max_buckets(CAP);
        for i in 0u32..(CAP as u32 + 500) {
            let ip = IpAddr::from((0x0a00_0000u32 + i).to_be_bytes());
            limiter.check(ip);
        }
        let len = limiter.buckets.lock().unwrap().len();
        assert!(len <= CAP, "bucket map grew to {len}, cap {CAP}");
    }

    /// Reaching the hard cap reclaims expired buckets before it clears live ones.
    ///
    /// The gated sweep runs at most once a window, so the map can pass its cap
    /// while holding buckets that have already expired. Clearing it then reset
    /// every live counter, and a client that had spent its budget was let through
    /// again. The state is set directly rather than waited for, so the test does
    /// not depend on timing.
    #[test]
    fn the_hard_cap_reclaims_expired_buckets_before_clearing_live_ones() {
        let window = Duration::from_secs(60);
        let limiter = RateLimiter::new(1, window, false).with_max_buckets(4);
        let now = Instant::now();
        let stale = now
            .checked_sub(window * 2)
            .expect("the clock is more than two windows past its epoch");
        {
            let mut buckets = limiter.buckets.lock().unwrap();
            for i in 0u8..4 {
                buckets.insert(IpAddr::from([10, 0, 0, i]), (stale, 1));
            }
        }
        // The gated sweep has just run, so it will not run again this window.
        *limiter.last_sweep.lock().unwrap() = now;

        let client = ip("192.0.2.1");
        assert!(
            limiter.check(client),
            "the first request is within the limit"
        );
        // The map is now past its cap, and four of its five buckets have expired.
        assert!(
            !limiter.check(client),
            "a client that spent its budget is still limited"
        );
    }

    /// The cap the binary actually runs with.
    ///
    /// Separated from the property test so shrinking the cap there cannot
    /// quietly shrink it in production: that test proves the bound holds, this
    /// one proves the bound is the one we intend.
    #[test]
    fn the_default_limiter_uses_the_production_cap() {
        let limiter = RateLimiter::new(1, Duration::from_secs(60), false);
        assert_eq!(limiter.max_buckets, MAX_BUCKETS);
        assert_eq!(MAX_BUCKETS / SWEEP_DIVISOR, 10_000, "sweep threshold moved");
    }
}
