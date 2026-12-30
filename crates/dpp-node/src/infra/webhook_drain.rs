//! One drain pass over the webhook-delivery outbox.
//!
//! Fetches due rows and POSTs each to its receiver with an HMAC signature,
//! recording the terminal (`delivered`/`exhausted`) or transient (backoff)
//! outcome on the row. Extracted from the node's background loop so the delivery
//! semantics are unit-testable with a mock outbox + a local receiver — the loop
//! in `main` just calls this on a timer and refreshes the gauges.
//!
//! Structurally mirrors `registry_drain`: never panics, never propagates — a
//! per-row failure is recorded (`mark_*`) and the pass continues, so one bad row
//! cannot stall the queue.

use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;
use tokio_util::sync::CancellationToken;

use super::drain::recorded;

use dpp_types::WebhookOutbox;

type HmacSha256 = Hmac<Sha256>;

/// Max delivery attempts before a row is terminally `exhausted`.
pub const MAX_ATTEMPTS: i32 = 8;

/// Outcome tallies for one drain pass — surfaced to metrics and asserted in tests.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct DrainStats {
    /// Rows the receiver accepted (2xx) — terminal `delivered`.
    pub delivered: u32,
    /// Rows that failed transiently and were backed off for retry.
    pub retried: u32,
    /// Rows that reached terminal `exhausted` (attempt cap hit, or a target that
    /// resolved to a non-public address).
    pub exhausted: u32,
}

/// Signature header value: `t=<unix>,v1=<hex(HMAC-SHA256(secret, "<t>.<body>"))>`.
/// Binding the timestamp into the signed string gives receivers replay
/// protection (reject stale `t`); the raw `body` is signed verbatim so the
/// receiver signs exactly the bytes it received.
fn signature_header(secret: &str, timestamp: i64, body: &str) -> String {
    let mut mac = <HmacSha256 as KeyInit>::new_from_slice(secret.as_bytes())
        .expect("HMAC accepts any key length");
    mac.update(format!("{timestamp}.{body}").as_bytes());
    let digest = hex::encode(mac.finalize().into_bytes());
    format!("t={timestamp},v1={digest}")
}

/// Delivery-time SSRF check, returning the client the delivery must use.
///
/// This used to call `url_guard::assert_public_target` and then hand the *URL*
/// to the shared client. Those are two independent resolutions with nothing
/// binding them: the guard approves one answer, and the client resolves the name
/// again to connect — so a zero-TTL record alternating a public and an internal
/// address passes the check and connects internally. The guard's own
/// documentation says exactly this and names the remedy, and every other
/// outbound path here already took it. This was the last one that had not, and
/// the only one whose target is supplied entirely by an operator.
///
/// So the check now yields a **pinned** client rather than a verdict: it can
/// only reach the addresses that were approved, and nothing between the check
/// and the connection can change the destination.
///
/// The `allow_private` opt-out is webhook-specific and stays here: a
/// self-hosting operator may legitimately deliver to their *own* internal
/// receiver, which is a target they chose. It must never be extended to a target
/// a caller supplies.
async fn client_for_target(
    shared: &reqwest::Client,
    url_str: &str,
    allow_private: bool,
) -> Result<reqwest::Client, String> {
    if allow_private {
        return Ok(shared.clone());
    }
    dpp_common::outbound::pinned_client_for(shared, url_str)
        .await
        .map_err(|e| e.to_string())
}

/// Record a transient failure: back off and retry, unless the attempt cap is
/// reached in which case the row is terminally `exhausted`.
async fn back_off_or_exhaust(
    outbox: &Arc<dyn WebhookOutbox>,
    delivery_id: uuid::Uuid,
    attempts: i32,
    reason: String,
    stats: &mut DrainStats,
) {
    if attempts + 1 >= MAX_ATTEMPTS {
        let write = outbox
            .mark_exhausted(delivery_id, format!("max attempts reached: {reason}"))
            .await;
        recorded(delivery_id, "exhausted", write);
        metrics::counter!("webhook_delivery_total", "outcome" => "exhausted").increment(1);
        stats.exhausted += 1;
    } else {
        recorded(
            delivery_id,
            "failed attempt",
            outbox.mark_attempt_failed(delivery_id, reason).await,
        );
        metrics::counter!("webhook_delivery_total", "outcome" => "retried").increment(1);
        stats.retried += 1;
    }
}

/// The shared client a drain delivers with, wherever no pinned client replaces
/// it.
///
/// No redirects. `pinned_client_for` hands this client back **unchanged** for
/// an IP-literal target — correctly, since there is no name to rebind — and
/// [`client_for_target`] does the same for the `WEBHOOK_ALLOW_PRIVATE_TARGETS`
/// opt-out. Without a policy here, `reqwest`'s default follows up to ten, so a
/// receiver on an approved public literal could answer `302 Location:
/// https://169.254.169.254/…` and be followed to an address the guard never
/// checked. That is the window pinning exists to close, reachable through the
/// one branch that skips it.
///
/// `build_guarded_client` is deliberately not reused despite carrying this same
/// policy: its `DEFAULT_TIMEOUT` is 5s, chosen because its callers verify
/// something and fail closed, where waiting longer buys nothing. A webhook
/// delivery is not a verification — a slow receiver is ordinary, and the outbox
/// already has retry and backoff — so it keeps 10s. The policy is shared; the
/// timeout is not, and that difference is the reason.
///
/// # Panics
///
/// If the client cannot be built, which only a TLS backend that fails to
/// initialise causes. Falling back to `Client::default()` instead would hand
/// the drain a client that follows redirects.
#[must_use]
pub fn delivery_client() -> reqwest::Client {
    reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(std::time::Duration::from_secs(10))
        .build()
        .expect("a client with only a redirect policy and a timeout builds")
}

/// Drain up to `batch` due deliveries once.
pub async fn drain_once(
    outbox: &Arc<dyn WebhookOutbox>,
    client: &reqwest::Client,
    batch: i64,
    allow_private: bool,
    stop: &CancellationToken,
) -> DrainStats {
    let mut stats = DrainStats::default();
    let due = match outbox.due(batch).await {
        Ok(rows) => rows,
        Err(e) => {
            tracing::warn!(error = %e, "webhook outbox drain: query failed");
            return stats;
        }
    };
    for row in due {
        // Between two rows, so that a stop does not leave one done and unrecorded.
        if stop.is_cancelled() {
            break;
        }
        let id = row.delivery_id;

        // The delivery uses the client this returns, never the shared one: it is
        // pinned to the addresses the guard approved.
        let delivery_client = match client_for_target(client, &row.url, allow_private).await {
            Ok(c) => c,
            Err(reason) => {
                tracing::warn!(delivery_id = %id, reason = %reason, "webhook target blocked");
                let write = outbox
                    .mark_exhausted(id, format!("blocked target: {reason}"))
                    .await;
                recorded(id, "exhausted", write);
                metrics::counter!("webhook_delivery_total", "outcome" => "blocked").increment(1);
                stats.exhausted += 1;
                continue;
            }
        };

        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or_default();
        let signature = signature_header(&row.secret, ts, &row.body);

        let started = std::time::Instant::now();
        let mut delivery = delivery_client
            .post(&row.url)
            .header("Content-Type", "application/json")
            .header("X-Odal-Signature", signature)
            .header("X-Odal-Delivery", id.to_string())
            .header("X-Odal-Event", &row.event_type);
        // Outside the signature: a handle for support, nothing to act on.
        if let Some(request_id) = &row.request_id {
            delivery = delivery.header("X-Odal-Request-Id", request_id);
        }
        let resp = delivery.body(row.body.clone()).send().await;
        metrics::histogram!("webhook_delivery_seconds").record(started.elapsed().as_secs_f64());

        match resp {
            Ok(r) if r.status().is_success() => {
                recorded(id, "delivered", outbox.mark_delivered(id).await);
                metrics::counter!("webhook_delivery_total", "outcome" => "delivered").increment(1);
                stats.delivered += 1;
            }
            Ok(r) => {
                // Any non-2xx (4xx or 5xx) backs off and retries up to the cap,
                // then exhausts. A brief 4xx during a receiver deploy must not
                // permanently kill the subscription; the cap bounds the retries.
                back_off_or_exhaust(
                    outbox,
                    id,
                    row.attempts,
                    format!("receiver returned {}", r.status()),
                    &mut stats,
                )
                .await;
            }
            Err(e) => {
                back_off_or_exhaust(outbox, id, row.attempts, e.to_string(), &mut stats).await;
            }
        }
    }
    stats
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_receiver_holding_the_secret_can_verify_the_header() {
        let secret = uuid::Uuid::now_v7().simple().to_string();
        let header = signature_header(&secret, 1_700_000_000, r#"{"a":1}"#);
        let digest = header
            .strip_prefix("t=1700000000,v1=")
            .expect("the header names the time and the scheme");

        // Checked as a receiver does it, from the documented message and not by
        // calling the function under test a second time.
        let verifies = |message: &str| {
            let mut mac = <HmacSha256 as KeyInit>::new_from_slice(secret.as_bytes()).unwrap();
            mac.update(message.as_bytes());
            mac.verify_slice(&hex::decode(digest).expect("hex")).is_ok()
        };
        assert!(verifies(r#"1700000000.{"a":1}"#));
        assert!(!verifies(r#"1700000000.{"a":2}"#), "another body");
        assert!(!verifies(r#"1700000001.{"a":1}"#), "another time");
    }

    #[tokio::test]
    async fn blocks_loopback_and_metadata_targets_by_default() {
        let shared = reqwest::Client::new();
        assert!(
            client_for_target(&shared, "https://127.0.0.1/hook", false)
                .await
                .is_err()
        );
        assert!(
            client_for_target(&shared, "https://169.254.169.254/latest", false)
                .await
                .is_err()
        );
        // Bracketed IPv6 loopback must be caught (host_str keeps the brackets).
        assert!(
            client_for_target(&shared, "https://[::1]/hook", false)
                .await
                .is_err()
        );
        // Opt-in permits a private literal.
        assert!(
            client_for_target(&shared, "https://127.0.0.1/hook", true)
                .await
                .is_ok()
        );
        // Non-https is always refused.
        assert!(
            client_for_target(&shared, "http://example.com/hook", false)
                .await
                .is_err()
        );
    }

    /// The point of the change: a refused target yields **no client at all**, so
    /// a delivery cannot be attempted against it.
    ///
    /// The previous shape returned a verdict and left the caller holding a
    /// client that could still reach anywhere — which is what let the check and
    /// the connection disagree. Asserting on the returned value rather than on a
    /// boolean is what pins that.
    #[tokio::test]
    async fn a_refused_target_yields_no_client() {
        let shared = reqwest::Client::new();
        let refused = client_for_target(&shared, "https://169.254.169.254/latest", false).await;
        assert!(
            refused.is_err(),
            "the metadata endpoint must not produce a usable client"
        );
    }

    /// Serve `router` on a loopback port and return its base URL.
    async fn serve(router: axum::Router) -> String {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind a loopback port");
        let addr = listener.local_addr().expect("local address");
        tokio::spawn(async move { axum::serve(listener, router).await });
        format!("http://{addr}")
    }

    /// A receiver that redirects is not followed: the delivery stops at its
    /// `302`, and the address it points to is never contacted.
    ///
    /// The target stands in for the metadata endpoint, an address the guard
    /// never checked. The client is obtained through `client_for_target` with
    /// the private opt-out, one of the two branches that hand back the shared
    /// client unchanged (an IP literal is the other), so it is the client a
    /// delivery to such a receiver really uses.
    ///
    /// A plain `reqwest::Client` goes first, against the same pair, and must
    /// follow: without that, a counter left at zero would prove nothing.
    #[tokio::test]
    async fn a_delivery_does_not_follow_a_redirect() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let hits = Arc::new(AtomicUsize::new(0));
        let counted = hits.clone();
        let unchecked = serve(axum::Router::new().fallback(move || {
            counted.fetch_add(1, Ordering::SeqCst);
            async { "reached" }
        }))
        .await;
        let receiver = serve(axum::Router::new().fallback(move || {
            let location = format!("{unchecked}/latest/meta-data");
            async move {
                (
                    axum::http::StatusCode::FOUND,
                    [(axum::http::header::LOCATION, location)],
                )
            }
        }))
        .await;
        let hook = format!("{receiver}/hook");

        let followed = reqwest::Client::new()
            .post(&hook)
            .send()
            .await
            .expect("control request");
        assert_eq!(followed.status(), 200, "the control client follows");
        assert_eq!(hits.load(Ordering::SeqCst), 1, "and reaches the target");

        let client = client_for_target(&delivery_client(), &hook, true)
            .await
            .expect("the opt-out permits a loopback receiver");
        let delivered = client.post(&hook).send().await.expect("delivery request");
        assert_eq!(
            delivered.status(),
            302,
            "the redirect is the receiver's answer, not a hop to take"
        );
        assert_eq!(
            hits.load(Ordering::SeqCst),
            1,
            "the address the redirect named was contacted"
        );
    }
}
