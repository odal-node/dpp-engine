//! One drain pass over the webhook-delivery outbox.
//!
//! Gives every receiver with a delivery due its own turn, several at once, and
//! POSTs what is due with an HMAC signature, recording what became of each row.
//! Extracted from the node's background loop so the delivery semantics are
//! unit-testable with a mock outbox + a local receiver — the loop in `main` just
//! calls this on a timer and refreshes the gauges.
//!
//! Like `registry_drain` it never panics and never propagates. What it adds is
//! that receivers are independent: one that does not answer, or answers slowly,
//! takes time from nobody else's turn, and the pass is over before the next is due.

use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use futures::StreamExt;
use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;
use tokio_util::sync::CancellationToken;

use super::drain::{DRAIN_INTERVAL, recorded};

use dpp_types::{WebhookDeliveryRow, WebhookOutbox};

type HmacSha256 = Hmac<Sha256>;

/// How long a delivery is tried before it is given up, from when it was queued.
/// Long enough for a receiver that goes down on a Friday evening to be put right on
/// Monday.
pub const GIVE_UP_AFTER: Duration = Duration::from_secs(3 * 24 * 3600);

/// How often a delivery is tried at least, however old it is.
pub const LEAST_ATTEMPTS: i32 = 8;

/// How long one delivery may take, from resolving the receiver's name to its answer.
const DELIVERY_TIMEOUT: Duration = Duration::from_secs(10);

/// How long a receiver's turn goes on starting deliveries. What is left waits for the
/// next pass.
const TURN: Duration = Duration::from_secs(20);

/// A turn that starts its last delivery at the last moment is still over before the
/// next pass is due, so a slow receiver never delays another one's next turn.
const _: () = assert!(
    TURN.as_secs() + DELIVERY_TIMEOUT.as_secs() <= DRAIN_INTERVAL.as_secs(),
    "a pass must end before the next one is due"
);

/// How many receivers have their turn at the same time.
const RECEIVERS_AT_ONCE: usize = 20;

/// Outcome tallies for one drain pass — surfaced to metrics and asserted in tests.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct DrainStats {
    /// Rows the receiver accepted (2xx) — terminal `delivered`.
    pub delivered: u32,
    /// Rows that failed and were backed off for retry.
    pub retried: u32,
    /// Rows that were given up — terminal `exhausted`.
    pub exhausted: u32,
    /// Rows whose webhook was removed — terminal `cancelled`.
    pub cancelled: u32,
}

/// What became of one delivery attempt.
enum Outcome {
    /// The receiver accepted it.
    Delivered,
    /// The receiver answered and did not accept this one. The next may be accepted.
    Refused(String),
    /// The receiver did not answer, or asked to be left alone for now. The next would
    /// fare no better.
    Unavailable(String),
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
/// already has retry and backoff — so it gets [`DELIVERY_TIMEOUT`]. The policy is
/// shared; the timeout is not, and that difference is the reason. [`send`] sets it
/// on the request too, because a pinned client brings the 5s with it.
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
        .timeout(DELIVERY_TIMEOUT)
        .build()
        .expect("a client with only a redirect policy and a timeout builds")
}

/// POST `row` with `client`, signed, and judge the answer.
async fn send(client: &reqwest::Client, row: &WebhookDeliveryRow) -> Outcome {
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or_default();
    let signature = signature_header(&row.secret, ts, &row.body);

    let mut delivery = client
        .post(&row.url)
        .timeout(DELIVERY_TIMEOUT)
        .header("Content-Type", "application/json")
        .header("X-Odal-Signature", signature)
        .header("X-Odal-Delivery", row.delivery_id.to_string())
        .header("X-Odal-Event", &row.event_type);
    // Outside the signature: a handle for support, nothing to act on.
    if let Some(request_id) = &row.request_id {
        delivery = delivery.header("X-Odal-Request-Id", request_id);
    }
    let answer = delivery.body(row.body.clone()).send().await;

    match answer.map(|r| r.status()) {
        Ok(status) if status.is_success() => Outcome::Delivered,
        // The two answers that mean "not now" rather than "not this".
        Ok(
            status @ (reqwest::StatusCode::TOO_MANY_REQUESTS
            | reqwest::StatusCode::SERVICE_UNAVAILABLE),
        ) => Outcome::Unavailable(format!("receiver returned {status}")),
        // Any other answer, 4xx or 5xx, is about this delivery until proven
        // otherwise: a receiver that fails on one kind of event must not keep the
        // rest from it.
        Ok(status) => Outcome::Refused(format!("receiver returned {status}")),
        // Told in words: the error's own text repeats the address.
        Err(e) if e.is_timeout() => no_answer_in_time(),
        Err(e) if e.is_connect() => Outcome::Unavailable("could not connect".into()),
        Err(e) => Outcome::Unavailable(e.without_url().to_string()),
    }
}

fn no_answer_in_time() -> Outcome {
    Outcome::Unavailable(format!(
        "no answer within {} seconds",
        DELIVERY_TIMEOUT.as_secs()
    ))
}

/// Make one attempt at `row`.
///
/// An address the guard refuses, or a name that does not resolve, is a failed attempt
/// like any other: nothing is sent, and the name may resolve, or point elsewhere, by
/// the next one.
async fn deliver(
    shared: &reqwest::Client,
    row: &WebhookDeliveryRow,
    allow_private: bool,
) -> Outcome {
    let attempt = async {
        // The delivery uses the client this returns, never the shared one: it is
        // pinned to the addresses the guard approved.
        match client_for_target(shared, &row.url, allow_private).await {
            Ok(client) => send(&client, row).await,
            Err(reason) => Outcome::Unavailable(reason),
        }
    };
    let started = Instant::now();
    // Around both: resolving the name has no time limit of its own.
    let outcome = tokio::time::timeout(DELIVERY_TIMEOUT, attempt)
        .await
        .unwrap_or_else(|_| no_answer_in_time());
    metrics::histogram!("webhook_delivery_seconds").record(started.elapsed().as_secs_f64());
    outcome
}

/// Give one receiver its turn: what is due for it, one after the other, until nothing
/// is, its time is up, or it turns out to be unavailable.
async fn turn(
    outbox: &Arc<dyn WebhookOutbox>,
    client: &reqwest::Client,
    subscription_id: uuid::Uuid,
    allow_private: bool,
    stop: &CancellationToken,
) -> DrainStats {
    let mut stats = DrainStats::default();
    let started = Instant::now();
    // Asked between two rows, so that a stop does not leave one done and unrecorded.
    while !stop.is_cancelled() && started.elapsed() < TURN {
        // One at a time, so that a webhook removed during its turn gets no more.
        let row = match outbox.next_due(subscription_id).await {
            Ok(Some(row)) => row,
            Ok(None) => break,
            Err(e) => {
                tracing::warn!(%subscription_id, error = %e, "webhook outbox drain: query failed");
                break;
            }
        };
        let id = row.delivery_id;
        let (outcome, reason, unavailable) = match deliver(client, &row, allow_private).await {
            Outcome::Delivered => ("delivered", None, false),
            Outcome::Refused(reason) => ("retried", Some(reason), false),
            Outcome::Unavailable(reason) => ("retried", Some(reason), true),
        };
        metrics::counter!("webhook_delivery_total", "outcome" => outcome).increment(1);
        let written = match reason {
            None => {
                stats.delivered += 1;
                recorded(id, "delivered", outbox.mark_delivered(id).await)
            }
            Some(reason) => {
                // Once per spell of unavailability and once per refused delivery, not
                // at every retry of three days.
                if unavailable && row.unavailable_since.is_none() {
                    tracing::warn!(%subscription_id, %reason, "a webhook receiver is unavailable; what is queued for it waits");
                } else if !unavailable && row.attempts == 0 {
                    tracing::warn!(%subscription_id, delivery_id = %id, %reason, "a webhook receiver did not accept a delivery; it is tried again");
                }
                stats.retried += 1;
                let write = outbox.mark_attempt_failed(id, reason, unavailable).await;
                recorded(id, "failed attempt", write)
            }
        };
        if !unavailable && row.unavailable_since.is_some() {
            tracing::info!(%subscription_id, "a webhook receiver answers again");
        }
        // Unwritten, the row is still the one that is due: going on would send it again
        // at once.
        if unavailable || !written {
            break;
        }
    }
    stats
}

/// End what is to be tried no more, then give every receiver with a delivery due its
/// turn.
pub async fn drain_once(
    outbox: &Arc<dyn WebhookOutbox>,
    client: &reqwest::Client,
    allow_private: bool,
    stop: &CancellationToken,
) -> DrainStats {
    let mut stats = DrainStats::default();
    match outbox.close_overdue(GIVE_UP_AFTER, LEAST_ATTEMPTS).await {
        Ok(closed) => {
            stats.exhausted = closed.exhausted;
            stats.cancelled = closed.cancelled;
            for (outcome, count) in [
                ("exhausted", closed.exhausted),
                ("cancelled", closed.cancelled),
            ] {
                metrics::counter!("webhook_delivery_total", "outcome" => outcome)
                    .increment(count.into());
            }
        }
        Err(e) => {
            tracing::warn!(error = %e, "webhook outbox drain: overdue deliveries not closed");
        }
    }
    let receivers = match outbox.receivers_due().await {
        Ok(receivers) => receivers,
        Err(e) => {
            tracing::warn!(error = %e, "webhook outbox drain: query failed");
            return stats;
        }
    };
    futures::stream::iter(receivers)
        .map(|receiver| turn(outbox, client, receiver, allow_private, stop))
        .buffer_unordered(RECEIVERS_AT_ONCE)
        .fold(stats, |mut sum, turn| async move {
            sum.delivered += turn.delivered;
            sum.retried += turn.retried;
            sum
        })
        .await
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use async_trait::async_trait;
    use axum::http::StatusCode;
    use dpp_domain::DppError;
    use dpp_types::{WebhookClosed, WebhookCounts};
    use uuid::Uuid;

    use super::*;

    /// A queue in memory. What has been tried is not due again.
    #[derive(Default)]
    struct MemoryOutbox {
        due: Mutex<Vec<WebhookDeliveryRow>>,
        /// What was written down, as `delivered` or the reason of the failed attempt.
        written: Mutex<Vec<(Uuid, String)>>,
        /// Whether an outcome can be written at all.
        broken: bool,
    }

    impl MemoryOutbox {
        fn write(&self, delivery: Uuid, outcome: String) -> Result<(), DppError> {
            if self.broken {
                return Err(DppError::Internal("the database is away".into()));
            }
            self.due
                .lock()
                .unwrap()
                .retain(|r| r.delivery_id != delivery);
            self.written.lock().unwrap().push((delivery, outcome));
            Ok(())
        }
    }

    #[async_trait]
    impl WebhookOutbox for MemoryOutbox {
        async fn enqueue(&self, _: &str, _: &str, _: Option<&str>) -> Result<u64, DppError> {
            Ok(0)
        }

        async fn enqueue_for(
            &self,
            _: Uuid,
            _: &str,
            _: &str,
            _: Option<&str>,
        ) -> Result<u64, DppError> {
            Ok(0)
        }

        async fn receivers_due(&self) -> Result<Vec<Uuid>, DppError> {
            let due = self.due.lock().unwrap();
            let mut receivers: Vec<Uuid> = due.iter().map(|r| r.subscription_id).collect();
            receivers.dedup();
            Ok(receivers)
        }

        async fn next_due(&self, receiver: Uuid) -> Result<Option<WebhookDeliveryRow>, DppError> {
            let due = self.due.lock().unwrap();
            Ok(due.iter().find(|r| r.subscription_id == receiver).cloned())
        }

        async fn mark_delivered(&self, delivery: Uuid) -> Result<(), DppError> {
            self.write(delivery, "delivered".into())
        }

        async fn mark_attempt_failed(
            &self,
            delivery: Uuid,
            reason: String,
            _: bool,
        ) -> Result<(), DppError> {
            self.write(delivery, reason)
        }

        async fn close_overdue(&self, _: Duration, _: i32) -> Result<WebhookClosed, DppError> {
            Ok(WebhookClosed::default())
        }

        async fn status_counts(&self) -> Result<WebhookCounts, DppError> {
            Ok(WebhookCounts::default())
        }
    }

    /// `count` deliveries due for one receiver.
    fn due_for(url: &str, count: usize) -> Vec<WebhookDeliveryRow> {
        let subscription_id = Uuid::now_v7();
        (0..count)
            .map(|_| WebhookDeliveryRow {
                delivery_id: Uuid::now_v7(),
                subscription_id,
                url: url.to_owned(),
                secret: Uuid::now_v7().simple().to_string(),
                event_type: dpp_common::event::subjects::PASSPORT_PUBLISHED.into(),
                body: "{}".into(),
                request_id: None,
                attempts: 0,
                unavailable_since: None,
            })
            .collect()
    }

    async fn pass(outbox: MemoryOutbox, allow_private: bool) -> (DrainStats, Vec<String>) {
        let outbox = Arc::new(outbox);
        let queue = outbox.clone() as Arc<dyn WebhookOutbox>;
        let stop = CancellationToken::new();
        let stats = drain_once(&queue, &delivery_client(), allow_private, &stop).await;
        let written = outbox.written.lock().unwrap();
        (
            stats,
            written.iter().map(|(_, said)| said.clone()).collect(),
        )
    }

    /// A receiver that answers each delivery with the next of `answers`, and repeats
    /// the last.
    async fn answering(answers: &'static [StatusCode]) -> (String, Arc<Mutex<usize>>) {
        let hits = Arc::new(Mutex::new(0));
        let counted = hits.clone();
        let url = serve(axum::Router::new().fallback(move || {
            let mut hit = counted.lock().unwrap();
            let answer = answers[(*hit).min(answers.len() - 1)];
            *hit += 1;
            async move { answer }
        }))
        .await;
        (url, hits)
    }

    /// A receiver that takes the connection and never answers costs the others nothing:
    /// theirs arrives while it is still being waited for.
    #[tokio::test]
    async fn a_silent_receiver_does_not_hold_up_another() {
        let silent = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind a loopback port");
        let silent_url = format!("http://{}", silent.local_addr().expect("local address"));
        let (arrived, mut arrival) = tokio::sync::mpsc::channel::<()>(1);
        let healthy_url = serve(axum::Router::new().fallback(move || {
            let arrived = arrived.clone();
            async move { arrived.send(()).await.expect("the test is waiting") }
        }))
        .await;

        let mut due = due_for(&silent_url, 3);
        due.extend(due_for(&healthy_url, 1));
        let outbox = MemoryOutbox {
            due: Mutex::new(due),
            ..MemoryOutbox::default()
        };
        tokio::select! {
            _ = pass(outbox, true) => panic!("the silent receiver is waited for"),
            arrived = tokio::time::timeout(DELIVERY_TIMEOUT / 2, arrival.recv()) => {
                assert_eq!(arrived, Ok(Some(())), "the healthy receiver waits for the silent one");
            }
        }
    }

    /// "Not now" ends the receiver's turn with what is queued for it untouched. Any other
    /// answer is about the one delivery, and the next is sent.
    #[tokio::test]
    async fn an_unavailable_receiver_is_left_alone_and_a_refusal_is_not_the_end() {
        for unavailable in [
            &[StatusCode::SERVICE_UNAVAILABLE],
            &[StatusCode::TOO_MANY_REQUESTS],
        ] {
            let (url, hits) = answering(unavailable).await;
            let outbox = MemoryOutbox {
                due: Mutex::new(due_for(&url, 3)),
                ..MemoryOutbox::default()
            };
            let (stats, _) = pass(outbox, true).await;
            assert_eq!(*hits.lock().unwrap(), 1, "{unavailable:?}");
            assert_eq!((stats.retried, stats.delivered), (1, 0), "{unavailable:?}");
        }

        for refusal in [
            &[StatusCode::BAD_REQUEST, StatusCode::OK],
            &[StatusCode::INTERNAL_SERVER_ERROR, StatusCode::OK],
        ] {
            let (url, hits) = answering(refusal).await;
            let outbox = MemoryOutbox {
                due: Mutex::new(due_for(&url, 3)),
                ..MemoryOutbox::default()
            };
            let (stats, _) = pass(outbox, true).await;
            assert_eq!(*hits.lock().unwrap(), 3, "{refusal:?}");
            assert_eq!((stats.retried, stats.delivered), (1, 2), "{refusal:?}");
        }
    }

    /// A name that does not resolve, or an address the guard refuses, is tried again:
    /// the name server may be away for a minute.
    #[tokio::test]
    async fn a_target_that_cannot_be_reached_by_name_is_tried_again() {
        for url in ["https://receiver.invalid/hook", "https://127.0.0.1/hook"] {
            let outbox = MemoryOutbox {
                due: Mutex::new(due_for(url, 1)),
                ..MemoryOutbox::default()
            };
            let (stats, written) = pass(outbox, false).await;
            assert_eq!(
                (stats.retried, stats.exhausted),
                (1, 0),
                "{url}: {written:?}"
            );
        }
    }

    /// Some receivers carry a secret in their address, so no error repeats it.
    #[tokio::test]
    async fn a_failed_attempt_is_written_down_without_the_address() {
        let gone = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind a loopback port");
        let url = format!("http://{}/hook", gone.local_addr().expect("local address"));
        drop(gone);
        let outbox = MemoryOutbox {
            due: Mutex::new(due_for(&url, 1)),
            ..MemoryOutbox::default()
        };
        assert_eq!(pass(outbox, true).await.1, ["could not connect"]);
    }

    /// The client pinned to a named receiver comes with a shorter limit of its own. A
    /// delivery has its full time whatever client it is sent with.
    #[tokio::test]
    async fn a_slow_receiver_has_the_full_time_whatever_the_client_allows() {
        let url = serve(axum::Router::new().fallback(|| async {
            tokio::time::sleep(Duration::from_millis(300)).await;
        }))
        .await;
        let hasty = reqwest::Client::builder()
            .timeout(Duration::from_millis(50))
            .build()
            .expect("a client");
        hasty
            .post(&url)
            .send()
            .await
            .expect_err("the control gives up");

        let outcome = send(&hasty, &due_for(&url, 1)[0]).await;
        assert!(matches!(outcome, Outcome::Delivered));
    }

    /// With the outcome unwritten the row is still the one that is due. It waits for the
    /// next pass, instead of being sent over and over in this one.
    #[tokio::test]
    async fn a_delivery_that_cannot_be_written_down_is_not_sent_again_at_once() {
        let (url, hits) = answering(&[StatusCode::OK]).await;
        let outbox = MemoryOutbox {
            due: Mutex::new(due_for(&url, 2)),
            broken: true,
            ..MemoryOutbox::default()
        };
        pass(outbox, true).await;
        assert_eq!(*hits.lock().unwrap(), 1);
    }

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
