//! In-memory scan/QR-render accumulator and its periodic flush to the node.
//!
//! The resolver has no database — keeping it stateless is what lets it target an
//! edge runtime. So scan counts live in RAM: each successful resolution bumps a
//! `(dpp_id, day, variant)` counter; the QR-image endpoint bumps a separate
//! `(dpp_id, day)` counter. A background task drains the maps every interval and
//! POSTs the aggregate to the node's internal, mTLS-gated ingest endpoint.
//!
//! Loss model: a crash loses at most the un-flushed window, which only ever
//! *under*-counts — the safe direction for a number an operator may cite. An
//! ordinary stop sends that window before the process ends. A transient flush
//! failure is not a loss either: the batch is held and re-sent.
//!
//! # Why a failed window is held rather than folded back in
//!
//! It used to be folded back into the live counters (`merge_back`), and that
//! double-counted. The ingest is additive —
//! `count = odal.scan_telemetry.count + EXCLUDED.count` — so a request the node
//! **committed** whose response was then lost (a read timeout, a `5xx` from
//! anything in front of it) came back on the next tick and was added again.
//! The old code reasoned about the transaction being atomic, which it is, and
//! not about the acknowledgement being lost, which is the case that matters.
//!
//! Folding back also made the window un-identifiable: the next drain produced a
//! *superset* of the failed one, so no key minted at drain time could describe
//! two consecutive attempts, and nothing downstream could recognise the resend.
//!
//! So a failed batch is held verbatim under a stable id and re-sent byte for
//! byte as an `Idempotency-Key`, while new counts accumulate for a later batch.
//! At most one batch is ever held, because a new one is not drained until the
//! held one is resolved — so this bounds memory as well as fixing the count.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::Duration;

use chrono::{NaiveDate, Utc};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use dpp_common::scan::{QrRenderBatchEntry, ScanBatch, ScanBatchEntry, ScanVariant};

/// Cap on distinct keys held per map, so a stuck ingest endpoint or a flood of
/// distinct `dpp_id`s can't grow the resolver's memory without bound. Once at
/// capacity, increments to keys not already tracked are dropped (existing keys
/// keep counting) — an undercount, the safe direction for this number.
const MAX_TRACKED_KEYS: usize = 50_000;

/// A drained batch and the key that identifies it across attempts.
///
/// The id never appears in the payload — it travels as the `Idempotency-Key`
/// header — so re-sending is byte-identical, which is what the node's
/// fingerprint check requires.
#[derive(Clone, Debug)]
pub struct KeyedBatch {
    /// Stable across every attempt at this exact batch.
    pub id: Uuid,
    /// The counts, in the order they were drained. Re-serialising the same
    /// value yields the same bytes, which is why the batch is held as a value
    /// rather than re-drained.
    pub batch: ScanBatch,
}

/// Thread-safe accumulator of aggregate scan and QR-render counts.
#[derive(Default)]
pub struct ScanCounter {
    scans: Mutex<HashMap<(String, NaiveDate, ScanVariant), u64>>,
    qr_renders: Mutex<HashMap<(String, NaiveDate), u64>>,
    /// The one batch awaiting a confirmed delivery, if any. New counts keep
    /// landing in the maps above meanwhile; nothing new is drained until this
    /// is resolved, which is what caps the hold at one batch.
    pending: Mutex<Option<KeyedBatch>>,
    /// This resolver's flush cadence, stamped onto every drained batch so the
    /// node can judge staleness against the sender's own promise rather than a
    /// hardcoded guess. `None` only in tests that do not exercise liveness.
    flush_interval_secs: Option<u64>,
}

/// Increment `key`'s count in `map`. If `key` is new and `map` is already at
/// [`MAX_TRACKED_KEYS`], the increment is dropped and a warning logged instead
/// of growing the map further; an existing key keeps counting regardless.
fn bump<K: std::hash::Hash + Eq + std::fmt::Debug>(map: &mut HashMap<K, u64>, key: K) {
    if let Some(count) = map.get_mut(&key) {
        *count += 1;
    } else if map.len() < MAX_TRACKED_KEYS {
        map.insert(key, 1);
    } else {
        tracing::warn!(
            ?key,
            "scan counter at capacity ({MAX_TRACKED_KEYS} keys) — dropping increment for new key"
        );
    }
}

impl ScanCounter {
    /// A counter that declares `interval` on every batch it drains.
    ///
    /// The production constructor. `Default` leaves the cadence undeclared, and
    /// a node receiving batches without it can report that telemetry has
    /// arrived but not whether it is still arriving — see
    /// [`ScanBatch::flush_interval_secs`].
    #[must_use]
    pub fn with_flush_interval(interval: Duration) -> Self {
        Self {
            flush_interval_secs: Some(interval.as_secs()),
            ..Self::default()
        }
    }

    /// Record one successful terminal-view resolution of `dpp_id`.
    pub fn record_scan(&self, dpp_id: &str, variant: ScanVariant) {
        let day = Utc::now().date_naive();
        let mut m = self.scans.lock().unwrap();
        bump(&mut m, (dpp_id.to_owned(), day, variant));
    }

    /// Record one successful QR-image render for `dpp_id` (label production).
    pub fn record_qr_render(&self, dpp_id: &str) {
        let day = Utc::now().date_naive();
        let mut m = self.qr_renders.lock().unwrap();
        bump(&mut m, (dpp_id.to_owned(), day));
    }

    /// Take everything accumulated so far, leaving the maps empty.
    pub fn drain(&self) -> ScanBatch {
        let scans = std::mem::take(&mut *self.scans.lock().unwrap());
        let qr_renders = std::mem::take(&mut *self.qr_renders.lock().unwrap());
        ScanBatch {
            scans: scans
                .into_iter()
                .map(|((dpp_id, day, variant), count)| ScanBatchEntry {
                    dpp_id,
                    day,
                    variant,
                    count,
                })
                .collect(),
            qr_renders: qr_renders
                .into_iter()
                .map(|((dpp_id, day), count)| QrRenderBatchEntry { dpp_id, day, count })
                .collect(),
            // Stamped here rather than at send time so it is part of the value
            // that may be held and re-sent byte-identical under one key.
            flush_interval_secs: self.flush_interval_secs,
        }
    }

    /// The batch to send now: the one still awaiting confirmation if there is
    /// one, otherwise a freshly drained window under a new id.
    ///
    /// Re-sending the held batch takes priority over draining a new one. Two
    /// reasons: the held one may already have been applied, so it must go back
    /// under its own id to be recognised as a resend; and not draining while
    /// one is outstanding is what keeps the hold at a single batch.
    pub fn next_flush(&self) -> KeyedBatch {
        if let Some(held) = self.pending.lock().unwrap().clone() {
            return held;
        }
        KeyedBatch {
            id: Uuid::now_v7(),
            batch: self.drain(),
        }
    }

    /// Hold `batch` for the next tick after a flush that may or may not have
    /// been applied.
    ///
    /// **An empty batch is never held.** Since an idle window is now sent as a
    /// liveness heartbeat rather than skipped, every failure path can be handed
    /// one, and holding it would stop this module counting: [`Self::next_flush`]
    /// returns a held batch in preference to draining, so an empty batch parked
    /// here would be re-sent on every tick forever while real scans accumulated
    /// behind it and were never drained.
    ///
    /// The guard is here rather than at the three call sites deliberately. The
    /// invariant `next_flush` relies on — a held batch is never empty — was true
    /// only incidentally before, because empty windows were never sent at all.
    /// Making the heartbeat real removed that accident, so the invariant is now
    /// enforced where it is depended upon, and no future failure path can
    /// forget it.
    ///
    /// Dropping a heartbeat is free: it is at-most-once by nature and the next
    /// tick sends another. Dropping counts would not be, which is why they are
    /// what the hold exists for.
    pub fn hold(&self, batch: KeyedBatch) {
        if batch.batch.is_empty() {
            return;
        }
        *self.pending.lock().unwrap() = Some(batch);
    }

    /// Forget the held batch — it was confirmed, or permanently rejected.
    pub fn clear_pending(&self) {
        *self.pending.lock().unwrap() = None;
    }

    /// Whether a batch is awaiting confirmation.
    #[must_use]
    pub fn has_pending(&self) -> bool {
        self.pending.lock().unwrap().is_some()
    }

    /// Whether anything counted has not been delivered: a held batch, or newer counts.
    fn has_counts(&self) -> bool {
        self.has_pending()
            || !self.scans.lock().unwrap().is_empty()
            || !self.qr_renders.lock().unwrap().is_empty()
    }
}

/// Send one batch to the node's internal ingest endpoint: the batch still
/// awaiting confirmation if there is one, otherwise a freshly drained window.
///
/// The batch's id travels as `Idempotency-Key`, so a re-send of a request the
/// node already applied is recognised and answered from its record rather than
/// added a second time. That is the whole fix — see the module docs for what
/// the previous fold-back did.
///
/// A transient failure (`5xx`, or the request itself failing) holds the batch
/// for the next tick; a `4xx` is a permanent rejection and is dropped rather
/// than retried forever.
///
/// Broken out from the loop so it is testable against a mock ingest server
/// without waiting on a timer.
///
/// # An empty window is still sent
///
/// It used to return early with nothing to say, which meant the node heard from
/// the resolver only when somebody had scanned something. The node cannot read
/// `SCAN_INGEST_URL` — it is this process's configuration, not the node's — so
/// silence was indistinguishable between "telemetry is switched off" (the
/// default) and "telemetry is on and nobody scanned". The node reported `0`
/// either way, and an operator could not tell a real zero from an unmeasured
/// one.
///
/// So an empty batch is a heartbeat: it costs one small request per flush
/// interval and it is the only thing that makes the node's `ingesting` flag
/// mean anything.
///
/// # Where the heartbeat and the hold meet
///
/// These two rules are in direct tension and the resolution lives in
/// [`ScanCounter::hold`], which refuses an empty batch. A heartbeat is
/// **at-most-once** — losing one costs nothing, the next tick sends another. A
/// count is **at-least-once** — losing one is a permanently wrong number. Held
/// batches are the at-least-once machinery, and parking a heartbeat in it would
/// starve the counter outright: `next_flush` returns a held batch in preference
/// to draining, so an empty batch held once is re-sent forever while real scans
/// pile up behind it and are never drained.
async fn flush_once(counter: &ScanCounter, client: &reqwest::Client, ingest_url: &str) {
    let keyed = counter.next_flush();

    let result = client
        .post(ingest_url)
        .header(
            dpp_common::idempotency::IDEMPOTENCY_KEY_HEADER,
            keyed.id.to_string(),
        )
        .json(&keyed.batch)
        .send()
        .await;

    match result {
        Ok(resp) if resp.status().is_success() => counter.clear_pending(),
        Ok(resp) if resp.status().is_client_error() => {
            // A 4xx means the vault permanently rejected this payload (bad
            // shape, wrong CN, ...) — re-sending it would never succeed, so
            // holding it would just poison every future flush.
            //
            // `409` is the exception and must not be dropped: it means an
            // earlier attempt at *this* batch is still being processed, which
            // is a transient state and precisely the case the key exists for.
            if resp.status() == reqwest::StatusCode::CONFLICT {
                tracing::debug!("scan flush is already in flight at the node — holding");
                counter.hold(keyed);
                return;
            }
            tracing::error!(
                status = %resp.status(),
                "scan flush rejected as invalid — dropping window, not retrying"
            );
            counter.clear_pending();
        }
        Ok(resp) => {
            tracing::warn!(status = %resp.status(), "scan flush rejected — holding for retry");
            counter.hold(keyed);
        }
        Err(e) => {
            // The ambiguous case, and the reason for all of this: the node may
            // have committed this batch and the acknowledgement been lost. The
            // key is what makes re-sending safe.
            tracing::warn!(error = %e, "scan flush failed — holding for retry");
            counter.hold(keyed);
        }
    }
}

/// Spawn the periodic flush loop: every `interval`, drain the counter and POST
/// it to the node's internal ingest endpoint over the given (mTLS) client. A
/// transiently rejected or failed flush is retained and retried on the next
/// tick; a permanently rejected (4xx) one is dropped — see [`flush_once`].
///
/// Cancelling `closed` says that no further scan will be recorded. What has been
/// counted by then is sent, and the task ends. There is no next tick to retry on, so
/// a flush that fails here loses what it could not deliver.
pub fn spawn_scan_flush(
    counter: std::sync::Arc<ScanCounter>,
    client: reqwest::Client,
    ingest_url: String,
    interval: Duration,
    closed: CancellationToken,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        while closed
            .run_until_cancelled(tokio::time::sleep(interval))
            .await
            .is_some()
        {
            flush_once(&counter, &client, &ingest_url).await;
        }
        // More than one flush when a batch was being held: it goes first and alone, and
        // the scans counted since are a batch of their own. None when nothing is left: a
        // heartbeat would tell the node to expect another.
        while counter.has_counts() {
            flush_once(&counter, &client, &ingest_url).await;
            if counter.has_pending() {
                break;
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The node judges by it whether the counts have stopped coming, so an empty batch, which
    /// is the heartbeat, declares it too.
    #[test]
    fn every_batch_declares_how_often_batches_are_sent() {
        let counter = ScanCounter::with_flush_interval(Duration::from_secs(300));
        assert_eq!(counter.drain().flush_interval_secs, Some(300));
        counter.record_scan("dpp-1", ScanVariant::Html);
        assert_eq!(counter.drain().flush_interval_secs, Some(300));
        assert_eq!(ScanCounter::default().drain().flush_interval_secs, None);
    }

    #[test]
    fn accumulates_and_drains() {
        let c = ScanCounter::default();
        c.record_scan("abc", ScanVariant::Html);
        c.record_scan("abc", ScanVariant::Html);
        c.record_scan("abc", ScanVariant::Json);
        c.record_qr_render("abc");

        let batch = c.drain();
        let html = batch
            .scans
            .iter()
            .find(|s| s.variant == ScanVariant::Html)
            .unwrap();
        assert_eq!(html.count, 2);
        assert_eq!(batch.qr_renders.len(), 1);
        assert_eq!(batch.qr_renders[0].count, 1);

        // Drain cleared the maps.
        assert!(c.drain().is_empty());
    }

    #[test]
    fn caps_distinct_keys_but_keeps_counting_existing_ones() {
        let mut m: HashMap<u32, u64> = HashMap::new();
        for k in 0..MAX_TRACKED_KEYS as u32 {
            bump(&mut m, k);
        }
        assert_eq!(m.len(), MAX_TRACKED_KEYS);

        // A brand-new key past capacity is dropped, not inserted.
        bump(&mut m, MAX_TRACKED_KEYS as u32);
        assert_eq!(m.len(), MAX_TRACKED_KEYS);
        assert_eq!(m.get(&(MAX_TRACKED_KEYS as u32)), None);

        // An already-tracked key keeps incrementing regardless.
        bump(&mut m, 0);
        assert_eq!(m[&0], 2);
    }

    /// The replacement for `merge_back_preserves_counts`, and the reason that
    /// test had to go: preserving the counts was never the hard part. Folding
    /// them back produced a *superset* window on the next drain, so two
    /// attempts at the same delivery carried different payloads and nothing
    /// could recognise the second as a resend.
    ///
    /// A held batch now goes back unchanged, and the counts that arrived
    /// meanwhile wait their turn.
    #[test]
    fn a_held_batch_is_resent_unchanged_and_new_counts_wait() {
        let c = ScanCounter::default();
        c.record_scan("abc", ScanVariant::Json);

        let first = c.next_flush();
        assert_eq!(first.batch.scans[0].count, 1);

        // A new count lands while the first delivery is unconfirmed.
        c.record_scan("abc", ScanVariant::Json);
        c.hold(first.clone());

        let retry = c.next_flush();
        assert_eq!(retry.id, first.id, "the same batch keeps the same key");
        assert_eq!(
            retry.batch, first.batch,
            "the resent payload must be byte-identical, or the node's \
             fingerprint check refuses it as a different request"
        );

        // Once it is confirmed, the count that arrived meanwhile goes out on
        // its own, under its own key — and exactly once.
        c.clear_pending();
        let next = c.next_flush();
        assert_ne!(next.id, first.id);
        assert_eq!(next.batch.scans[0].count, 1);
        assert!(c.next_flush().batch.is_empty());
    }

    /// Only one batch is ever held: nothing new is drained while one is
    /// outstanding, which is what bounds the memory this can occupy.
    #[test]
    fn at_most_one_batch_is_held() {
        let c = ScanCounter::default();
        c.record_scan("abc", ScanVariant::Json);
        let held = c.next_flush();
        c.hold(held.clone());

        for _ in 0..5 {
            c.record_scan("def", ScanVariant::Html);
            assert_eq!(
                c.next_flush().id,
                held.id,
                "a new window must not be drained while one is unconfirmed"
            );
        }
        assert!(c.has_pending());
    }

    use std::sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    };

    use axum::{Json, Router, http::StatusCode, routing::post};

    /// Spawn a mock ingest server that records every batch it receives and
    /// replies with `reply`. Returns its base URL and the shared capture slot.
    async fn mock_ingest(reply: StatusCode) -> (String, Arc<Mutex<Vec<ScanBatch>>>) {
        let captured = Arc::new(Mutex::new(Vec::<ScanBatch>::new()));
        let sink = captured.clone();
        let app = Router::new().route(
            "/scan-batch",
            post(move |Json(batch): Json<ScanBatch>| {
                let sink = sink.clone();
                async move {
                    sink.lock().unwrap().push(batch);
                    reply
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        (format!("http://{addr}/scan-batch"), captured)
    }

    #[tokio::test]
    async fn flush_once_posts_the_batch_and_clears_on_success() {
        let (url, captured) = mock_ingest(StatusCode::NO_CONTENT).await;
        let counter = ScanCounter::default();
        counter.record_scan("abc", ScanVariant::Html);
        counter.record_scan("abc", ScanVariant::Html);
        counter.record_qr_render("abc");

        flush_once(&counter, &reqwest::Client::new(), &url).await;

        let got = captured.lock().unwrap();
        assert_eq!(got.len(), 1, "exactly one flush landed");
        let batch = &got[0];
        assert_eq!(batch.scans[0].count, 2);
        assert_eq!(batch.scans[0].variant, ScanVariant::Html);
        assert_eq!(batch.qr_renders[0].count, 1);
        // A successful flush drained the counter.
        assert!(counter.drain().is_empty());
    }

    /// Stop the flush task the way the resolver does once its server has closed, long
    /// before the next flush was due.
    async fn stop_flushing(counter: &std::sync::Arc<ScanCounter>, url: String) {
        let closed = CancellationToken::new();
        let flush = spawn_scan_flush(
            counter.clone(),
            reqwest::Client::new(),
            url,
            Duration::from_secs(3600),
            closed.clone(),
        );
        closed.cancel();
        flush.await.expect("the flush task ends");
    }

    /// The passports named in each batch that arrived, in order.
    fn scanned(captured: &Mutex<Vec<ScanBatch>>) -> Vec<Vec<String>> {
        let batches = captured.lock().unwrap();
        batches
            .iter()
            .map(|b| b.scans.iter().map(|s| s.dpp_id.clone()).collect())
            .collect()
    }

    /// A stop is not a crash: what was counted since the last flush is sent, and so is
    /// what a failed flush had left behind, each as the batch it was.
    #[tokio::test]
    async fn everything_counted_is_sent_when_the_server_closes() {
        let (down, _) = mock_ingest(StatusCode::INTERNAL_SERVER_ERROR).await;
        let (up, captured) = mock_ingest(StatusCode::NO_CONTENT).await;
        let counter = std::sync::Arc::new(ScanCounter::default());
        counter.record_scan("held", ScanVariant::Html);
        flush_once(&counter, &reqwest::Client::new(), &down).await;
        counter.record_scan("newer", ScanVariant::Html);

        stop_flushing(&counter, up).await;

        assert_eq!(scanned(&captured), [["held"], ["newer"]]);
        assert!(!counter.has_counts());
    }

    /// A last heartbeat would have the node report telemetry as arriving from a
    /// resolver that has gone.
    #[tokio::test]
    async fn a_stop_with_nothing_counted_sends_nothing() {
        let (url, captured) = mock_ingest(StatusCode::NO_CONTENT).await;
        stop_flushing(&std::sync::Arc::new(ScanCounter::default()), url).await;
        assert!(captured.lock().unwrap().is_empty());
    }

    /// The process has seconds left, so an ingest that is down is asked once.
    #[tokio::test]
    async fn a_stop_does_not_go_on_retrying_an_ingest_that_fails() {
        let (url, captured) = mock_ingest(StatusCode::INTERNAL_SERVER_ERROR).await;
        let counter = std::sync::Arc::new(ScanCounter::default());
        counter.record_scan("abc", ScanVariant::Html);
        stop_flushing(&counter, url).await;
        assert_eq!(captured.lock().unwrap().len(), 1);
    }

    /// An idle window reaches the node, so `ingesting` can mean something.
    ///
    /// The node cannot see `SCAN_INGEST_URL`, so without this it cannot tell
    /// "telemetry off" from "telemetry on, nobody scanned" — both were `0`.
    #[tokio::test]
    async fn an_idle_window_is_still_sent_as_a_heartbeat() {
        let (url, captured) = mock_ingest(StatusCode::OK).await;
        let counter = ScanCounter::default();

        flush_once(&counter, &reqwest::Client::new(), &url).await;

        let seen = captured.lock().unwrap();
        assert_eq!(seen.len(), 1, "an empty window must still be POSTed");
        assert!(
            seen[0].scans.is_empty() && seen[0].qr_renders.is_empty(),
            "the heartbeat carries no counts"
        );
    }

    /// A failed heartbeat must not be held, or the counter stops counting.
    ///
    /// This is the interaction between the two rules, and neither of the changes
    /// that introduced them covers it: sending empty windows came from one and
    /// holding failed ones from the other. `next_flush` returns a held batch in
    /// preference to draining, so a held *empty* batch is returned on every tick
    /// forever — real scans accumulate behind it and are never sent. The bug is
    /// silent: flushes keep succeeding, and the number is simply always zero.
    ///
    /// The second half is the one that matters. Asserting only `!has_pending()`
    /// would pass against an implementation that dropped the counts too.
    #[tokio::test]
    async fn a_failed_heartbeat_is_not_held_and_does_not_starve_the_counter() {
        let (url, captured) = mock_ingest(StatusCode::INTERNAL_SERVER_ERROR).await;
        let counter = ScanCounter::default();

        // Tick one: idle, and the node is down. Nothing to preserve.
        flush_once(&counter, &reqwest::Client::new(), &url).await;
        assert!(
            !counter.has_pending(),
            "an empty batch must never be held — holding one starves every later flush"
        );

        // A real scan arrives, and the node recovers.
        counter.record_scan("abc", ScanVariant::Json);
        let (ok_url, ok_captured) = mock_ingest(StatusCode::OK).await;
        flush_once(&counter, &reqwest::Client::new(), &ok_url).await;

        let seen = ok_captured.lock().unwrap();
        assert_eq!(seen.len(), 1);
        assert_eq!(
            seen[0].scans.len(),
            1,
            "the scan recorded after a failed heartbeat must still be drained and sent"
        );
        drop(seen);

        // And the failed heartbeat was a real request, not a skipped one.
        assert_eq!(captured.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn flush_once_holds_the_window_on_server_error() {
        let (url, _captured) = mock_ingest(StatusCode::INTERNAL_SERVER_ERROR).await;
        let counter = ScanCounter::default();
        counter.record_scan("abc", ScanVariant::Json);

        flush_once(&counter, &reqwest::Client::new(), &url).await;

        // The 500 means the window is held for the next tick, not lost — and
        // held as the same batch, not folded back into the live counters.
        assert!(counter.has_pending());
        let held = counter.next_flush();
        assert_eq!(held.batch.scans.len(), 1);
        assert_eq!(held.batch.scans[0].variant, ScanVariant::Json);
    }

    #[tokio::test]
    async fn flush_once_drops_the_window_on_client_error() {
        let (url, _captured) = mock_ingest(StatusCode::BAD_REQUEST).await;
        let counter = ScanCounter::default();
        counter.record_scan("abc", ScanVariant::Json);

        flush_once(&counter, &reqwest::Client::new(), &url).await;

        // The 400 means the payload was permanently rejected — holding it
        // would just poison every future flush, so it is dropped, not retried.
        assert!(!counter.has_pending());
        assert!(counter.next_flush().batch.is_empty());
    }

    /// A `409` is the one client error that must not be dropped: it means an
    /// earlier attempt at this very batch is still being processed, which is
    /// transient and exactly what the key is for.
    #[tokio::test]
    async fn flush_once_holds_the_window_on_conflict() {
        let (url, _captured) = mock_ingest(StatusCode::CONFLICT).await;
        let counter = ScanCounter::default();
        counter.record_scan("abc", ScanVariant::Json);

        flush_once(&counter, &reqwest::Client::new(), &url).await;

        assert!(
            counter.has_pending(),
            "a 409 says 'still running', not 'never valid' — dropping the \
             window here would lose it"
        );
    }

    /// Every attempt at one batch carries the same key, and a new batch gets a
    /// new one. Without this the node cannot tell a resend from a fresh window,
    /// and the additive ingest double-counts.
    #[tokio::test]
    async fn every_attempt_at_one_batch_carries_the_same_key() {
        let keys: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let sink = keys.clone();
        // Fails the first two attempts, then succeeds — the shape of a flaky
        // link, which is where the double-count used to happen.
        let attempts = Arc::new(AtomicUsize::new(0));

        let app = Router::new().route(
            "/scan-batch",
            post(
                move |headers: axum::http::HeaderMap, Json(_): Json<ScanBatch>| {
                    let sink = sink.clone();
                    let attempts = attempts.clone();
                    async move {
                        sink.lock().unwrap().push(
                            headers
                                .get("idempotency-key")
                                .and_then(|v| v.to_str().ok())
                                .unwrap_or("<none>")
                                .to_owned(),
                        );
                        if attempts.fetch_add(1, Ordering::SeqCst) < 2 {
                            StatusCode::INTERNAL_SERVER_ERROR
                        } else {
                            StatusCode::NO_CONTENT
                        }
                    }
                },
            ),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        let url = format!("http://{addr}/scan-batch");

        let counter = ScanCounter::default();
        counter.record_scan("abc", ScanVariant::Json);
        let client = reqwest::Client::new();
        for _ in 0..3 {
            flush_once(&counter, &client, &url).await;
        }

        let seen = keys.lock().unwrap().clone();
        assert_eq!(seen.len(), 3, "three attempts reached the ingest");
        assert_eq!(
            seen[0], seen[1],
            "a held batch must be resent under its original key"
        );
        assert_eq!(seen[1], seen[2]);
        assert_ne!(seen[0], "<none>", "the key must actually be sent");

        // Confirmed, so nothing is held and the next window is a new batch.
        assert!(!counter.has_pending());
        counter.record_scan("abc", ScanVariant::Json);
        flush_once(&counter, &client, &url).await;
        let seen = keys.lock().unwrap().clone();
        assert_ne!(
            seen[3], seen[2],
            "a genuinely new window is a new request and must not reuse the key"
        );
    }
}
