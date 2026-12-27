//! Passport JWS verification against the operator's `did:web` document.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use axum::http::StatusCode;
use base64::Engine;
use dpp_common::event_codes;
use metrics;
use serde_json::Value;
use tokio::sync::{Mutex as AsyncMutex, RwLock};
use tracing;

use dpp_crypto::jws::verifier as jws;

/// How long a fetched operator DID document is trusted before being refetched.
///
/// The document only changes on key rotation — a rare, operator-initiated
/// event — so a multi-minute TTL trades a small propagation delay for
/// eliminating a fetch on nearly every verification. Before this cache, every
/// call to `verify_passport_jws` (3 of the 4 resolver routes, every
/// cache-miss resolution) issued a fresh HTTP GET for a document that is
/// identical across every `dpp_id` in this single-tenant deployment — the
/// single biggest avoidable request amplification on the public hot path.
const DID_DOC_CACHE_TTL: Duration = Duration::from_secs(300);

/// How often a proof naming a key the cached document does not list may cause a
/// fetch before the TTL runs out.
///
/// A key rotated in since the document was cached looks exactly like a key that
/// never existed, and only a new document tells them apart. The limit keeps
/// proofs with keys that no document lists from costing a fetch each.
const UNLISTED_KEY_REFETCH_INTERVAL: Duration = Duration::from_secs(5);

struct CachedDid {
    doc: Value,
    fetched_at: Instant,
    /// The last fetch caused by a key the document did not list.
    refetch: Option<Refetch>,
}

#[derive(Clone, Copy)]
struct Refetch {
    /// When it was sent, or when it failed.
    at: Instant,
    /// Why it brought no document, when it did not.
    failed: Option<StatusCode>,
}

/// Keyed by URL (not just a single slot) so the cache degrades safely if this
/// ever ran against more than one operator DID url — harmless overhead for
/// the common single-tenant case where there is exactly one key.
fn did_doc_cache() -> &'static RwLock<HashMap<String, CachedDid>> {
    static CACHE: OnceLock<RwLock<HashMap<String, CachedDid>>> = OnceLock::new();
    CACHE.get_or_init(|| RwLock::new(HashMap::new()))
}

/// One lock per URL, so concurrent cache misses for the *same* URL serialize
/// onto a single fetch instead of each issuing its own request. This is the
/// exact scenario a burst of public traffic for one passport produces: many
/// concurrent resolutions racing a cold or just-expired cache entry. Same
/// unbounded-growth tradeoff as `did_doc_cache` above — harmless for the
/// single-tenant common case of one key.
fn fetch_locks() -> &'static Mutex<HashMap<String, Arc<AsyncMutex<()>>>> {
    static LOCKS: OnceLock<Mutex<HashMap<String, Arc<AsyncMutex<()>>>>> = OnceLock::new();
    LOCKS.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Verify a published passport's **public** signature (`publicJwsSignature`)
/// against the operator's did:web document and return the verified public view.
///
/// The signature is over the canonical public (redacted) view, so the decoded
/// payload *is* the authoritative content — the resolver renders from it rather
/// than from the separately-served JSON, removing any need for content-binding.
///
/// **Fails closed.** Any missing/unreachable/invalid input is an error, never a
/// silent pass. Returns:
/// - `Ok(view)` — signature valid; `view` is the verified public passport. With
///   verification disabled via an empty `operator_did_url` (dev/test only) it is
///   the proof's payload unverified, or the served value where there is no proof.
/// - `Err(CONFLICT)` (409) — missing/invalid signature, a `kid` the operator's
///   document does not name, or the proof's `id` does not match the requested
///   passport.
/// - `Err(SERVICE_UNAVAILABLE)` (503) — the operator DID document could not be
///   fetched/parsed, so the passport cannot be verified right now.
#[tracing::instrument(skip(http, passport))]
pub async fn verify_passport_jws(
    http: &reqwest::Client,
    operator_did_url: &str,
    passport: &Value,
) -> Result<Value, StatusCode> {
    // Verification explicitly disabled (dev/test only): trust the proof unchecked. The
    // view still comes out of it, because that is what the caller goes on to serve, and
    // a check made on the object beside it would be a check of something else.
    if operator_did_url.is_empty() {
        metrics::counter!("jws_verify_total", "outcome" => "disabled").increment(1);
        let proof = passport.get("publicJwsSignature").and_then(Value::as_str);
        if let Some(view) = proof.and_then(decode_jws_payload) {
            return Ok(view);
        }
        // Without the proof beside it, which is the shape a signed payload has.
        let mut view = passport.clone();
        if let Some(members) = view.as_object_mut() {
            members.remove("publicJwsSignature");
        }
        return Ok(view);
    }

    // The public passport carries a JWS over its *public (redacted) view*
    // (`publicJwsSignature`). We verify it and render from the signed payload, so
    // there is nothing separately-served left to tamper.
    let jws = match passport
        .get("publicJwsSignature")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
    {
        Some(j) => j,
        // A passport served by the resolver is published and MUST be signed.
        None => {
            metrics::counter!("jws_verify_total", "outcome" => "tampered").increment(1);
            tracing::warn!(
                code = event_codes::JWS_TAMPER,
                "published passport has no public signature — refusing to serve as valid"
            );
            return Err(StatusCode::CONFLICT);
        }
    };

    // Fetch the operator DID document; fail closed (503) on any transport/parse error.
    let did_doc = fetch_did(http, operator_did_url).await?;

    // The key the `kid` names in the operator's document, so rotation-archived
    // keys stay usable. A token that names none is not checked against a default.
    //
    // The document may be a cached one from before a rotation, so a key it does
    // not list is looked for in a new one before the proof is judged.
    let mut pub_key = jws::resolve_verification_key(&did_doc, jws);
    if pub_key.is_none()
        && let Some(newer) = fetch_did_again(http, operator_did_url, &did_doc).await?
    {
        pub_key = jws::resolve_verification_key(&newer, jws);
    }

    // The current document does not list it either, so this is a property of the
    // proof and not of the network: a proof signed before keys were named by
    // thumbprint carries a `kid` no current document names, and never will. It is
    // as unverifiable as a bad signature and reads the same, where a `503` would
    // invite retries that cannot help and an unreachable-DID code would point the
    // log at the network.
    let Some(pub_key) = pub_key else {
        metrics::counter!("jws_verify_total", "outcome" => "tampered").increment(1);
        tracing::warn!(
            code = event_codes::JWS_TAMPER,
            operator_did_url,
            "the proof's kid names no verification method in the operator's DID document"
        );
        return Err(StatusCode::CONFLICT);
    };

    // 1) Signature must verify against the operator key.
    match jws::verify_jws(jws, &pub_key) {
        Ok(()) => {}
        Err(dpp_crypto::jws::JwsError::SignatureDoesNotVerify) => {
            metrics::counter!("jws_verify_total", "outcome" => "tampered").increment(1);
            tracing::warn!(
                code = event_codes::JWS_TAMPER,
                "JWS signature does not verify against the operator DID"
            );
            return Err(StatusCode::CONFLICT);
        }
        Err(e) => {
            metrics::counter!("jws_verify_total", "outcome" => "tampered").increment(1);
            tracing::warn!(
                code = event_codes::JWS_TAMPER,
                error = %e,
                "JWS verification error"
            );
            return Err(StatusCode::CONFLICT);
        }
    }

    // The signed public view is the authoritative content the resolver renders;
    // there is no separately-served payload to bind against.
    let signed = decode_jws_payload(jws).ok_or_else(|| {
        metrics::counter!("jws_verify_total", "outcome" => "tampered").increment(1);
        tracing::warn!(
            code = event_codes::JWS_TAMPER,
            "could not decode the public JWS payload"
        );
        StatusCode::CONFLICT
    })?;

    // Bind the proof to the requested passport: the signed view's id must match
    // the served passport's id (fetched by the requested id). Stops a valid proof
    // for one passport being replayed under another id.
    if signed.get("id") != passport.get("id") {
        metrics::counter!("jws_verify_total", "outcome" => "tampered").increment(1);
        tracing::warn!(
            code = event_codes::JWS_TAMPER,
            "signed public view id does not match the served passport id"
        );
        return Err(StatusCode::CONFLICT);
    }

    metrics::counter!("jws_verify_total", "outcome" => "ok").increment(1);
    Ok(signed)
}

async fn fetch_did(http: &reqwest::Client, url: &str) -> Result<Value, StatusCode> {
    if let Some(doc) = cached_did_doc(url).await {
        return Ok(doc);
    }

    // Serialize concurrent misses for this URL onto one fetch: whoever gets
    // here first does the real work; everyone else waits on the lock and then
    // finds the cache already warm, rather than each firing its own request.
    let lock = fetch_lock(url);
    let _guard = lock.lock().await;

    // A concurrent caller may have populated the cache while this one waited.
    if let Some(doc) = cached_did_doc(url).await {
        return Ok(doc);
    }

    request_did(http, url).await
}

/// The document as it is now, for a proof whose key `judged` does not list.
///
/// Asked for at most once in [`UNLISTED_KEY_REFETCH_INTERVAL`]. In between, the
/// answer is that of the last fetch: `None`, nothing newer to judge by, or its
/// failure. A failed one says nothing of the key, so it must not make the proof
/// read as tampered.
async fn fetch_did_again(
    http: &reqwest::Client,
    url: &str,
    judged: &Value,
) -> Result<Option<Value>, StatusCode> {
    let lock = fetch_lock(url);
    let _guard = lock.lock().await;

    if let Some(entry) = did_doc_cache().read().await.get(url) {
        // Replaced while this caller waited, or before it got here.
        if entry.doc != *judged {
            return Ok(Some(entry.doc.clone()));
        }
        if let Some(last) = entry.refetch
            && last.at.elapsed() < UNLISTED_KEY_REFETCH_INTERVAL
        {
            return last.failed.map_or(Ok(None), Err);
        }
    }

    // Noted before the request goes out, and as failed until it succeeds: a reader
    // that disconnects drops this future at the await below, and the attempt it
    // made counts like any other.
    note_failed_refetch(url, StatusCode::SERVICE_UNAVAILABLE).await;
    match request_did(http, url).await {
        Ok(newer) => Ok(Some(newer)),
        Err(status) => {
            // Again, from the end of it. A request that timed out took as long as
            // the limit lasts, and the readers queued behind it would each find the
            // limit over and wait out a timeout of their own.
            note_failed_refetch(url, status).await;
            Err(status)
        }
    }
}

async fn note_failed_refetch(url: &str, status: StatusCode) {
    if let Some(entry) = did_doc_cache().write().await.get_mut(url) {
        entry.refetch = Some(Refetch {
            at: Instant::now(),
            failed: Some(status),
        });
    }
}

fn fetch_lock(url: &str) -> Arc<AsyncMutex<()>> {
    let mut locks = fetch_locks().lock().expect("fetch lock map poisoned");
    locks
        .entry(url.to_owned())
        .or_insert_with(|| Arc::new(AsyncMutex::new(())))
        .clone()
}

/// Request the document and cache it. The caller holds the URL's fetch lock.
async fn request_did(http: &reqwest::Client, url: &str) -> Result<Value, StatusCode> {
    let resp = http.get(url).send().await.map_err(|e| {
        tracing::warn!(code = event_codes::DID_UNREACHABLE, url, error = %e, "could not fetch operator DID document");
        StatusCode::SERVICE_UNAVAILABLE
    })?;
    if !resp.status().is_success() {
        tracing::warn!(code = event_codes::DID_UNREACHABLE, url, status = %resp.status(), "operator DID endpoint returned non-2xx");
        return Err(StatusCode::SERVICE_UNAVAILABLE);
    }
    let doc: Value = resp.json().await.map_err(|e| {
        tracing::warn!(code = event_codes::DID_UNREACHABLE, url, error = %e, "operator DID document is not valid JSON");
        StatusCode::SERVICE_UNAVAILABLE
    })?;

    let mut cache = did_doc_cache().write().await;
    // A new document takes a failure back. It does not lift the limit, whichever
    // reader it was fetched for.
    let refetch = cache
        .get(url)
        .and_then(|replaced| replaced.refetch)
        .map(|last| Refetch {
            failed: None,
            ..last
        });
    cache.insert(
        url.to_owned(),
        CachedDid {
            doc: doc.clone(),
            fetched_at: Instant::now(),
            refetch,
        },
    );

    Ok(doc)
}

/// The cached document for `url`, if present and still within TTL — `None`
/// on a cold cache or an expired entry, either of which falls through to a
/// real fetch in the caller.
async fn cached_did_doc(url: &str) -> Option<Value> {
    let cache = did_doc_cache().read().await;
    let entry = cache.get(url)?;
    (entry.fetched_at.elapsed() < DID_DOC_CACHE_TTL).then(|| entry.doc.clone())
}

/// Decode the (already-verified) payload segment of a compact JWS into JSON.
fn decode_jws_payload(jws: &str) -> Option<Value> {
    serde_json::from_str(&signed_payload(jws)?).ok()
}

/// The payload of a compact JWS, as the text that was signed.
pub fn signed_payload(jws: &str) -> Option<String> {
    let payload_b64 = jws.split('.').nth(1)?;
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(payload_b64)
        .ok()?;
    String::from_utf8(bytes).ok()
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use axum::{Router, extract::State, routing::get};
    use dpp_common::event_codes::MUTABLE_FIELDS;

    use super::{DID_DOC_CACHE_TTL, StatusCode, did_doc_cache, fetch_did, fetch_did_again};

    async fn spawn_counting_did_server(doc: serde_json::Value) -> (String, Arc<AtomicUsize>) {
        spawn_counting_did_server_with_delay(doc, std::time::Duration::ZERO).await
    }

    /// Same as `spawn_counting_did_server`, but holds each response for `delay`
    /// before answering — wide enough to make concurrent callers reliably
    /// overlap on a cold cache, for the coalescing regression below.
    async fn spawn_counting_did_server_with_delay(
        doc: serde_json::Value,
        delay: std::time::Duration,
    ) -> (String, Arc<AtomicUsize>) {
        let hits = Arc::new(AtomicUsize::new(0));
        let hits_for_route = hits.clone();
        let app = Router::new().route(
            "/.well-known/did.json",
            get(move |State(doc): State<serde_json::Value>| {
                let hits = hits_for_route.clone();
                async move {
                    hits.fetch_add(1, Ordering::SeqCst);
                    if !delay.is_zero() {
                        tokio::time::sleep(delay).await;
                    }
                    axum::Json(doc)
                }
            }),
        );
        let app = app.with_state(doc);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind mock DID server");
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            axum::serve(listener, app).await.expect("mock DID serve");
        });
        (
            format!("http://127.0.0.1:{port}/.well-known/did.json"),
            hits,
        )
    }

    /// Regression for the DID-caching fix: a second `fetch_did` call for the
    /// same URL within the TTL must be served from cache, not the network —
    /// before this, every call to `verify_passport_jws` refetched the
    /// document, even though it is identical across every `dpp_id` in a
    /// single-tenant deployment.
    #[tokio::test]
    async fn a_second_fetch_within_ttl_does_not_hit_the_network() {
        let doc = serde_json::json!({"id": "did:web:cache-test.example"});
        let (url, hits) = spawn_counting_did_server(doc.clone()).await;
        let http = reqwest::Client::new();

        let first = fetch_did(&http, &url).await.expect("first fetch");
        assert_eq!(first, doc);
        assert_eq!(hits.load(Ordering::SeqCst), 1);

        let second = fetch_did(&http, &url).await.expect("second fetch");
        assert_eq!(second, doc, "cached value must match what was fetched");
        assert_eq!(
            hits.load(Ordering::SeqCst),
            1,
            "a cache hit must not reach the network a second time"
        );
    }

    /// Regression for the cache-stampede fix: a burst of concurrent misses for
    /// the *same* URL (a cold cache under a traffic spike — exactly the case
    /// the cache exists to help with) must coalesce onto a single network
    /// fetch, not fire one request per concurrent caller. The mock server
    /// holds its response long enough that all five callers are guaranteed to
    /// race a still-empty cache before any of them completes.
    #[tokio::test]
    async fn concurrent_misses_for_the_same_url_coalesce_to_one_fetch() {
        let doc = serde_json::json!({"id": "did:web:stampede-test.example"});
        let (url, hits) =
            spawn_counting_did_server_with_delay(doc.clone(), std::time::Duration::from_millis(50))
                .await;
        let http = reqwest::Client::new();

        let (a, b, c, d, e) = tokio::join!(
            fetch_did(&http, &url),
            fetch_did(&http, &url),
            fetch_did(&http, &url),
            fetch_did(&http, &url),
            fetch_did(&http, &url),
        );
        for result in [a, b, c, d, e] {
            assert_eq!(result.expect("fetch should succeed"), doc);
        }
        assert_eq!(
            hits.load(Ordering::SeqCst),
            1,
            "5 concurrent misses for the same URL must coalesce to a single network fetch"
        );
    }

    /// A server that answers the first request and leaves every later one open.
    async fn spawn_did_server_that_stalls(doc: serde_json::Value) -> (String, Arc<AtomicUsize>) {
        let hits = Arc::new(AtomicUsize::new(0));
        let hits_for_route = hits.clone();
        let app = Router::new().route(
            "/.well-known/did.json",
            get(move || {
                let (hits, doc) = (hits_for_route.clone(), doc.clone());
                async move {
                    if hits.fetch_add(1, Ordering::SeqCst) > 0 {
                        std::future::pending::<()>().await;
                    }
                    axum::Json(doc)
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind mock DID server");
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            axum::serve(listener, app).await.expect("mock DID serve");
        });
        (
            format!("http://127.0.0.1:{port}/.well-known/did.json"),
            hits,
        )
    }

    /// Readers queued behind a fetch that times out share its failure. The limit
    /// runs from the end of it: counted from the start, a timeout as long as the
    /// limit would leave each of them to wait out one of its own.
    #[tokio::test]
    async fn a_refetch_that_times_out_is_shared_and_counted_from_its_end() {
        let doc = serde_json::json!({"id": "did:web:stalls.example"});
        let (url, hits) = spawn_did_server_that_stalls(doc.clone()).await;
        let timeout = std::time::Duration::from_millis(300);
        let http = reqwest::Client::builder().timeout(timeout).build().unwrap();
        fetch_did(&http, &url).await.expect("the first answer");

        let started = std::time::Instant::now();
        let answers = tokio::join!(
            fetch_did_again(&http, &url, &doc),
            fetch_did_again(&http, &url, &doc),
            fetch_did_again(&http, &url, &doc),
        );
        for answer in [answers.0, answers.1, answers.2] {
            assert_eq!(answer, Err(StatusCode::SERVICE_UNAVAILABLE));
        }
        assert_eq!(hits.load(Ordering::SeqCst), 2, "one refetch for all three");
        let noted = did_doc_cache().read().await[&url]
            .refetch
            .expect("the refetch is noted");
        assert!(noted.at.duration_since(started) >= timeout);
    }

    /// A reader that disconnects drops its fetch half way. The attempt counts, and
    /// it says nothing of the key.
    #[tokio::test]
    async fn a_refetch_that_is_dropped_half_way_counts() {
        let doc = serde_json::json!({"id": "did:web:dropped.example"});
        let (url, hits) = spawn_did_server_that_stalls(doc.clone()).await;
        let http = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(3))
            .build()
            .unwrap();
        fetch_did(&http, &url).await.expect("the first answer");

        tokio::select! {
            answer = fetch_did_again(&http, &url, &doc) => panic!("not dropped: {answer:?}"),
            () = async {
                while hits.load(Ordering::SeqCst) < 2 {
                    tokio::time::sleep(std::time::Duration::from_millis(5)).await;
                }
            } => {}
        }

        assert_eq!(
            fetch_did_again(&http, &url, &doc).await,
            Err(StatusCode::SERVICE_UNAVAILABLE)
        );
        assert_eq!(hits.load(Ordering::SeqCst), 2, "no second refetch");
    }

    /// The document expires while the limit runs, and an ordinary read replaces it.
    #[tokio::test]
    async fn an_ordinary_refresh_does_not_lift_the_limit() {
        let doc = serde_json::json!({"id": "did:web:refreshed.example"});
        let (url, hits) = spawn_counting_did_server(doc.clone()).await;
        let http = reqwest::Client::new();
        fetch_did(&http, &url).await.expect("the first answer");
        fetch_did_again(&http, &url, &doc).await.expect("a refetch");
        assert_eq!(hits.load(Ordering::SeqCst), 2);

        did_doc_cache()
            .write()
            .await
            .get_mut(&url)
            .expect("cached")
            .fetched_at -= DID_DOC_CACHE_TTL;
        fetch_did(&http, &url).await.expect("the refresh");
        assert_eq!(hits.load(Ordering::SeqCst), 3);

        assert_eq!(fetch_did_again(&http, &url, &doc).await, Ok(None));
        assert_eq!(hits.load(Ordering::SeqCst), 3, "no refetch on top of it");
    }

    /// Two different URLs must not collide in the cache — each is fetched
    /// and cached independently.
    #[tokio::test]
    async fn different_urls_are_cached_independently() {
        let doc_a = serde_json::json!({"id": "did:web:a.example"});
        let doc_b = serde_json::json!({"id": "did:web:b.example"});
        let (url_a, hits_a) = spawn_counting_did_server(doc_a.clone()).await;
        let (url_b, hits_b) = spawn_counting_did_server(doc_b.clone()).await;
        let http = reqwest::Client::new();

        assert_eq!(fetch_did(&http, &url_a).await.unwrap(), doc_a);
        assert_eq!(fetch_did(&http, &url_b).await.unwrap(), doc_b);
        assert_eq!(hits_a.load(Ordering::SeqCst), 1);
        assert_eq!(hits_b.load(Ordering::SeqCst), 1);
    }

    // ── DAL D2: MUTABLE_FIELDS parity guard ─────────────────────────────────

    /// `MUTABLE_FIELDS` must equal the DB retention trigger's `mutable_keys`
    /// array — the fields a retention-locked passport may still change.
    ///
    /// The expectation is **parsed out of the migration set**, not restated here.
    /// A hardcoded copy made this a change-detector rather than the parity guard
    /// its name promises: it passed whenever the Rust constant and the copy
    /// agreed, whether or not the SQL that actually governs the trigger had been
    /// updated at all. Reading the last definition in filename order is what the
    /// running database has, since `CREATE OR REPLACE FUNCTION` means the highest
    /// numbered migration wins.
    #[test]
    fn mutable_fields_matches_db_trigger_mutable_keys() {
        let expected = mutable_keys_from_migrations();
        let mut actual = MUTABLE_FIELDS.to_vec();
        let mut want: Vec<&str> = expected.iter().map(String::as_str).collect();
        actual.sort_unstable();
        want.sort_unstable();
        assert_eq!(
            actual, want,
            "MUTABLE_FIELDS in dpp-common must match the DB trigger's mutable_keys"
        );
    }

    /// The `mutable_keys` array from the highest-numbered migration that defines
    /// the retention guard.
    fn mutable_keys_from_migrations() -> Vec<String> {
        let ops = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../ops/pg")
            .canonicalize()
            .expect("ops/pg is reachable from the crate root");

        let mut sql_files: Vec<_> = std::fs::read_dir(&ops)
            .expect("ops/pg is readable")
            .filter_map(Result::ok)
            .map(|e| e.path())
            .filter(|p| p.extension().is_some_and(|x| x == "sql"))
            .collect();
        sql_files.sort();

        sql_files
            .iter()
            .rev()
            .find_map(|p| {
                let sql = std::fs::read_to_string(p).ok()?;
                parse_mutable_keys(&sql)
            })
            .expect("no migration defines mutable_keys")
    }

    /// Pull the quoted entries out of `mutable_keys TEXT[] := ARRAY[...]`.
    fn parse_mutable_keys(sql: &str) -> Option<Vec<String>> {
        const MARKER: &str = "mutable_keys TEXT[] := ARRAY[";
        // Offset past the marker, not `find('[')` — that would match `TEXT[]`.
        let open = sql.find(MARKER)? + MARKER.len();
        let rest = &sql[open..];
        let close = rest.find(']')?;
        Some(
            rest[..close]
                .split('\'')
                .skip(1)
                .step_by(2)
                .map(ToOwned::to_owned)
                .collect::<Vec<String>>(),
        )
        .filter(|keys: &Vec<String>| !keys.is_empty())
    }

    /// The parser itself needs a check — a silently-empty parse would make the
    /// guard above vacuously pass against an empty expectation.
    #[test]
    fn mutable_keys_parser_reads_a_known_array() {
        let sql = "DECLARE\n  mutable_keys TEXT[] := ARRAY['status','jwsSignature',\n \
                   'seal'];\nBEGIN";
        assert_eq!(
            parse_mutable_keys(sql).unwrap(),
            vec!["status", "jwsSignature", "seal"]
        );
        assert!(parse_mutable_keys("no array here").is_none());
    }
}
