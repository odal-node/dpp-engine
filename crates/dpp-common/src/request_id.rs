//! The request id: taken from the caller or minted, written on every log line of
//! the request and on its error bodies, and carried on to the work the request
//! causes.
//!
//! What never goes into a span or a log field is listed in
//! `docs/ops/PRODUCTION-RUNBOOK.md`, under "Logs".

use std::future::Future;

use axum::{
    Router,
    body::Body,
    extract::{MatchedPath, Request},
    http::{HeaderMap, HeaderValue, Response},
    middleware::{self, Next},
    response::IntoResponse,
};
use tower_http::{
    request_id::{MakeRequestId, PropagateRequestIdLayer, RequestId, SetRequestIdLayer},
    trace::TraceLayer,
};
use tracing::Instrument as _;

use crate::{metrics::http_metrics_middleware, telemetry::REQUEST_SPAN_TARGET};

/// The header a request id arrives in and is answered in.
const REQUEST_ID: &str = "x-request-id";

/// The W3C Trace Context header.
const TRACEPARENT: &str = "traceparent";

/// `version-traceid-parentid-flags`: the length of version `00`.
const TRACEPARENT_LEN: usize = 55;

/// The longest `x-request-id` taken from a caller. It is written on every log
/// line of the request, on its audit entries and on its webhook deliveries.
const MAX_CALLER_ID: usize = 128;

/// Maximum error-body size buffered to inject `requestId`. Larger bodies are
/// passed through unmodified (the id remains in the `x-request-id` header).
const MAX_INJECT_BYTES: usize = 64 * 1024;

tokio::task_local! {
    /// The id of the request being served on this task, scoped by
    /// [`inject_request_id`] for the lifetime of the handler call.
    static CURRENT_REQUEST_ID: String;
}

/// The id of the request currently being served, when there is one.
///
/// This is the read side of a task-local the HTTP middleware sets, and it
/// exists so a write deep in the service layer can be correlated back to the
/// request that caused it without threading an id through every signature
/// between the two. It is deliberately the *only* ambient value in this
/// codebase: a request id is diagnostic, so a caller that silently gets `None`
/// loses a support handle and nothing else. Never make a decision on it, and
/// never use it as a key: a caller can choose it.
///
/// Returns `None` outside a request — a background sweep, or a test calling a
/// service directly. A task-local does not cross `tokio::spawn`, so work handed
/// to another task keeps it only through [`carry`] or [`carry_blocking`].
#[must_use]
pub fn current() -> Option<String> {
    CURRENT_REQUEST_ID.try_with(Clone::clone).ok()
}

/// `work`, still under the current request's id and span when another task runs
/// it. Both stop at a `tokio::spawn`, so call this where a request hands work on.
pub fn carry<F: Future>(work: F) -> impl Future<Output = F::Output> {
    let id = current();
    async move {
        match id {
            Some(id) => CURRENT_REQUEST_ID.scope(id, work).await,
            None => work.await,
        }
    }
    .instrument(tracing::Span::current())
}

/// [`carry`] for a closure handed to `tokio::task::spawn_blocking`.
pub fn carry_blocking<T>(work: impl FnOnce() -> T) -> impl FnOnce() -> T {
    let id = current();
    let span = tracing::Span::current();
    move || {
        let _entered = span.enter();
        match id {
            Some(id) => CURRENT_REQUEST_ID.sync_scope(id, work),
            None => work(),
        }
    }
}

/// `request` to another part of this deployment, under the id of the request it
/// is made for, so that one search finds what both logged.
pub fn forward(request: reqwest::RequestBuilder) -> reqwest::RequestBuilder {
    match current() {
        Some(id) => request.header(REQUEST_ID, id),
        None => request,
    }
}

/// What every HTTP surface here puts around its routes.
pub trait RequestLayers {
    /// The request's id and span, the request metrics and the HTTP trace events.
    ///
    /// The id is the trace id of the caller's `traceparent` when that is valid,
    /// otherwise the caller's own `x-request-id` when that is short and has no
    /// space or control character, otherwise a new UUIDv7. It is answered in `x-request-id`.
    ///
    /// A router mounted in another, both wrapped here, gets one id and one span:
    /// the outer one's.
    fn with_request_layers(self) -> Self;
}

impl<S> RequestLayers for Router<S>
where
    S: Clone + Send + Sync + 'static,
{
    fn with_request_layers(self) -> Self {
        // The trace events' layer is given the request's span, so that what it
        // logs while the response body is sent carries the id too. A span of its
        // own would record the path and the query as the caller wrote them.
        let traced =
            TraceLayer::new_for_http().make_span_with(|_: &Request| tracing::Span::current());
        self.layer(traced)
            .layer(middleware::from_fn(http_metrics_middleware))
            .layer(middleware::from_fn(inject_request_id))
            .layer(PropagateRequestIdLayer::x_request_id())
            .layer(SetRequestIdLayer::x_request_id(UuidRequestId))
            .layer(middleware::from_fn(accept_caller_id))
    }
}

/// The trace id of the caller's `traceparent` (W3C Trace Context, section 3.2),
/// when it sent one that can be followed.
fn trace_id(headers: &HeaderMap) -> Option<HeaderValue> {
    let mut sent = headers.get_all(TRACEPARENT).iter();
    let value = sent.next()?.as_bytes();
    // Two of them name two traces, and neither is the one to follow.
    if sent.next().is_some() {
        return None;
    }
    let head = value.get(..TRACEPARENT_LEN)?;
    let (version, trace, parent, flags) = (&head[..2], &head[3..35], &head[36..52], &head[53..]);
    // Version `00` ends here. A later one may go on, after a further `-`.
    let ends = match value.get(TRACEPARENT_LEN) {
        None => true,
        Some(&next) => next == b'-' && version != b"00",
    };
    let hex = |field: &[u8]| field.iter().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
    let zero = |field: &[u8]| field.iter().all(|&b| b == b'0');
    let valid = ends
        && [head[2], head[35], head[52]] == *b"---"
        && version != b"ff"
        && [version, trace, parent, flags].into_iter().all(hex)
        && !zero(trace)
        && !zero(parent);
    valid.then(|| HeaderValue::from_bytes(trace).ok()).flatten()
}

/// Settle what id a request arrives with, before [`SetRequestIdLayer`] mints one
/// for a request that has none. Both headers are the caller's word: an unusable
/// one is dropped here and never answered back.
async fn accept_caller_id(mut request: Request, next: Next) -> impl IntoResponse {
    let headers = request.headers_mut();
    if let Some(trace) = trace_id(headers) {
        headers.insert(REQUEST_ID, trace);
    } else if headers.get(REQUEST_ID).is_some_and(|id| {
        let id = id.as_bytes();
        !(1..=MAX_CALLER_ID).contains(&id.len()) || !id.iter().all(u8::is_ascii_graphic)
    }) {
        headers.remove(REQUEST_ID);
    }
    next.run(request).await
}

/// The span every log line of a request is written in, and so carries its id.
///
/// At `ERROR`, under a target [`crate::telemetry::run`] always leaves on, so that
/// no `LOG_LEVEL` drops it: a span the filter drops takes its fields off every
/// line inside it. It names the route as it is mounted, never the path or query
/// the caller wrote, which can hold anything.
fn request_span(request: &Request, id: &str) -> tracing::Span {
    tracing::error_span!(
        target: REQUEST_SPAN_TARGET,
        "request",
        request_id = %id,
        method = %request.method(),
        route = request.extensions().get::<MatchedPath>().map(MatchedPath::as_str),
    )
}

/// Generates a UUIDv7-based request ID for `SetRequestIdLayer`.
#[derive(Clone, Default)]
struct UuidRequestId;

impl MakeRequestId for UuidRequestId {
    fn make_request_id<B>(&mut self, _: &axum::http::Request<B>) -> Option<RequestId> {
        let id = uuid::Uuid::now_v7().to_string();
        HeaderValue::from_str(&id).ok().map(RequestId::new)
    }
}

/// Open the request's span, scope its id for the work below, and put the id in
/// a non-2xx JSON body as `"requestId"`, so a support conversation can start
/// with it ("what's the request id?").
///
/// Must run AFTER `SetRequestIdLayer` in the request direction (i.e., be
/// added BEFORE it in the `.layer()` call sequence).
async fn inject_request_id(request: Request, next: Next) -> Response<Body> {
    // A mounted router is behind the same layers twice; the outer ones did this.
    if current().is_some() {
        return next.run(request).await;
    }
    let Some(id) = request
        .extensions()
        .get::<RequestId>()
        .and_then(|id| id.header_value().to_str().ok())
        .map(str::to_owned)
    else {
        return next.run(request).await;
    };
    let span = request_span(&request, &id);
    // Scoped, so a write in the service layer can stamp it without every
    // intervening signature carrying it. See [`current`].
    CURRENT_REQUEST_ID
        .scope(id.clone(), answer(request, next, id))
        .instrument(span)
        .await
}

/// The response to `request`, with `id` in its body when it is a JSON error.
async fn answer(request: Request, next: Next, id: String) -> Response<Body> {
    let response = next.run(request).await;

    // Only inject into non-2xx responses with a JSON content-type.
    if response.status().is_success() {
        return response;
    }

    let is_json = response
        .headers()
        .get(axum::http::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(is_json_content_type);

    if !is_json {
        return response;
    }

    let (parts, body) = response.into_parts();

    // A large error body (e.g. a batch-import validation report) can't be
    // buffered to inject `requestId` without risking unbounded memory. When
    // `Content-Length` already says it exceeds the limit, pass it through
    // unmodified rather than dropping it — the id is still in the `x-request-id`
    // header regardless.
    if parts
        .headers
        .get(axum::http::header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<usize>().ok())
        .is_some_and(|len| len > MAX_INJECT_BYTES)
    {
        return Response::from_parts(parts, body);
    }

    let bytes = match axum::body::to_bytes(body, MAX_INJECT_BYTES).await {
        Ok(b) => b,
        Err(e) => {
            // A streamed body with no Content-Length that overran the limit; it
            // is consumed and can't be recovered, so return empty — but never
            // silently, so the truncation is visible in logs.
            tracing::warn!(
                error = %e,
                status = %parts.status,
                "error response body exceeded {MAX_INJECT_BYTES} bytes; \
                 requestId not injected and body dropped"
            );
            return Response::from_parts(parts, Body::empty());
        }
    };

    let mut json: serde_json::Value = match serde_json::from_slice(&bytes) {
        Ok(v) => v,
        Err(_) => return Response::from_parts(parts, Body::from(bytes.to_vec())),
    };

    if let Some(obj) = json.as_object_mut() {
        obj.insert("requestId".to_owned(), serde_json::Value::String(id));
    }

    let new_body = serde_json::to_vec(&json).unwrap_or_else(|_| bytes.to_vec());
    Response::from_parts(parts, Body::from(new_body))
}

/// Whether a `Content-Type` names a JSON media type: plain `application/json`
/// or any RFC 6839 `+json` structured suffix — including this platform's
/// `application/problem+json` error type, which `contains("application/json")`
/// alone does **not** match.
fn is_json_content_type(content_type: &str) -> bool {
    content_type.contains("application/json") || content_type.contains("+json")
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{Router, http::StatusCode, routing::get};
    use std::sync::{Arc, Mutex};
    use tower::ServiceExt as _;

    #[test]
    fn json_content_type_matches_problem_json() {
        assert!(is_json_content_type("application/json"));
        assert!(is_json_content_type("application/json; charset=utf-8"));
        // The platform's actual error media type — the case the old
        // `contains("application/json")` check silently missed.
        assert!(is_json_content_type("application/problem+json"));
        assert!(is_json_content_type(
            "application/problem+json; charset=utf-8"
        ));
        assert!(is_json_content_type("application/ld+json"));
        // Non-JSON must not match.
        assert!(!is_json_content_type("text/html"));
        assert!(!is_json_content_type("text/plain; charset=utf-8"));
    }

    /// An error answer of `size` bytes of detail, as a caller gets it.
    async fn answered(size: usize) -> (HeaderValue, serde_json::Value) {
        use axum::middleware;

        let app = Router::new()
            .route(
                "/",
                get(move || async move {
                    crate::http_problem::Problem::new(StatusCode::BAD_REQUEST, "Bad Request")
                        .with_detail("x".repeat(size))
                }),
            )
            .layer(middleware::from_fn(inject_request_id))
            .layer(tower_http::request_id::SetRequestIdLayer::x_request_id(
                UuidRequestId,
            ));
        let request = Request::builder()
            .uri("/")
            .header("x-request-id", "req-1")
            .body(Body::empty())
            .expect("a request");
        let response = app.oneshot(request).await.expect("an answer");
        let content_type = response.headers()[axum::http::header::CONTENT_TYPE].clone();
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .expect("a body");
        (content_type, serde_json::from_slice(&body).expect("JSON"))
    }

    #[tokio::test]
    async fn an_error_of_up_to_64_kib_names_its_request() {
        for size in [10, 60 * 1024] {
            let (content_type, problem) = answered(size).await;
            assert_eq!(content_type, "application/problem+json");
            assert_eq!(problem["requestId"], "req-1", "{size} bytes");
            assert_eq!(problem["detail"].as_str().map(str::len), Some(size));
        }
    }

    /// An error that states a length over the limit is passed on whole, without the id.
    #[tokio::test]
    async fn an_error_that_states_a_length_over_the_limit_arrives_whole() {
        use axum::{http::header, middleware};

        let sent = format!(r#"{{"detail":"{}"}}"#, "x".repeat(MAX_INJECT_BYTES));
        let body = sent.clone();
        let app = Router::new()
            .route(
                "/",
                get(move || async move {
                    let headers = [
                        (header::CONTENT_TYPE, "application/problem+json".to_owned()),
                        (header::CONTENT_LENGTH, body.len().to_string()),
                    ];
                    (StatusCode::BAD_REQUEST, headers, body)
                }),
            )
            .layer(middleware::from_fn(inject_request_id))
            .layer(tower_http::request_id::SetRequestIdLayer::x_request_id(
                UuidRequestId,
            ));
        let request = Request::builder()
            .uri("/")
            .body(Body::empty())
            .expect("a request");
        let response = app.oneshot(request).await.expect("an answer");
        let read = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .expect("a body");
        assert!(
            read == sent,
            "{} of {} bytes arrived",
            read.len(),
            sent.len()
        );
    }

    #[test]
    fn a_request_without_an_id_is_given_a_uuid_v7() {
        let id = UuidRequestId
            .make_request_id(&axum::http::Request::new(()))
            .expect("an id");
        let id = id.header_value().to_str().expect("text");
        assert_eq!(
            id.parse::<uuid::Uuid>().expect("a UUID").get_version_num(),
            7
        );
    }

    /// Outside a request there is no id, and asking for one must not panic —
    /// `try_with` on an unset task-local returns `Err`, `with` would abort.
    #[test]
    fn current_is_none_outside_a_request() {
        assert_eq!(current(), None);
    }

    #[tokio::test]
    async fn current_reads_the_scoped_id() {
        let seen = CURRENT_REQUEST_ID
            .scope("req-1".to_owned(), async { current() })
            .await;
        assert_eq!(seen.as_deref(), Some("req-1"));
        // And the scope is closed again once the future completes.
        assert_eq!(current(), None);
    }

    /// The documented limitation, asserted rather than only described: a
    /// task-local does not cross `tokio::spawn`, so anything moved onto another
    /// task stamps nothing.
    #[tokio::test]
    async fn current_does_not_cross_a_spawn() {
        let seen = CURRENT_REQUEST_ID
            .scope("req-1".to_owned(), async {
                tokio::spawn(async { current() }).await.unwrap()
            })
            .await;
        assert_eq!(seen, None);
    }

    /// What a subscriber wrote, one JSON object per line.
    #[derive(Clone, Default)]
    struct Lines(Arc<Mutex<Vec<u8>>>);

    impl std::io::Write for Lines {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for Lines {
        type Writer = Self;

        fn make_writer(&'a self) -> Self {
            self.clone()
        }
    }

    impl Lines {
        /// Capture this thread's log lines, filtered as `LOG_LEVEL=level`
        /// filters them, until the guard drops.
        fn capture(level: &str) -> (Self, tracing::subscriber::DefaultGuard) {
            let lines = Self::default();
            let subscriber = tracing_subscriber::fmt()
                .json()
                .with_env_filter(crate::telemetry::filter(level).expect("a level"))
                .with_writer(lines.clone())
                .finish();
            (lines, tracing::subscriber::set_default(subscriber))
        }

        fn text(&self) -> String {
            String::from_utf8(self.0.lock().unwrap().clone()).expect("UTF-8")
        }

        /// The line saying `message`, and the request ids of the spans it is in.
        fn ids_of(&self, message: &str) -> Vec<String> {
            let line = self
                .text()
                .lines()
                .map(|line| serde_json::from_str::<serde_json::Value>(line).expect("JSON"))
                .find(|line| line["fields"]["message"] == message)
                .unwrap_or_else(|| panic!("nothing said {message:?}: {}", self.text()));
            line["spans"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|span| span["request_id"].as_str().map(str::to_owned))
                .collect()
        }
    }

    const TRACE: &str = "4bf92f3577b34da6a3ce929d0e0e4736";
    const PARENT: &str = "00f067aa0ba902b7";

    /// What the response to a `GET` with these headers names in `x-request-id`.
    async fn answered_id(headers: &[(&str, &[u8])]) -> String {
        let app = Router::new()
            .route("/", get(|| async { "ok" }))
            .with_request_layers();
        let mut request = Request::builder().uri("/");
        for (name, value) in headers {
            request = request.header(*name, HeaderValue::from_bytes(value).expect("a header"));
        }
        let response = app
            .oneshot(request.body(Body::empty()).expect("a request"))
            .await
            .expect("an answer");
        assert!(response.headers().get("traceparent").is_none());
        response.headers()["x-request-id"]
            .to_str()
            .expect("text")
            .to_owned()
    }

    fn is_minted(id: &str) -> bool {
        id.parse::<uuid::Uuid>()
            .is_ok_and(|id| id.get_version_num() == 7)
    }

    #[tokio::test]
    async fn a_valid_traceparent_gives_the_request_its_trace_id() {
        for version_and_rest in [
            format!("00-{TRACE}-{PARENT}-01"),
            format!("00-{TRACE}-{PARENT}-00"),
            // A later version may carry more, behind a further `-`.
            format!("01-{TRACE}-{PARENT}-01-what-comes-next"),
            format!("cc-{TRACE}-{PARENT}-01"),
        ] {
            let sent = version_and_rest.as_bytes();
            let id = answered_id(&[("traceparent", sent)]).await;
            assert_eq!(id, TRACE, "{version_and_rest}");
            // It is followed rather than an `x-request-id` sent beside it.
            let id = answered_id(&[("x-request-id", b"mine"), ("traceparent", sent)]).await;
            assert_eq!(id, TRACE, "{version_and_rest}");
        }
    }

    #[tokio::test]
    async fn a_malformed_traceparent_is_ignored_and_a_fresh_id_minted() {
        let zeros = "0".repeat(32);
        for sent in [
            String::new(),
            format!("00-{TRACE}-{PARENT}"),
            format!("00-{}-{PARENT}-01", TRACE.to_uppercase()),
            format!("00-{zeros}-{PARENT}-01"),
            format!("00-{TRACE}-{}-01", &zeros[..16]),
            format!("ff-{TRACE}-{PARENT}-01"),
            format!("0g-{TRACE}-{PARENT}-01"),
            format!("00-{TRACE}-{PARENT}-0g"),
            format!("00_{TRACE}_{PARENT}_01"),
            format!("00-{TRACE}0-{PARENT}-01"),
            // Version `00` ends at its flags.
            format!("00-{TRACE}-{PARENT}-01-more"),
            format!("00-{TRACE}-{PARENT}-011"),
            format!("01-{TRACE}-{PARENT}-01more"),
        ] {
            let id = answered_id(&[("traceparent", sent.as_bytes())]).await;
            assert!(is_minted(&id), "{sent:?} answered {id}");
        }
        let one = format!("00-{TRACE}-{PARENT}-01");
        let two = [
            ("traceparent", one.as_bytes()),
            ("traceparent", one.as_bytes()),
        ];
        let id = answered_id(&two).await;
        assert!(is_minted(&id), "two of them: {id}");
    }

    #[tokio::test]
    async fn a_callers_own_id_is_kept_only_when_short_and_printable() {
        let longest = "a".repeat(MAX_CALLER_ID);
        for kept in ["req-1", longest.as_str()] {
            assert_eq!(
                answered_id(&[("x-request-id", kept.as_bytes())]).await,
                kept
            );
        }
        let too_long = "a".repeat(MAX_CALLER_ID + 1);
        for dropped in [
            b"".as_slice(),
            b"two words",
            b"caf\xc3\xa9",
            too_long.as_bytes(),
        ] {
            let id = answered_id(&[("x-request-id", dropped)]).await;
            assert!(is_minted(&id), "{dropped:?} answered {id}");
        }
    }

    /// A `LOG_LEVEL` that names one crate and turns off the rest drops whatever
    /// it does not name, which must not be the span the id is on.
    #[tokio::test]
    async fn a_level_naming_one_crate_and_no_other_keeps_the_id_on_its_lines() {
        async fn works() -> &'static str {
            tracing::debug!(target: "dpp_vault", "in the vault");
            "ok"
        }

        let (lines, _guard) = Lines::capture("off,dpp_vault=debug");
        let app = Router::new().route("/", get(works)).with_request_layers();
        let request = Request::builder()
            .uri("/")
            .header("x-request-id", "req-1")
            .body(Body::empty())
            .expect("a request");
        app.oneshot(request).await.expect("an answer");

        assert_eq!(lines.ids_of("in the vault"), ["req-1"]);
    }

    /// Every line, whatever task or thread writes it, and whatever `LOG_LEVEL`
    /// lets through.
    #[tokio::test]
    async fn every_line_of_a_request_carries_its_id() {
        async fn works() -> StatusCode {
            tracing::error!("in the handler");
            tokio::spawn(carry(async {
                assert_eq!(current().as_deref(), Some(TRACE));
                tracing::error!("on another task");
            }))
            .await
            .expect("the task");
            let work = carry_blocking(|| {
                assert_eq!(current().as_deref(), Some(TRACE));
                tracing::error!("on a blocking thread");
            });
            // A node sets its subscriber for every thread; this test, for one.
            let subscriber = tracing::dispatcher::get_default(Clone::clone);
            tokio::task::spawn_blocking(move || {
                tracing::dispatcher::with_default(&subscriber, work);
            })
            .await
            .expect("the thread");
            StatusCode::INTERNAL_SERVER_ERROR
        }

        let (lines, _guard) = Lines::capture("error");
        let app = Router::new().route("/", get(works)).with_request_layers();
        let request = Request::builder()
            .uri("/")
            .header("traceparent", format!("00-{TRACE}-{PARENT}-01"))
            .body(Body::empty())
            .expect("a request");
        app.oneshot(request).await.expect("an answer");

        for message in [
            "in the handler",
            "on another task",
            "on a blocking thread",
            // The HTTP trace events' own line for a `5xx`.
            "response failed",
        ] {
            assert_eq!(lines.ids_of(message), [TRACE], "{message}");
        }
    }

    /// The node mounts each service's router in its own, and both are built here.
    #[tokio::test]
    async fn a_mounted_router_has_one_id_and_one_span() {
        let (lines, _guard) = Lines::capture("trace");
        let inner = Router::new()
            .route(
                "/items/{item}",
                get(|| async {
                    tracing::info!("in the mounted router");
                    "ok"
                }),
            )
            .with_request_layers();
        let app = Router::new().nest("/mounted", inner).with_request_layers();
        let request = Request::builder()
            .uri("/mounted/items/written-by-the-caller?token=also-written-by-the-caller")
            .body(Body::empty())
            .expect("a request");
        let response = app.oneshot(request).await.expect("an answer");

        let id = response.headers()["x-request-id"]
            .to_str()
            .expect("text")
            .to_owned();
        assert_eq!(lines.ids_of("in the mounted router"), [id.as_str()]);
        // What is logged while the body is sent, after the handler has returned.
        axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .expect("a body");
        assert_eq!(lines.ids_of("end of stream"), [id.as_str()]);
        let text = lines.text();
        assert!(
            text.contains(r#""route":"/mounted/items/{item}""#),
            "{text}"
        );
        // Neither the path nor the query as the caller wrote them.
        assert!(!text.contains("written-by-the-caller"), "{text}");
    }

    #[tokio::test]
    async fn a_call_made_for_a_request_carries_its_id() {
        let client = reqwest::Client::new();
        let sent = || {
            forward(client.get("http://localhost/"))
                .build()
                .expect("a request")
        };
        assert!(sent().headers().get("x-request-id").is_none());
        let within = CURRENT_REQUEST_ID
            .scope("req-1".to_owned(), async { sent() })
            .await;
        assert_eq!(within.headers()["x-request-id"], "req-1");
    }
}
