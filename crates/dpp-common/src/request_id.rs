//! UUIDv7 request-id generation and injection into error response bodies.

use axum::{
    body::Body,
    extract::Request,
    http::{HeaderValue, Response},
    middleware::Next,
    response::IntoResponse,
};
use tower_http::request_id::{MakeRequestId, RequestId};

/// Maximum error-body size buffered to inject `requestId`. Larger bodies are
/// passed through unmodified (the id remains in the `x-request-id` header).
const MAX_INJECT_BYTES: usize = 64 * 1024;

/// Whether a `Content-Type` names a JSON media type: plain `application/json`
/// or any RFC 6839 `+json` structured suffix — including this platform's
/// `application/problem+json` error type, which `contains("application/json")`
/// alone does **not** match.
fn is_json_content_type(content_type: &str) -> bool {
    content_type.contains("application/json") || content_type.contains("+json")
}

tokio::task_local! {
    /// The `x-request-id` of the request being served on this task, scoped by
    /// [`inject_request_id`] for the lifetime of the handler call.
    static CURRENT_REQUEST_ID: String;
}

/// The `x-request-id` of the request currently being served, when there is one.
///
/// This is the read side of a task-local the HTTP middleware sets, and it
/// exists so a write deep in the service layer can be correlated back to the
/// request that caused it without threading an id through every signature
/// between the two. It is deliberately the *only* ambient value in this
/// codebase: a request id is diagnostic, so a caller that silently gets `None`
/// loses a support handle and nothing else. Never make a decision on it.
///
/// Returns `None` outside a request — a background sweep, a test calling a
/// service directly, or **any work moved to another task with
/// `tokio::spawn`**, since a task-local does not cross a spawn boundary.
#[must_use]
pub fn current() -> Option<String> {
    CURRENT_REQUEST_ID.try_with(Clone::clone).ok()
}

/// Generates a UUIDv7-based request ID for `SetRequestIdLayer`.
#[derive(Clone, Default)]
pub struct UuidRequestId;

impl MakeRequestId for UuidRequestId {
    fn make_request_id<B>(&mut self, _: &axum::http::Request<B>) -> Option<RequestId> {
        let id = uuid::Uuid::now_v7().to_string();
        HeaderValue::from_str(&id).ok().map(RequestId::new)
    }
}

/// Middleware that injects the `x-request-id` value into non-2xx JSON response
/// bodies as a `"requestId"` field, enabling support conversations to start
/// with a stable identifier ("what's the request id?").
///
/// Must run AFTER `SetRequestIdLayer` in the request direction (i.e., be
/// added BEFORE it in the `.layer()` call sequence).
pub async fn inject_request_id(request: Request, next: Next) -> impl IntoResponse {
    let request_id = request
        .extensions()
        .get::<RequestId>()
        .and_then(|id| id.header_value().to_str().ok())
        .map(|s| s.to_owned());

    // Scope the id for the handler call, so a write in the service layer can
    // stamp it without every intervening signature carrying it. See [`current`].
    let response = match request_id.clone() {
        Some(id) => CURRENT_REQUEST_ID.scope(id, next.run(request)).await,
        None => next.run(request).await,
    };

    let Some(id) = request_id else {
        return response;
    };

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

#[cfg(test)]
mod tests {
    use super::*;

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
        use axum::{Router, http::StatusCode, middleware, routing::get};
        use tower::ServiceExt as _;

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
        use axum::{Router, http::StatusCode, http::header, middleware, routing::get};
        use tower::ServiceExt as _;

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
}
