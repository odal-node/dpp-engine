//! Extractors that refuse in RFC 9457, like every other error the engine answers.
//!
//! # What was wrong
//!
//! [`Problem`] is the error shape for every HTTP surface
//! here — that is a standing convention, not a preference. But it only ever
//! applied to errors a *handler* raised. A request that failed before the
//! handler ran — malformed JSON, a missing query parameter, the wrong
//! content-type — was refused by axum's own extractor, which answers with a bare
//! string and `content-type: text/plain; charset=utf-8`.
//!
//! So the same route answered two different error formats depending on how far
//! the request got:
//!
//! ```text
//! POST /api/v1/dpp/validate  {}          -> 422 text/plain  "Failed to deserialize the JSON body..."
//! POST /api/v1/dpp/validate  {valid}     -> 422 application/problem+json
//! ```
//!
//! A client cannot parse one shape, and the published API description documents
//! only the second.
//!
//! # What these change, and what they deliberately do not
//!
//! The status is unchanged: syntax errors stay `400`, shape mismatches stay
//! `422`, and JSON strings containing NUL are refused as `400`, as is a body
//! nested deeper than [`MAX_JSON_DEPTH`]. These refusals use the same problem
//! document as errors raised by a handler.
//!
//! # Who uses these
//!
//! Every service that reads a request body or a query string: the vault, and the
//! identity service's internal routes. They live here, beside [`Problem`], so that
//! both take them from one place; the identity service read its bodies with
//! `axum::Json` and answered `text/plain` while they lived in the vault.
//!
//! # Usage
//!
//! Import these in place of `axum::Json` / `axum::extract::Query`. They deref to
//! the same tuple-struct shape, so `Json(body): Json<T>` is unchanged at the
//! call site.

use crate::http_problem::Problem;
use axum::{
    extract::{FromRequest, FromRequestParts, Request, rejection::JsonRejection},
    http::{StatusCode, request::Parts},
    response::{IntoResponse, Response},
};
use serde::de::DeserializeOwned;
use serde_json::value::RawValue;

/// How many arrays and objects of a request body may stand inside each other, the
/// outermost one included.
///
/// `serde_json` reads 128, and what a request holds is stored inside more JSON: an
/// audit entry, and that in an evidence dossier. A body it only just read made a dossier
/// it could not. Half of it leaves room for what is put around a body, and no body the
/// API describes comes near it.
pub const MAX_JSON_DEPTH: usize = 64;

/// `axum::Json`, refusing in RFC 9457.
///
/// Also implements [`IntoResponse`], because `Json` is used for both halves of a
/// handler here — `Json(body): Json<T>` to read and `Json(value)` to write. A
/// wrapper that only replaced the reading half would have needed a second name
/// and a per-call-site decision about which one to use; being a drop-in means
/// the swap is an import, and nothing at the call sites moves.
pub struct Json<T>(pub T);

impl<T: serde::Serialize> IntoResponse for Json<T> {
    fn into_response(self) -> Response {
        axum::Json(self.0).into_response()
    }
}

/// `axum::extract::Query`, refusing in RFC 9457.
pub struct Query<T>(pub T);

/// Carry axum's own verdict into a problem document.
///
/// The status and the text come from the rejection rather than being restated,
/// so this cannot drift from what axum actually decided — and a future axum that
/// adds a rejection variant is carried automatically instead of falling through
/// a `match` into a wrong code.
fn problem_from(status: axum::http::StatusCode, detail: String) -> Response {
    Problem::new(status, status.canonical_reason().unwrap_or("Error"))
        .with_detail(detail)
        .into_response()
}

impl<T, S> FromRequest<S> for Json<T>
where
    T: DeserializeOwned,
    S: Send + Sync,
{
    type Rejection = Response;

    async fn from_request(req: Request, state: &S) -> Result<Self, Self::Rejection> {
        match axum::Json::<Box<RawValue>>::from_request(req, state).await {
            Ok(axum::Json(value)) => deserialize_json(&value).map(Self),
            Err(rejection) => Err(json_problem(&rejection)),
        }
    }
}

fn json_problem(rejection: &JsonRejection) -> Response {
    problem_from(rejection.status(), rejection.body_text())
}

fn deserialize_json<T: DeserializeOwned>(raw: &RawValue) -> Result<T, Response> {
    if let Some(reason) = unstorable(raw.get()).map_err(|error| {
        problem_from(
            StatusCode::BAD_REQUEST,
            format!("Failed to read the JSON body: {error}"),
        )
    })? {
        return Err(problem_from(StatusCode::BAD_REQUEST, reason));
    }

    serde_json::from_str(raw.get()).map_err(|error| {
        problem_from(
            StatusCode::UNPROCESSABLE_ENTITY,
            format!("Failed to deserialize the JSON body into the target type: {error}"),
        )
    })
}

/// Why a body that is valid JSON could not be stored and read back, if it could not.
fn unstorable(raw: &str) -> Result<Option<String>, serde_json::Error> {
    let bytes = raw.as_bytes();
    let mut cursor = 0;
    let mut depth = 0;

    while cursor < bytes.len() {
        if bytes[cursor] != b'"' {
            match bytes[cursor] {
                b'[' | b'{' => depth += 1,
                b']' | b'}' => depth -= 1,
                _ => {}
            }
            if depth > MAX_JSON_DEPTH {
                return Ok(Some(format!(
                    "The JSON body is nested deeper than {MAX_JSON_DEPTH} levels"
                )));
            }
            cursor += 1;
            continue;
        }

        let start = cursor;
        cursor += 1;
        while cursor < bytes.len() {
            match bytes[cursor] {
                b'\\' => cursor += 2,
                b'"' => {
                    cursor += 1;
                    let value: String = serde_json::from_slice(&bytes[start..cursor])?;
                    if value.contains('\0') {
                        return Ok(Some(
                            "JSON strings must not contain NUL characters".to_owned(),
                        ));
                    }
                    break;
                }
                _ => cursor += 1,
            }
        }
    }

    Ok(None)
}

/// `Option<Json<T>>` — a body that may legitimately be absent.
///
/// `POST /dpp/{id}/suspend` takes an optional reason, so the absence of a body
/// is not an error there. Delegating to axum's own optional impl keeps "absent"
/// and "present but malformed" told apart exactly as before; only the malformed
/// case changes shape.
impl<T, S> axum::extract::OptionalFromRequest<S> for Json<T>
where
    T: DeserializeOwned,
    S: Send + Sync,
{
    type Rejection = Response;

    async fn from_request(req: Request, state: &S) -> Result<Option<Self>, Self::Rejection> {
        match <axum::Json<Box<RawValue>> as axum::extract::OptionalFromRequest<S>>::from_request(
            req, state,
        )
        .await
        {
            Ok(Some(axum::Json(value))) => deserialize_json(&value).map(Self).map(Some),
            Ok(None) => Ok(None),
            Err(rejection) => Err(json_problem(&rejection)),
        }
    }
}

impl<T, S> FromRequestParts<S> for Query<T>
where
    T: DeserializeOwned,
    S: Send + Sync,
{
    type Rejection = Response;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        match axum::extract::Query::<T>::from_request_parts(parts, state).await {
            Ok(axum::extract::Query(value)) => Ok(Self(value)),
            Err(rejection) => Err(problem_from(rejection.status(), rejection.body_text())),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{Router, body::Body, http::Request as HttpRequest, routing::post};
    use serde::Deserialize;
    use tower::ServiceExt as _;

    #[derive(Deserialize)]
    #[allow(dead_code)]
    struct Payload {
        name: String,
    }

    async fn refuse(body: &str, content_type: &str) -> (axum::http::StatusCode, String, String) {
        let app = Router::new().route("/j", post(|Json(_): Json<Payload>| async { "ok" }));
        let resp = app
            .oneshot(
                HttpRequest::builder()
                    .method("POST")
                    .uri("/j")
                    .header("content-type", content_type)
                    .body(Body::from(body.to_owned()))
                    .expect("request"),
            )
            .await
            .expect("response");
        let status = resp.status();
        let ct = resp
            .headers()
            .get("content-type")
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default()
            .to_owned();
        let bytes = axum::body::to_bytes(resp.into_body(), 64 * 1024)
            .await
            .expect("body");
        (status, ct, String::from_utf8_lossy(&bytes).into_owned())
    }

    /// The finding: a body the parser rejects came back as `text/plain`, so a
    /// client had to handle two error formats on one route.
    #[tokio::test]
    async fn a_shape_mismatch_is_refused_as_a_problem_document() {
        let (status, content_type, body) = refuse("{}", "application/json").await;
        assert_eq!(status, axum::http::StatusCode::UNPROCESSABLE_ENTITY);
        assert!(
            content_type.starts_with("application/problem+json"),
            "got {content_type}"
        );
        assert!(body.contains("\"status\":422"), "got {body}");
    }

    /// The status is axum's, not ours — a syntax error is still `400`, so this
    /// change is the envelope and nothing else. If these two ever return the
    /// same code, the mapping has started re-classifying.
    #[tokio::test]
    async fn a_syntax_error_keeps_its_own_status() {
        let (syntax, _, _) = refuse("not json", "application/json").await;
        let (shape, _, _) = refuse("{}", "application/json").await;
        assert_eq!(syntax, axum::http::StatusCode::BAD_REQUEST);
        assert_ne!(syntax, shape, "the two must not collapse to one code");
    }

    #[tokio::test]
    async fn nul_in_json_values_and_member_names_is_refused_before_the_handler() {
        for body in [
            r#"{"name":"k\u0000k"}"#,
            r#"{"name":"valid","k\u0000k":"ignored by the handler"}"#,
        ] {
            let (status, content_type, response_body) = refuse(body, "application/json").await;
            assert_eq!(status, axum::http::StatusCode::BAD_REQUEST);
            assert!(
                content_type.starts_with("application/problem+json"),
                "got {content_type}"
            );
            assert!(
                response_body.contains("\"status\":400"),
                "got {response_body}"
            );
        }
    }

    #[tokio::test]
    async fn nul_in_an_overwritten_duplicate_member_is_refused() {
        let (status, _, response_body) = refuse(
            r#"{"name":"ok","extra":"bad\u0000","extra":"ok"}"#,
            "application/json",
        )
        .await;

        assert_eq!(status, axum::http::StatusCode::BAD_REQUEST);
        assert!(
            response_body.contains("NUL characters"),
            "got {response_body}"
        );
    }

    /// `extra` is a member the handler does not know. The limit holds there too, because the
    /// extractor cannot tell what a handler will store. A bracket in a string is text, and
    /// arrays beside each other are no deeper than one.
    #[tokio::test]
    async fn a_body_nested_deeper_than_the_limit_is_refused() {
        let nested = |levels: usize| {
            // The body is one level itself.
            let (open, close) = ("[".repeat(levels - 1), "]".repeat(levels - 1));
            format!(r#"{{"name":"[[{{","before":[[]],"extra":{open}{close}}}"#)
        };
        let (status, _, body) = refuse(&nested(MAX_JSON_DEPTH), "application/json").await;
        assert_eq!(status, axum::http::StatusCode::OK, "got {body}");

        let (status, content_type, body) =
            refuse(&nested(MAX_JSON_DEPTH + 1), "application/json").await;
        assert_eq!(status, axum::http::StatusCode::BAD_REQUEST);
        assert!(
            content_type.starts_with("application/problem+json"),
            "got {content_type}"
        );
        assert!(body.contains("deeper than 64 levels"), "got {body}");
    }

    /// An escaped quote does not end a string, and an escaped backslash before a quote does.
    #[tokio::test]
    async fn a_string_with_escapes_is_read_to_its_end() {
        let (status, _, body) =
            refuse(r#"{"name":"5\" wide \\","extra":"ok"}"#, "application/json").await;
        assert_eq!(status, axum::http::StatusCode::OK, "got {body}");

        let (status, _, body) = refuse(r#"{"name":"5\" wide\u0000"}"#, "application/json").await;
        assert_eq!(status, axum::http::StatusCode::BAD_REQUEST);
        assert!(body.contains("NUL characters"), "got {body}");
    }

    #[tokio::test]
    async fn a_value_is_answered_as_json() {
        let response = Json(serde_json::json!({ "taken": true })).into_response();
        assert_eq!(response.status(), axum::http::StatusCode::OK);
        assert_eq!(
            response.headers()[axum::http::header::CONTENT_TYPE],
            "application/json"
        );
        let body = axum::body::to_bytes(response.into_body(), 1024)
            .await
            .expect("a body");
        assert_eq!(&body[..], br#"{"taken":true}"#);
    }

    #[tokio::test]
    async fn duplicate_unknown_members_without_nul_remain_accepted() {
        let (status, _, response_body) = refuse(
            r#"{"name":"ok","extra":"first","extra":"second"}"#,
            "application/json",
        )
        .await;

        assert_eq!(status, axum::http::StatusCode::OK, "got {response_body}");
        assert_eq!(response_body, "ok");
    }

    #[tokio::test]
    async fn an_optional_json_body_refuses_nul_too() {
        let app = Router::new().route("/j", post(|_: Option<Json<Payload>>| async { "ok" }));
        let response = app
            .oneshot(
                HttpRequest::builder()
                    .method("POST")
                    .uri("/j")
                    .header("content-type", "application/json")
                    .body(Body::from(r#"{"name":"k\u0000k"}"#))
                    .expect("request"),
            )
            .await
            .expect("response");
        assert_eq!(response.status(), axum::http::StatusCode::BAD_REQUEST);
    }

    /// The wrong content-type is refused before the body is looked at, and is
    /// also a problem document.
    #[tokio::test]
    async fn a_missing_json_content_type_is_a_problem_document_too() {
        let (status, content_type, _) = refuse("{}", "text/plain").await;
        assert_eq!(status, axum::http::StatusCode::UNSUPPORTED_MEDIA_TYPE);
        assert!(
            content_type.starts_with("application/problem+json"),
            "got {content_type}"
        );
    }
}
