//! mTLS client-certificate enforcement, shared by every internal endpoint that
//! must trust only a specific named peer.
//!
//! The model is **proxy-terminated**: the TLS terminator (Caddy, Nginx, Envoy,
//! or a cloud load balancer) verifies the client certificate and forwards the
//! verified subject/issuer DNs in `X-Client-Cert-Subject` / `X-Client-Cert-Issuer`.
//! [`enforce`] reads those, checks the subject `CN` equals the caller's expected
//! `allowed_cn`, checks the issuer `CN` equals `MTLS_REQUIRED_ISSUER_CN` (the
//! Odal internal CA), and binds trust in the forwarded headers to the proxy via
//! an `X-Proxy-Auth` shared secret so a caller reaching the listener directly
//! cannot forge them. It fails **closed** unless `MTLS_ALLOW_INSECURE=true`.
//!
//! Each internal endpoint wraps [`enforce`] with its own expected `CN`
//! (`odal-vault` for the identity signer, `odal-resolver` for scan ingest), so
//! there is one audited implementation and the allow-list is explicit at the
//! call site.
//!
//! In-process Rustls peer-certificate inspection (terminating TLS in the app
//! rather than at a proxy) is a future option; the forwarded-header model is
//! what ships.

use std::sync::OnceLock;

use axum::{
    extract::Request,
    http::StatusCode,
    middleware::Next,
    response::{IntoResponse, Response},
};

use crate::{
    http_problem::Problem,
    secret::{self, SecretError},
};

/// Header the TLS-terminating proxy populates with the verified client
/// certificate subject DN.
pub const CLIENT_CERT_SUBJECT_HEADER: &str = "X-Client-Cert-Subject";

/// Header the TLS-terminating proxy populates with the verified client
/// certificate issuer DN. Nginx: `proxy_set_header X-Client-Cert-Issuer $ssl_client_i_dn;`
pub const CLIENT_CERT_ISSUER_HEADER: &str = "X-Client-Cert-Issuer";

/// Header the terminating proxy sets to prove that *it* — not a client that
/// reached this listener directly — is the origin of the forwarded cert headers.
pub const PROXY_AUTH_HEADER: &str = "X-Proxy-Auth";

/// Read the expected issuer `CN=` from `MTLS_REQUIRED_ISSUER_CN`. Defaults to
/// `"Odal Internal CA"` when unset.
fn required_issuer_cn() -> String {
    std::env::var("MTLS_REQUIRED_ISSUER_CN").unwrap_or_else(|_| "Odal Internal CA".to_owned())
}

const PROXY_SECRET_NAME: &str = "MTLS_PROXY_SHARED_SECRET";

/// The proxy's shared secret, once [`load_proxy_secret`] has read it.
static PROXY_SECRET: OnceLock<Option<String>> = OnceLock::new();

/// Read `MTLS_PROXY_SHARED_SECRET`, or the file `MTLS_PROXY_SHARED_SECRET_FILE`
/// names, and keep it for [`enforce`].
///
/// A program that mounts an internal route calls this as it starts, so that a
/// file that cannot be used stops it there. With neither set this succeeds, and
/// every request to such a route is refused.
///
/// # Errors
/// Both forms set, or a file that cannot be used.
pub fn load_proxy_secret() -> Result<(), SecretError> {
    load_proxy_secret_with(secret::env_lookup)
}

/// [`load_proxy_secret`] over an arbitrary lookup, for a test that does not
/// change the environment of its process.
///
/// # Errors
/// As [`load_proxy_secret`].
#[doc(hidden)]
pub fn load_proxy_secret_with(lookup: impl Fn(&str) -> Option<String>) -> Result<(), SecretError> {
    let loaded = secret::resolve(PROXY_SECRET_NAME, lookup)?;
    PROXY_SECRET.get_or_init(|| loaded);
    Ok(())
}

/// Constant-time byte comparison, so a wrong secret can't be recovered by timing.
fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Bind trust in the forwarded `X-Client-Cert-*` headers to the terminating
/// proxy: the request must carry a matching [`PROXY_AUTH_HEADER`]. There is no
/// shared-secret interim — when `MTLS_PROXY_SHARED_SECRET` is unset, binding
/// fails closed, since a caller reaching the listener directly could otherwise
/// forge the cert headers outright.
fn proxy_binding_ok(request: &Request) -> bool {
    let configured = match PROXY_SECRET.get() {
        Some(loaded) => loaded.clone(),
        // A program that did not call `load_proxy_secret` reads it here.
        None => secret::optional(PROXY_SECRET_NAME).unwrap_or_else(|e| {
            tracing::warn!("mTLS: {e}");
            None
        }),
    };
    let Some(secret) = configured else {
        tracing::warn!(
            "mTLS: MTLS_PROXY_SHARED_SECRET is not set — rejecting (set it, or set \
             MTLS_ALLOW_INSECURE=true for local dev/CI)"
        );
        return false;
    };
    request
        .headers()
        .get(PROXY_AUTH_HEADER)
        .and_then(|h| h.to_str().ok())
        .is_some_and(|presented| ct_eq(presented.as_bytes(), secret.as_bytes()))
}

/// Split an RFC 4514 DN string on unescaped commas — a `\,` inside a value
/// (e.g. `CN=Doe\, Jane`) does not start a new RDN.
#[allow(
    clippy::string_slice,
    reason = "each cut is beside a comma, a byte no character of several bytes holds"
)]
fn split_dn(subject_dn: &str) -> impl Iterator<Item = &str> {
    let mut parts = Vec::new();
    let mut start = 0;
    let bytes = subject_dn.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'\\' => i += 1, // skip the escaped character, whatever it is
            b',' => {
                parts.push(&subject_dn[start..i]);
                start = i + 1;
            }
            _ => {}
        }
        i += 1;
    }
    parts.push(&subject_dn[start..]);
    parts.into_iter()
}

/// Extract the value of the `CN=` component from an RFC 4514 subject DN string.
/// Matches both `CN=foo` and `cn=foo` (case-insensitive key).
fn extract_cn(subject_dn: &str) -> Option<&str> {
    for part in split_dn(subject_dn) {
        let part = part.trim();
        if let Some(value) = part
            .strip_prefix("CN=")
            .or_else(|| part.strip_prefix("cn="))
        {
            return Some(value.trim());
        }
    }
    None
}

/// Enforce mTLS for one internal endpoint: reject any request that does not carry
/// a proxy-verified client certificate whose subject `CN` equals `allowed_cn` and
/// whose issuer `CN` is the configured internal CA. Fails **closed** unless
/// `MTLS_ALLOW_INSECURE=true` (local dev / CI only).
pub async fn enforce(request: Request, next: Next, allowed_cn: &str) -> Response {
    let allow_insecure = std::env::var("MTLS_ALLOW_INSECURE")
        .map(|v| v.eq_ignore_ascii_case("true"))
        .unwrap_or(false);
    let enforce = !allow_insecure;

    // Before trusting any forwarded cert header, confirm the request actually
    // came through the terminating proxy (when a binding secret is configured).
    if enforce && !proxy_binding_ok(&request) {
        tracing::warn!("mTLS: rejecting request — missing or invalid proxy binding secret");
        return Problem::new(StatusCode::UNAUTHORIZED, "Unauthorized")
            .with_detail("Request did not arrive through the trusted terminating proxy.")
            .into_response();
    }

    match request.headers().get(CLIENT_CERT_SUBJECT_HEADER) {
        Some(subject) => {
            let subject_str = subject.to_str().unwrap_or("<non-utf8>");
            let cn = extract_cn(subject_str);

            tracing::debug!(
                cert_subject = subject_str,
                cert_cn = cn.unwrap_or("<none>"),
                "mTLS client certificate present"
            );

            if !enforce {
                return next.run(request).await;
            }

            match cn {
                Some(cn) if cn == allowed_cn => {
                    // Subject CN matches. Now verify the issuer to confirm the
                    // certificate was signed by the Odal internal CA.
                    let expected_issuer = required_issuer_cn();
                    let issuer_valid = request
                        .headers()
                        .get(CLIENT_CERT_ISSUER_HEADER)
                        .and_then(|h| h.to_str().ok())
                        .and_then(extract_cn)
                        .map(|issuer_cn| issuer_cn == expected_issuer)
                        .unwrap_or(false);

                    if issuer_valid {
                        next.run(request).await
                    } else {
                        tracing::warn!(
                            expected_issuer_cn = %expected_issuer,
                            "mTLS: rejecting request — missing or invalid certificate issuer"
                        );
                        Problem::new(StatusCode::FORBIDDEN, "Forbidden")
                            .with_detail("Client certificate issuer is not the Odal internal CA.")
                            .into_response()
                    }
                }
                Some(cn) => {
                    tracing::warn!(
                        cert_cn = cn,
                        allowed_cn,
                        "mTLS: rejecting request — CN mismatch"
                    );
                    Problem::new(StatusCode::FORBIDDEN, "Forbidden")
                        .with_detail("Client certificate CN is not authorised.")
                        .into_response()
                }
                None => {
                    tracing::warn!(
                        cert_subject = subject_str,
                        "mTLS: rejecting request — CN not found in subject DN"
                    );
                    Problem::new(StatusCode::FORBIDDEN, "Forbidden")
                        .with_detail("Client certificate subject does not contain a CN.")
                        .into_response()
                }
            }
        }
        None if enforce => {
            tracing::warn!("mTLS: rejecting request — client certificate required");
            Problem::new(StatusCode::UNAUTHORIZED, "Unauthorized")
                .with_detail("A valid client certificate is required.")
                .into_response()
        }
        None => next.run(request).await,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_cn_from_full_dn() {
        assert_eq!(
            extract_cn("CN=odal-vault, O=Odal, C=EU"),
            Some("odal-vault")
        );
    }

    #[test]
    fn extracts_cn_case_insensitive() {
        assert_eq!(extract_cn("cn=odal-resolver,O=Odal"), Some("odal-resolver"));
    }

    #[test]
    fn returns_none_when_no_cn() {
        assert_eq!(extract_cn("O=Odal, C=EU"), None);
    }

    #[test]
    fn extracts_cn_with_escaped_comma_in_a_later_component() {
        // The trailing O= value has an escaped comma; it must not be mistaken
        // for an RDN boundary that shifts what follows.
        assert_eq!(
            extract_cn(r"CN=odal-vault, O=Doe\, Jane, C=EU"),
            Some("odal-vault")
        );
    }

    #[test]
    fn extracts_cn_when_the_cn_value_itself_has_an_escaped_comma() {
        assert_eq!(extract_cn(r"CN=Doe\, Jane, O=Odal"), Some(r"Doe\, Jane"));
    }

    /// Which component comes first is the proxy's choice.
    #[test]
    fn extracts_cn_wherever_it_stands() {
        assert_eq!(extract_cn("C=EU,O=Odal,CN=odal-vault"), Some("odal-vault"));
        assert_eq!(
            extract_cn(r"O=Doe\, CN=odal-vault\, Inc, CN=other"),
            Some("other"),
            "a name inside another value is not the CN"
        );
    }

    #[test]
    fn ct_eq_matches_only_identical() {
        assert!(ct_eq(b"secret", b"secret"));
        assert!(!ct_eq(b"secret", b"secreu"));
        assert!(!ct_eq(b"secret", b"secre"));
    }
}

/// HTTP-level integration tests for [`enforce`] — spin up a minimal Axum router
/// and drive it through `tower::ServiceExt::oneshot`.
#[cfg(test)]
mod http_tests {
    use axum::{Router, body::Body, http::Request, middleware, routing::get};
    use serial_test::serial;
    use tower::ServiceExt;

    use super::*;

    // env::set_var/remove_var are unsafe in edition 2024 (process-global, not
    // thread-safe). Sound here: every test is #[serial], so no two run concurrently.

    const ALLOWED_CN: &str = "odal-vault";

    async fn ok_handler() -> StatusCode {
        StatusCode::OK
    }

    /// Configure a proxy secret, new at each call, and return it.
    fn set_proxy_secret() -> String {
        let secret = uuid::Uuid::now_v7().simple().to_string();
        unsafe { std::env::set_var("MTLS_PROXY_SHARED_SECRET", &secret) };
        secret
    }

    fn build_test_router() -> Router {
        Router::new().route(
            "/test",
            get(ok_handler).route_layer(middleware::from_fn(|req, next| async move {
                enforce(req, next, ALLOWED_CN).await
            })),
        )
    }

    /// No cert header → 401 (enforcement is on by default via MTLS_ALLOW_INSECURE absence).
    #[tokio::test]
    #[serial]
    async fn missing_cert_returns_401_when_enforced() {
        let response = build_test_router()
            .oneshot(Request::builder().uri("/test").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    }

    /// No `MTLS_PROXY_SHARED_SECRET` configured → fails closed (no shared-secret
    /// interim), even with an otherwise-valid cert header.
    #[tokio::test]
    #[serial]
    async fn missing_proxy_secret_returns_401_when_enforced() {
        let response = build_test_router()
            .oneshot(
                Request::builder()
                    .uri("/test")
                    .header(CLIENT_CERT_SUBJECT_HEADER, "CN=odal-vault, O=Odal")
                    .header(CLIENT_CERT_ISSUER_HEADER, "CN=Odal Internal CA, O=Odal")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    }

    /// Proxy secret configured, but the request carries no `X-Proxy-Auth` — even
    /// with otherwise-valid cert headers it is rejected (didn't come via proxy).
    #[tokio::test]
    #[serial]
    async fn proxy_secret_configured_rejects_unbound_request() {
        set_proxy_secret();
        let response = build_test_router()
            .oneshot(
                Request::builder()
                    .uri("/test")
                    .header(CLIENT_CERT_SUBJECT_HEADER, "CN=odal-vault, O=Odal")
                    .header(CLIENT_CERT_ISSUER_HEADER, "CN=Odal Internal CA, O=Odal")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        unsafe { std::env::remove_var("MTLS_PROXY_SHARED_SECRET") };
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    }

    /// A secret set to nothing is no secret: an empty `X-Proxy-Auth` would match it.
    #[tokio::test]
    #[serial]
    async fn an_empty_proxy_secret_returns_401_even_when_the_header_is_empty_too() {
        unsafe { std::env::set_var("MTLS_PROXY_SHARED_SECRET", "") };
        let response = build_test_router()
            .oneshot(
                Request::builder()
                    .uri("/test")
                    .header(PROXY_AUTH_HEADER, "")
                    .header(CLIENT_CERT_SUBJECT_HEADER, "CN=odal-vault, O=Odal")
                    .header(CLIENT_CERT_ISSUER_HEADER, "CN=Odal Internal CA, O=Odal")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        unsafe { std::env::remove_var("MTLS_PROXY_SHARED_SECRET") };
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    }

    /// The proxy vouches for the request, and no certificate came with it: refused.
    #[tokio::test]
    #[serial]
    async fn a_request_through_the_proxy_without_a_certificate_returns_401() {
        let secret = set_proxy_secret();
        let response = build_test_router()
            .oneshot(
                Request::builder()
                    .uri("/test")
                    .header(PROXY_AUTH_HEADER, &secret)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        unsafe { std::env::remove_var("MTLS_PROXY_SHARED_SECRET") };
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    }

    /// Proxy secret configured and the matching `X-Proxy-Auth` present, correct
    /// CN and issuer → 200.
    #[tokio::test]
    #[serial]
    async fn valid_request_passes_when_enforced() {
        let secret = set_proxy_secret();
        let response = build_test_router()
            .oneshot(
                Request::builder()
                    .uri("/test")
                    .header(PROXY_AUTH_HEADER, &secret)
                    .header(CLIENT_CERT_SUBJECT_HEADER, "CN=odal-vault, O=Odal")
                    .header(CLIENT_CERT_ISSUER_HEADER, "CN=Odal Internal CA, O=Odal")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        unsafe { std::env::remove_var("MTLS_PROXY_SHARED_SECRET") };
        assert_eq!(response.status(), StatusCode::OK);
    }

    /// Wrong CN, bound request → 403.
    #[tokio::test]
    #[serial]
    async fn wrong_cn_returns_403_when_enforced() {
        let secret = set_proxy_secret();
        let response = build_test_router()
            .oneshot(
                Request::builder()
                    .uri("/test")
                    .header(PROXY_AUTH_HEADER, &secret)
                    .header(CLIENT_CERT_SUBJECT_HEADER, "CN=evil-service, O=Attacker")
                    .header(CLIENT_CERT_ISSUER_HEADER, "CN=Odal Internal CA, O=Odal")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        unsafe { std::env::remove_var("MTLS_PROXY_SHARED_SECRET") };
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
    }

    /// Correct CN but unrecognised issuer, bound request → 403.
    #[tokio::test]
    #[serial]
    async fn wrong_issuer_returns_403_when_enforced() {
        let secret = set_proxy_secret();
        let response = build_test_router()
            .oneshot(
                Request::builder()
                    .uri("/test")
                    .header(PROXY_AUTH_HEADER, &secret)
                    .header(CLIENT_CERT_SUBJECT_HEADER, "CN=odal-vault, O=Odal")
                    .header(CLIENT_CERT_ISSUER_HEADER, "CN=Unknown CA, O=Evil")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        unsafe { std::env::remove_var("MTLS_PROXY_SHARED_SECRET") };
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
    }

    /// `MTLS_ALLOW_INSECURE=true` bypasses every check, including the missing
    /// proxy secret — local dev / CI escape hatch.
    #[tokio::test]
    #[serial]
    async fn allow_insecure_bypasses_enforcement() {
        unsafe { std::env::set_var("MTLS_ALLOW_INSECURE", "true") };
        let response = build_test_router()
            .oneshot(Request::builder().uri("/test").body(Body::empty()).unwrap())
            .await
            .unwrap();
        unsafe { std::env::remove_var("MTLS_ALLOW_INSECURE") };
        assert_eq!(response.status(), StatusCode::OK);
    }
}
