//! The proxy's shared secret, read from a file when a program starts.
//!
//! One test in a file of its own, so in a process of its own: the secret is
//! loaded once per process.

use axum::{Router, body::Body, http::Request, middleware, routing::get};
use dpp_common::mtls;
use tower::ServiceExt as _;

#[tokio::test]
async fn the_secret_loaded_at_start_is_the_one_every_request_is_held_to() {
    let dir = tempfile::tempdir().expect("a directory");
    let file = dir.path().join("proxy_secret");
    let secret = dir.path().display().to_string();
    std::fs::write(&file, format!("{secret}\n")).expect("write the secret file");
    let path = file.to_str().expect("a UTF-8 path");

    mtls::load_proxy_secret_with(|name| {
        (name == "MTLS_PROXY_SHARED_SECRET_FILE").then(|| path.to_owned())
    })
    .expect("the file can be read");
    // The store takes the file away; a request must not depend on it.
    std::fs::remove_file(&file).expect("remove the file");

    let app = Router::new().route(
        "/internal",
        get(|| async { "ok" }).route_layer(middleware::from_fn(|request, next| {
            mtls::enforce(request, next, "peer")
        })),
    );
    let request = |proxy_secret: &str| {
        Request::builder()
            .uri("/internal")
            .header(mtls::PROXY_AUTH_HEADER, proxy_secret)
            .header(mtls::CLIENT_CERT_SUBJECT_HEADER, "CN=peer")
            .header(mtls::CLIENT_CERT_ISSUER_HEADER, "CN=Odal Internal CA")
            .body(Body::empty())
            .expect("a request")
    };
    let passed = app.clone().oneshot(request(&secret)).await.expect("answer");
    assert_eq!(passed.status(), 200);
    let other = format!("{secret}-other");
    let refused = app.oneshot(request(&other)).await.expect("answer");
    assert_eq!(refused.status(), 401);
}
