//! A node checks a component passport by fetching the address its parent cites
//! and comparing the public proof it finds there with the pinned hash. That
//! address is usually a resolver's, in front of another operator's node, so the
//! two have to agree on which representation carries the proof.

use axum::{Router, routing::get};
use base64::Engine;
use dpp_domain::passport::PassportRef;
use dpp_resolver::{infra::cache::Cache, router, state::AppState};
use dpp_vault::domain::verify::{
    COMPONENT_MEDIA_TYPE, RefUnverifiable, RefVerification, verify_ref,
};
use serde_json::json;
use sha2::{Digest, Sha256};

const ID: &str = "00000000-0000-4000-8000-0000000000c1";

async fn serve(app: Router) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move { axum::serve(listener, app).await.expect("serve") });
    format!("http://{addr}")
}

/// A resolver in front of a vault that serves one published passport, and the
/// reference a parent holds to it.
async fn published_component() -> PassportRef {
    let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD;
    let mut passport = json!({"id": ID, "productName": "Cell"});
    // Signature verification is off, so the last segment is never checked. It is
    // the token as a whole that the reference pins.
    let proof = format!(
        "{}.{}.{}",
        b64.encode(r#"{"alg":"EdDSA"}"#),
        b64.encode(passport.to_string()),
        b64.encode("signature"),
    );
    passport["publicJwsSignature"] = json!(proof);

    let vault = serve(Router::new().route(
        "/public/dpp/{id}",
        get(move || std::future::ready(axum::Json(passport.clone()))),
    ))
    .await;
    let resolver = serve(router::build(AppState {
        vault_base_url: vault,
        operator_did_url: String::new(),
        resolver_base_url: "https://id.example".into(),
        cache: Cache::new_noop(),
        http: reqwest::Client::new(),
        scan_counter: None,
    }))
    .await;

    PassportRef {
        uri: format!("{resolver}/dpp/{ID}"),
        public_jws_hash: hex::encode(Sha256::digest(proof.as_bytes())),
    }
}

/// A plain `GET` in place of the node's guarded one, which refuses a loopback
/// address. What it asks for is the node's own constant.
async fn fetch(url: String, media_type: Option<&str>) -> Result<serde_json::Value, ()> {
    let mut request = reqwest::Client::new().get(url);
    if let Some(media_type) = media_type {
        request = request.header("accept", media_type);
    }
    let response = request.send().await.map_err(|_| ())?;
    response.json().await.map_err(|_| ())
}

#[tokio::test]
async fn a_component_behind_a_resolver_verifies() {
    let component = published_component().await;

    let checked = verify_ref(&component, |url| fetch(url, Some(COMPONENT_MEDIA_TYPE))).await;
    assert_eq!(checked, RefVerification::Verified);

    // Why the type is named: what a resolver answers by default is the signed
    // payload alone, and there is no proof in it to compare.
    let checked = verify_ref(&component, |url| fetch(url, None)).await;
    assert_eq!(
        checked,
        RefVerification::Unverifiable(RefUnverifiable::NotPublished)
    );
}
