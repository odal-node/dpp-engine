//! Fail-closed JWS verification integration tests, driven through the fully
//! assembled router (mock vault + mock did:web server), not just the
//! `resolve_json` handler in isolation.

use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};

use axum::{
    Router,
    body::Body,
    http::{Request, StatusCode},
    routing::get,
};
use serde_json::json;
use tower::ServiceExt;

use crate::{infra::cache::Cache, router, state::AppState};

/// State with signature verification disabled (empty operator DID) — for
/// tests that exercise routing/content-negotiation, not verification.
fn test_state(vault_base_url: String) -> AppState {
    test_state_did(vault_base_url, String::new())
}

fn test_state_did(vault_base_url: String, operator_did_url: String) -> AppState {
    AppState {
        vault_base_url,
        operator_did_url,
        resolver_base_url: "https://id.odal-node.io".into(),
        cache: Cache::new_noop(),
        http: reqwest::Client::new(),
        scan_counter: None,
    }
}

/// Sign `payload` with a fresh Ed25519 key (compact JWS, dpp-identity format)
/// and return `(jws, did_document_json)` serving the matching public key.
fn sign_jws(payload: &serde_json::Value) -> (String, serde_json::Value) {
    sign_jws_bytes(&serde_json::to_vec(payload).unwrap())
}

/// [`sign_jws`] over a payload written by hand, for a test that is about its
/// bytes and not only its meaning.
fn sign_jws_bytes(payload: &[u8]) -> (String, serde_json::Value) {
    use base64::Engine;
    use ed25519_dalek::{Signer, SigningKey};
    let signing_key = SigningKey::generate(&mut rand::rand_core::UnwrapErr(rand::rngs::SysRng));
    let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD;
    let pub_key_b64 = b64.encode(signing_key.verifying_key().as_bytes());
    let header_b64 = b64.encode(r#"{"alg":"EdDSA","kid":"did:web:test.resolver.example#key-1"}"#);
    let payload_b64 = b64.encode(payload);
    let signing_input = format!("{header_b64}.{payload_b64}");
    let sig_b64 = b64.encode(signing_key.sign(signing_input.as_bytes()).to_bytes());
    let jws = format!("{signing_input}.{sig_b64}");
    let did_doc = json!({
        "@context": ["https://www.w3.org/ns/did/v1"],
        "id": "did:web:test.resolver.example",
        "verificationMethod": [{
            "id": "did:web:test.resolver.example#key-1",
            "type": "JsonWebKey2020",
            "controller": "did:web:test.resolver.example",
            "publicKeyJwk": { "kty": "OKP", "crv": "Ed25519", "x": pub_key_b64 }
        }],
        "assertionMethod": ["did:web:test.resolver.example#key-1"]
    });
    (jws, did_doc)
}

/// Serve a DID document at `/.well-known/did.json` and return its full URL.
async fn serve_did(did_doc: serde_json::Value) -> String {
    let router = Router::new().route(
        "/.well-known/did.json",
        get(move || {
            let d = did_doc.clone();
            async move { axum::Json(d) }
        }),
    );
    let port = start_mock_vault(router).await;
    format!("http://127.0.0.1:{port}/.well-known/did.json")
}

/// Serve a fixed passport JSON from a mock vault and return its base URL.
async fn serve_vault(passport: serde_json::Value) -> String {
    let router = Router::new().route(
        "/public/dpp/{id}",
        get(move || {
            let p = passport.clone();
            async move { axum::Json(p) }
        }),
    );
    let port = start_mock_vault(router).await;
    format!("http://127.0.0.1:{port}")
}

/// Spawn a minimal mock vault Axum server on a random port.
/// Returns the bound port; the server runs until the test runtime shuts down.
async fn start_mock_vault(mock_router: Router) -> u16 {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind mock vault");
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        axum::serve(listener, mock_router)
            .await
            .expect("mock vault serve");
    });
    port
}

#[tokio::test]
async fn returns_404_for_nonexistent_passport() {
    let vault = Router::new().route("/public/dpp/{id}", get(|| async { StatusCode::NOT_FOUND }));
    let port = start_mock_vault(vault).await;
    let app = router::build(test_state(format!("http://127.0.0.1:{port}")));

    let req = Request::builder()
        .uri("/dpp/00000000-0000-4000-8000-000000000001")
        .header("accept", "application/json")
        .body(Body::empty())
        .unwrap();

    let resp = app.oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);
}
#[tokio::test]
async fn returns_410_for_suspended_passport() {
    let vault = Router::new().route("/public/dpp/{id}", get(|| async { StatusCode::GONE }));
    let port = start_mock_vault(vault).await;
    let app = router::build(test_state(format!("http://127.0.0.1:{port}")));

    let req = Request::builder()
        .uri("/dpp/00000000-0000-4000-8000-000000000002")
        .header("accept", "application/json")
        .body(Body::empty())
        .unwrap();

    let resp = app.oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::GONE);

    // The body has to agree with the status line. It was hardcoded to a 404
    // "Not Found" problem whatever the status, so a withdrawn passport arrived
    // as `410 Gone` carrying a body claiming it had never existed — inverting
    // the one distinction 410 exists to draw. Asserting only the status line is
    // what let that stand.
    let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let problem: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(
        problem["status"], 410,
        "body status must mirror the line: {problem}"
    );
    assert_eq!(problem["title"], "Gone", "{problem}");
    assert!(
        problem["detail"]
            .as_str()
            .is_some_and(|d| d.contains("withdrawn")),
        "detail must say withdrawn, not not-found: {problem}"
    );
}

/// The control: a genuinely absent passport must still read as 404 throughout.
#[tokio::test]
async fn a_missing_passport_still_reads_as_not_found_in_body_and_line() {
    let vault = Router::new().route("/public/dpp/{id}", get(|| async { StatusCode::NOT_FOUND }));
    let port = start_mock_vault(vault).await;
    let app = router::build(test_state(format!("http://127.0.0.1:{port}")));

    let req = Request::builder()
        .uri("/dpp/00000000-0000-4000-8000-000000000002")
        .header("accept", "application/json")
        .body(Body::empty())
        .unwrap();

    let resp = app.oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);

    let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let problem: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(problem["status"], 404, "{problem}");
    assert_eq!(problem["title"], "Not Found", "{problem}");
}

#[tokio::test]
async fn returns_html_for_text_html_accept() {
    let vault = Router::new().route(
        "/public/dpp/{id}",
        get(|| async {
            axum::Json(json!({
                "id": "00000000-0000-4000-8000-000000000003",
                "productName": "Test Widget",
                "status": "active",
                "manufacturer": { "name": "Acme Corp" },
                "productCategory": "electronics"
            }))
        }),
    );
    let port = start_mock_vault(vault).await;
    let app = router::build(test_state(format!("http://127.0.0.1:{port}")));

    let req = Request::builder()
        .uri("/dpp/00000000-0000-4000-8000-000000000003")
        .header("accept", "text/html")
        .body(Body::empty())
        .unwrap();

    let resp = app.oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let ct = resp
        .headers()
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    assert!(ct.contains("text/html"), "expected text/html, got: {ct}");
}

#[tokio::test]
async fn returns_json_for_application_json_accept() {
    let vault = Router::new().route(
        "/public/dpp/{id}",
        get(|| async {
            axum::Json(json!({
                "id": "00000000-0000-4000-8000-000000000003",
                "productName": "Test Widget",
                "status": "active",
                "manufacturer": { "name": "Acme Corp" }
            }))
        }),
    );
    let port = start_mock_vault(vault).await;
    let app = router::build(test_state(format!("http://127.0.0.1:{port}")));

    let req = Request::builder()
        .uri("/dpp/00000000-0000-4000-8000-000000000003")
        .header("accept", "application/json")
        .body(Body::empty())
        .unwrap();

    let resp = app.oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let ct = resp
        .headers()
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    assert_eq!(ct, "application/json");
}

async fn resolve_json_status(vault_url: String, did_url: String, id: &str) -> StatusCode {
    let app = router::build(test_state_did(vault_url, did_url));
    let req = Request::builder()
        .uri(format!("/dpp/{id}"))
        .header("accept", "application/json")
        .body(Body::empty())
        .unwrap();
    app.oneshot(req).await.unwrap().status()
}

/// A clean, correctly-signed passport whose served content matches the
/// signed payload must resolve `200 OK`.
#[tokio::test]
async fn valid_signature_and_matching_content_returns_ok() {
    let signed = json!({"id": "00000000-0000-4000-8000-000000000004", "productName": "Widget", "manufacturer": {"name": "Acme"}});
    let (jws, did_doc) = sign_jws(&signed);
    let did_url = serve_did(did_doc).await;
    let mut served = signed.clone();
    served["status"] = json!("active");
    served["publicJwsSignature"] = json!(jws);
    let vault = serve_vault(served).await;
    assert_eq!(
        resolve_json_status(vault, did_url, "00000000-0000-4000-8000-000000000004").await,
        StatusCode::OK
    );
}

/// A valid proof whose signed `id` does not match the served/requested
/// passport (a replay of another passport's signature) must return
/// `409 Conflict`. Under render-from-payload this id binding is the threat
/// model — tampering the *served* fields is moot, as the resolver renders
/// from the signed payload, never the served JSON.
#[tokio::test]
async fn proof_for_a_different_id_returns_conflict() {
    // The signature is over a payload with id "00000000-0000-4000-8000-000000000005"…
    let signed = json!({"id": "00000000-0000-4000-8000-000000000005", "productName": "Widget", "manufacturer": {"name": "Acme"}});
    let (jws, did_doc) = sign_jws(&signed);
    let did_url = serve_did(did_doc).await;
    // …but it is served (with a valid signature) under id "00000000-0000-4000-8000-000000000006".
    let served = json!({
        "id": "00000000-0000-4000-8000-000000000006",
        "productName": "Widget",
        "manufacturer": {"name": "Acme"},
        "status": "active",
        "publicJwsSignature": jws
    });
    let vault = serve_vault(served).await;
    assert_eq!(
        resolve_json_status(vault, did_url, "00000000-0000-4000-8000-000000000006").await,
        StatusCode::CONFLICT
    );
}

/// A tampered signature must return `409 Conflict`.
#[tokio::test]
async fn tampered_jws_returns_conflict() {
    let signed = json!({"id": "00000000-0000-4000-8000-000000000007", "productName": "Widget"});
    let (jws, did_doc) = sign_jws(&signed);
    let tampered = {
        let mut j = jws.clone();
        let c = j.pop().unwrap();
        j.push(if c == 'A' { 'B' } else { 'A' });
        j
    };
    let did_url = serve_did(did_doc).await;
    let served = json!({"id": "00000000-0000-4000-8000-000000000007", "productName": "Widget", "status": "active", "publicJwsSignature": tampered});
    let vault = serve_vault(served).await;
    assert_eq!(
        resolve_json_status(vault, did_url, "00000000-0000-4000-8000-000000000007").await,
        StatusCode::CONFLICT
    );
}

/// A proof whose `kid` names no method in the operator's document, which is
/// every proof signed before keys were named by thumbprint, is unverifiable for
/// good and not for now: `409`, not the `503` that means "try again".
#[tokio::test]
async fn a_proof_naming_no_key_in_the_document_returns_conflict() {
    let signed = json!({"id": "00000000-0000-4000-8000-00000000000a", "productName": "Widget"});
    let (jws, mut did_doc) = sign_jws(&signed);
    // The document is reachable and publishes a key, but not under the name the
    // proof carries.
    did_doc["verificationMethod"][0]["id"] = json!("did:web:test.resolver.example#key-2");
    did_doc["assertionMethod"] = json!(["did:web:test.resolver.example#key-2"]);
    let did_url = serve_did(did_doc).await;
    let served = json!({"id": "00000000-0000-4000-8000-00000000000a", "productName": "Widget", "status": "active", "publicJwsSignature": jws});
    let vault = serve_vault(served).await;
    assert_eq!(
        resolve_json_status(vault, did_url, "00000000-0000-4000-8000-00000000000a").await,
        StatusCode::CONFLICT
    );
}

/// A published passport with no signature must fail closed (`409`), not
/// render as valid.
/// A DID endpoint whose document can be changed while it is served, and the number
/// of times it was asked.
async fn serve_changing_did(
    doc: serde_json::Value,
) -> (
    String,
    Arc<std::sync::Mutex<serde_json::Value>>,
    Arc<AtomicUsize>,
) {
    let served = Arc::new(std::sync::Mutex::new(doc));
    let asked = Arc::new(AtomicUsize::new(0));
    let (current, count) = (served.clone(), asked.clone());
    let router = Router::new().route(
        "/.well-known/did.json",
        get(move || {
            count.fetch_add(1, Ordering::SeqCst);
            let doc = current.lock().unwrap().clone();
            async move { axum::Json(doc) }
        }),
    );
    let port = start_mock_vault(router).await;
    (
        format!("http://127.0.0.1:{port}/.well-known/did.json"),
        served,
        asked,
    )
}

/// `jws` and its document with the key renamed, so that two keys can share one
/// document. The signature covers the header, so it is made again.
fn sign_as_key(name: &str, payload: &serde_json::Value) -> (String, serde_json::Value) {
    use base64::Engine;
    use ed25519_dalek::{Signer, SigningKey};
    let key = SigningKey::generate(&mut rand::rand_core::UnwrapErr(rand::rngs::SysRng));
    let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD;
    let id = format!("did:web:test.resolver.example#{name}");
    let header = b64.encode(json!({ "alg": "EdDSA", "kid": id }).to_string());
    let input = format!(
        "{header}.{}",
        b64.encode(serde_json::to_vec(payload).unwrap())
    );
    let signature = b64.encode(key.sign(input.as_bytes()).to_bytes());
    let method = json!({
        "id": id,
        "type": "JsonWebKey2020",
        "controller": "did:web:test.resolver.example",
        "publicKeyJwk": { "kty": "OKP", "crv": "Ed25519",
            "x": b64.encode(key.verifying_key().as_bytes()) }
    });
    (format!("{input}.{signature}"), method)
}

fn did_doc_listing(methods: &[&serde_json::Value]) -> serde_json::Value {
    let ids: Vec<&serde_json::Value> = methods.iter().map(|m| &m["id"]).collect();
    json!({
        "id": "did:web:test.resolver.example",
        "verificationMethod": methods,
        "assertionMethod": ids,
    })
}

/// The operator rotates its key and publishes with the new one while this resolver
/// still holds the document from before. The passport is sound, and calling it
/// tampered would send its reader away from it.
#[tokio::test]
async fn a_passport_signed_with_a_key_rotated_in_since_the_document_was_cached_is_served() {
    let (before, after) = (json!({ "id": "a" }), json!({ "id": "b" }));
    let (old_jws, old_key) = sign_as_key("old", &before);
    let (new_jws, new_key) = sign_as_key("new", &after);
    let (url, served, asked) = serve_changing_did(did_doc_listing(&[&old_key])).await;
    let http = reqwest::Client::new();
    let read = |id: &str, jws: &str| json!({ "id": id, "publicJwsSignature": jws });

    let first = crate::infra::did::verify_passport_jws(&http, &url, &read("a", &old_jws)).await;
    assert_eq!(first, Ok(before));

    *served.lock().unwrap() = did_doc_listing(&[&new_key, &old_key]);
    let second = crate::infra::did::verify_passport_jws(&http, &url, &read("b", &new_jws)).await;
    assert_eq!(second, Ok(after));
    assert_eq!(
        asked.load(Ordering::SeqCst),
        2,
        "one fetch more, and no other"
    );
}

/// A key no document lists is refused, and reading such proofs again and again
/// costs one fetch in the interval, not one each.
#[tokio::test]
async fn proofs_naming_a_key_that_no_document_lists_do_not_cost_a_fetch_each() {
    let payload = json!({ "id": "a" });
    let (jws, _) = sign_as_key("never-listed", &payload);
    let (_, listed) = sign_as_key("listed", &payload);
    let (url, _served, asked) = serve_changing_did(did_doc_listing(&[&listed])).await;
    let http = reqwest::Client::new();
    let passport = json!({ "id": "a", "publicJwsSignature": jws });

    for _ in 0..10 {
        let answer = crate::infra::did::verify_passport_jws(&http, &url, &passport).await;
        assert_eq!(answer, Err(StatusCode::CONFLICT));
    }
    assert_eq!(
        asked.load(Ordering::SeqCst),
        2,
        "the document, and once more for the key it does not list"
    );
}

/// The operator's document cannot be had while a proof names a key the cached one
/// does not list. That is a reason to try later and no finding about the proof, and
/// asking again for every such proof would load an endpoint that is already down.
#[tokio::test]
async fn a_failed_refetch_reads_as_unavailable_and_is_not_repeated_at_once() {
    let payload = json!({ "id": "a" });
    let (jws, _) = sign_as_key("new", &payload);
    let (_, old_key) = sign_as_key("old", &payload);
    let document = did_doc_listing(&[&old_key]);
    let asked = Arc::new(AtomicUsize::new(0));
    let count = asked.clone();
    let router = Router::new().route(
        "/.well-known/did.json",
        get(move || {
            let first = count.fetch_add(1, Ordering::SeqCst) == 0;
            let doc = document.clone();
            async move {
                if first {
                    Ok(axum::Json(doc))
                } else {
                    Err(StatusCode::BAD_GATEWAY)
                }
            }
        }),
    );
    let port = start_mock_vault(router).await;
    let url = format!("http://127.0.0.1:{port}/.well-known/did.json");
    let http = reqwest::Client::new();
    let passport = json!({ "id": "a", "publicJwsSignature": jws });

    for _ in 0..10 {
        let answer = crate::infra::did::verify_passport_jws(&http, &url, &passport).await;
        assert_eq!(answer, Err(StatusCode::SERVICE_UNAVAILABLE));
    }
    assert_eq!(asked.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn missing_signature_returns_conflict() {
    let (_jws, did_doc) = sign_jws(&json!({"id": "x"}));
    let did_url = serve_did(did_doc).await;
    let served = json!({"id": "00000000-0000-4000-8000-000000000008", "productName": "Widget", "status": "active"});
    let vault = serve_vault(served).await;
    assert_eq!(
        resolve_json_status(vault, did_url, "00000000-0000-4000-8000-000000000008").await,
        StatusCode::CONFLICT
    );
}

/// A verification failure is a **problem document**, and must say so.
///
/// The JSON-LD door serves `application/ld+json` on success, and this path
/// carried that label over onto its error body — so a client that switches on
/// the content type was handed a problem document to parse as passport data.
/// The sibling doors (`resolve_aas`, the GS1 routes) and `fetch_problem` in
/// this same file all labelled the identical shape correctly; this was the one
/// that did not.
#[tokio::test]
async fn a_verification_failure_is_labelled_as_a_problem_document() {
    let (_jws, did_doc) = sign_jws(&json!({"id": "x"}));
    let did_url = serve_did(did_doc).await;
    let served = json!({"id": "00000000-0000-4000-8000-000000000018", "productName": "Widget", "status": "active"});
    let vault = serve_vault(served).await;

    let app = router::build(test_state_did(vault, did_url));
    let req = Request::builder()
        .uri("/dpp/00000000-0000-4000-8000-000000000018")
        .header("accept", "application/json")
        .body(Body::empty())
        .unwrap();
    let resp = app.oneshot(req).await.unwrap();

    assert_eq!(
        resp.status(),
        StatusCode::CONFLICT,
        "an unsigned published passport must fail closed"
    );
    let ct = resp
        .headers()
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default()
        .to_owned();
    assert!(
        ct.contains("application/problem+json"),
        "a problem body must be labelled as one, got: {ct}"
    );
}

/// When the operator DID is unreachable, verification fails closed with
/// `503` — never serves unverified data as `200`.
#[tokio::test]
async fn unreachable_did_returns_service_unavailable() {
    let signed = json!({"id": "00000000-0000-4000-8000-000000000009", "productName": "Widget"});
    let (jws, _did) = sign_jws(&signed);
    let served = json!({"id": "00000000-0000-4000-8000-000000000009", "productName": "Widget", "status": "active", "publicJwsSignature": jws});
    let vault = serve_vault(served).await;
    // Point the operator DID at a closed port.
    let did_url = "http://127.0.0.1:1/.well-known/did.json".to_owned();
    assert_eq!(
        resolve_json_status(vault, did_url, "00000000-0000-4000-8000-000000000009").await,
        StatusCode::SERVICE_UNAVAILABLE
    );
}

/// Regression (red-team ATK-3): the public resolver serves the Public tier
/// only. A consumer-supplied `X-Access-Tier` header must NOT unlock
/// professional/confidential fields.
///
/// The vault here serves fields outside the public view, which a vault never
/// signs. The resolver refuses such a view whatever the header says.
#[tokio::test]
async fn access_tier_header_cannot_unlock_restricted_fields() {
    let passport = json!({
        "id": "00000000-0000-4000-8000-00000000000a",
        "productName": "Tee",
        "status": "active",
        "manufacturer": { "name": "Acme" },
        "productGroupData": {
            "productGroup": "textile",
            "fibreComposition": [{ "fibre": "cotton", "pct": 100.0 }],
            "svhcSubstances": [{ "casNumber": "117-81-7", "substanceName": "DEHP", "concentrationPct": 0.05 }],
            "disassemblyInstructions": "SECRET REPAIR PROCESS"
        }
    });
    let vault = serve_vault(passport).await;
    // operator_did_url empty → signature verification disabled; this test
    // isolates tier filtering.
    let app = router::build(test_state(vault));

    for tier in ["public", "professional", "confidential"] {
        let req = Request::builder()
            .uri("/dpp/00000000-0000-4000-8000-00000000000a")
            .header("accept", "application/ld+json")
            .header("x-access-tier", tier)
            .body(Body::empty())
            .unwrap();
        let resp = app.clone().oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_GATEWAY, "tier '{tier}'");
        let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        let s = String::from_utf8(body.to_vec()).unwrap();
        assert!(
            !s.contains("svhcSubstances") && !s.contains("disassemblyInstructions"),
            "tier header '{tier}' must not unlock restricted fields, got: {s}"
        );
    }
}

// ─── one signed payload, three data representations ───────────────────────────

/// The passport the tests below read, and an app that serves it signed.
const SIGNED_ID: &str = "00000000-0000-4000-8000-0000000000b1";

/// A resolver in front of a vault whose passport was signed over exactly
/// `payload`. The bytes are written by hand where a test is about them.
async fn app_serving_signed(payload: &str) -> Router {
    let (jws, did_doc) = sign_jws_bytes(payload.as_bytes());
    let mut served: serde_json::Value = serde_json::from_str(payload).unwrap();
    served["publicJwsSignature"] = json!(jws);
    let did_url = serve_did(did_doc).await;
    router::build(test_state_did(serve_vault(served).await, did_url))
}

/// The status, content type, `Vary` and body one `Accept` header gets.
async fn read_as(app: &Router, id: &str, accept: &str) -> (StatusCode, String, String, String) {
    let mut req = Request::builder().uri(format!("/dpp/{id}"));
    if !accept.is_empty() {
        req = req.header("accept", accept);
    }
    let resp = app
        .clone()
        .oneshot(req.body(Body::empty()).unwrap())
        .await
        .unwrap();
    let header = |name: &str| {
        resp.headers()
            .get(name)
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default()
            .to_owned()
    };
    let (status, content_type, vary) = (resp.status(), header("content-type"), header("vary"));
    let body = axum::body::to_bytes(resp.into_body(), 1 << 20)
        .await
        .unwrap();
    (
        status,
        content_type,
        vary,
        String::from_utf8(body.to_vec()).expect("utf-8"),
    )
}

/// The plain JSON answer is what was signed, byte for byte.
///
/// The payload is written the way no serialiser here writes one, with its
/// members out of order and spaces between them, so an answer that was parsed and
/// written again cannot pass.
#[tokio::test]
async fn the_plain_json_answer_is_the_signed_payload_byte_for_byte() {
    use base64::Engine;
    let payload =
        format!(r#"{{ "status" : "active", "productName": "Widget",  "id":"{SIGNED_ID}" }}"#);
    let app = app_serving_signed(&payload).await;

    let (status, content_type, _, json) = read_as(&app, SIGNED_ID, "application/json").await;
    assert_eq!(
        (status, content_type.as_str()),
        (StatusCode::OK, "application/json")
    );
    assert_eq!(json, payload);

    let (status, content_type, _, proof) = read_as(&app, SIGNED_ID, "application/jose").await;
    assert_eq!(
        (status, content_type.as_str()),
        (StatusCode::OK, "application/jose")
    );
    let signed = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(proof.split('.').nth(1).expect("a compact JWS"))
        .expect("base64url");
    assert_eq!(signed, json.as_bytes());
}

/// JSON-LD is the same payload with the context and the proof added, so a client
/// that reads both from one document still can.
#[tokio::test]
async fn the_json_ld_answer_adds_the_context_and_the_proof_and_nothing_else() {
    let payload = json!({"id": SIGNED_ID, "productName": "Widget", "status": "active"});
    let app = app_serving_signed(&payload.to_string()).await;

    let (_, _, _, proof) = read_as(&app, SIGNED_ID, "application/jose").await;
    let (status, content_type, _, body) = read_as(&app, SIGNED_ID, "application/ld+json").await;
    assert_eq!(
        (status, content_type.as_str()),
        (StatusCode::OK, "application/ld+json")
    );

    let mut doc: serde_json::Value = serde_json::from_str(&body).unwrap();
    let doc = doc.as_object_mut().unwrap();
    assert_eq!(doc.remove("publicJwsSignature"), Some(json!(proof)));
    assert_eq!(doc.remove("@context"), Some(dpp_vc::context_value()));
    assert_eq!(serde_json::Value::Object(doc.clone()), payload);
}

/// Each header gets the representation it asks for, labelled as itself.
#[tokio::test]
async fn an_accept_header_gets_the_representation_it_prefers() {
    const JSON: &str = "application/json";
    const JSON_LD: &str = "application/ld+json";
    const JOSE: &str = "application/jose";
    let app = app_serving_signed(
        &json!({"id": SIGNED_ID, "productName": "Widget", "status": "active"}).to_string(),
    )
    .await;

    for (accept, expected) in [
        ("", JSON),
        ("*/*", JSON),
        ("application/*", JSON),
        (JSON, JSON),
        (JSON_LD, JSON_LD),
        (JOSE, JOSE),
        // A parameter does not change which type is named.
        (
            r#"application/ld+json;profile="http://www.w3.org/ns/json-ld#context""#,
            JSON_LD,
        ),
        // The higher weight wins, wherever it stands.
        ("application/json;q=0.5, application/ld+json", JSON_LD),
        ("application/ld+json;q=0.5, application/jose;q=0.9", JOSE),
        // At equal weight, the one named first: this is what JSON-LD clients send.
        ("application/ld+json, application/json", JSON_LD),
        ("application/json, application/ld+json", JSON),
        // A name is a preference over a wildcard of the same weight.
        ("*/*, application/ld+json", JSON_LD),
        // A type this route does not have takes no part.
        (
            "application/vc+jwt, application/jwt;q=0.9, application/jose;q=0.8",
            JOSE,
        ),
        // A weight that is not a number counts as none.
        ("application/ld+json;q=nan, application/json", JSON_LD),
        ("application/json, application/ld+json;q=nan", JSON),
        // The weight a type is given by name counts, and not the wildcard's.
        ("application/json;q=0.1, */*", JSON_LD),
        ("*/*;q=0.1, application/jose;q=0.2", JOSE),
        // `q=0` refuses a type, and a wildcard beside it does not bring it back.
        ("application/json;q=0, */*", JSON_LD),
        ("application/json;q=0, application/ld+json;q=0, */*", JOSE),
        // The parameter's name is case-insensitive.
        ("application/json;Q=0, */*", JSON_LD),
        ("application/ld+json;Q=0.5, application/jose;Q=0.9", JOSE),
    ] {
        let (status, content_type, vary, _) = read_as(&app, SIGNED_ID, accept).await;
        assert_eq!(status, StatusCode::OK, "Accept '{accept}'");
        assert_eq!(content_type, expected, "Accept '{accept}'");
        assert_eq!(vary, "Accept", "Accept '{accept}'");
    }

    for accept in [
        "application/pdf",
        "application/json;q=0",
        "text/html;q=0",
        "application/jose;q=0",
        "application/jose;Q=0",
    ] {
        let (status, _, _, _) = read_as(&app, SIGNED_ID, accept).await;
        assert_eq!(status, StatusCode::NOT_ACCEPTABLE, "Accept '{accept}'");
    }
}

/// The `406` names every type the route has, so a client can correct itself.
#[tokio::test]
async fn the_406_names_every_representation() {
    let app = aas_app_serving(battery_passport_json()).await;
    let (status, _, _, body) = read_as(
        &app,
        "00000000-0000-4000-8000-0000000000aa",
        "application/pdf",
    )
    .await;
    assert_eq!(status, StatusCode::NOT_ACCEPTABLE);
    for media_type in [
        "text/html",
        "application/json",
        "application/ld+json",
        "application/jose",
        "application/aas+json",
    ] {
        assert!(body.contains(media_type), "{media_type} is missing: {body}");
    }
}

/// A view the resolver would cut is refused, and not cut.
///
/// The vault signs the public view, so this does not happen between a node and a
/// resolver of one release. If it does, either the vault served too much or the
/// resolver is older than the schema. Taking the field out would leave a document
/// its own signature does not cover, and in the proof it cannot be taken out at
/// all.
#[tokio::test]
async fn a_signed_view_the_resolver_would_cut_is_refused_in_every_data_representation() {
    let mut view = battery_public_view();
    view["productGroupData"]["cathodeMaterial"] =
        battery_passport_json()["productGroupData"]["cathodeMaterial"].clone();
    let app = app_serving_signed(&view.to_string()).await;

    for accept in [
        "application/json",
        "application/ld+json",
        "application/jose",
    ] {
        let (status, content_type, _, body) =
            read_as(&app, "00000000-0000-4000-8000-0000000000aa", accept).await;
        assert_eq!(status, StatusCode::BAD_GATEWAY, "Accept '{accept}': {body}");
        assert_eq!(
            content_type, "application/problem+json",
            "Accept '{accept}'"
        );
        assert!(!body.contains("cathodeMaterial"), "{body}");
    }

    // The control: the view as the vault signs it is served in all three.
    let app = app_serving_signed(&battery_public_view().to_string()).await;
    for accept in [
        "application/json",
        "application/ld+json",
        "application/jose",
    ] {
        let (status, _, _, body) =
            read_as(&app, "00000000-0000-4000-8000-0000000000aa", accept).await;
        assert_eq!(status, StatusCode::OK, "Accept '{accept}': {body}");
    }
}

/// With verification switched off nothing compares the proof with the object it came
/// in, and what is served comes out of the proof. So its payload is what is checked.
#[tokio::test]
async fn with_verification_off_a_proof_that_cannot_be_read_is_refused() {
    let not_json = sign_jws_bytes(b"not JSON").0;
    for (proof, expected) in [
        (None, StatusCode::OK),
        (Some(json!("no proof")), StatusCode::CONFLICT),
        (Some(json!(not_json)), StatusCode::CONFLICT),
        (Some(json!(7)), StatusCode::CONFLICT),
    ] {
        let mut served = battery_public_view();
        if let Some(proof) = &proof {
            served["publicJwsSignature"] = proof.clone();
        }
        let app = router::build(test_state(serve_vault(served).await));
        let id = "00000000-0000-4000-8000-0000000000aa";
        let (status, _, _, body) = read_as(&app, id, "application/json").await;
        assert_eq!(status, expected, "{proof:?}: {body}");
    }
}

#[tokio::test]
async fn with_verification_off_a_payload_the_resolver_would_cut_is_refused_too() {
    let mut signed = battery_public_view();
    signed["productGroupData"]["cathodeMaterial"] =
        battery_passport_json()["productGroupData"]["cathodeMaterial"].clone();
    let mut served = battery_public_view();
    served["publicJwsSignature"] = json!(sign_jws_bytes(signed.to_string().as_bytes()).0);
    let app = router::build(test_state(serve_vault(served).await));

    for accept in [
        "application/json",
        "application/ld+json",
        "application/jose",
    ] {
        let (status, _, _, body) =
            read_as(&app, "00000000-0000-4000-8000-0000000000aa", accept).await;
        assert_eq!(status, StatusCode::BAD_GATEWAY, "Accept '{accept}': {body}");
    }
}

/// With verification switched off a passport can arrive without a proof, and then
/// there is none to serve. The answer is the one an unsigned passport gets with
/// verification on.
#[tokio::test]
async fn an_unsigned_passport_has_no_proof_to_serve() {
    let vault = serve_vault(json!({"id": SIGNED_ID, "productName": "Widget"})).await;
    let app = router::build(test_state(vault));

    let (status, content_type, _, _) = read_as(&app, SIGNED_ID, "application/jose").await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(content_type, "application/problem+json");

    let (status, _, _, _) = read_as(&app, SIGNED_ID, "application/json").await;
    assert_eq!(status, StatusCode::OK);
}

// ─── AAS door ─────────────────────────────────────────────────────────────────

/// A published battery passport carrying restricted and individual-tier fields.
///
/// Battery is used deliberately: it has the most non-public fields of any
/// product group, and `stateOfHealthPct` is the field that was once served
/// publicly, so it is the strongest fixture for a masking assertion.
fn battery_passport_json() -> serde_json::Value {
    json!({
        "id": "00000000-0000-4000-8000-0000000000aa",
        "productName": "Test Battery",
        "productGroup": "battery",
        "manufacturer": { "name": "Acme Corp", "address": "1 Main St, Berlin, DE" },
        "materials": [],
        "co2ePerUnit": null,
        "repairabilityScore": null,
        "productGroupData": {
            "productGroup": "battery",
            "productIdentifier": { "scheme": "gs1", "gtin": "09506000134352" },
            "batteryChemistry": "LFP",
            "batteryType": "ev",
            "nominalVoltageV": 3.7,
            "nominalCapacityAh": 50.0,
            "expectedLifetimeCycles": 1000,
            "co2ePerUnitKg": 85.0,
            "anodeMaterial": [{ "name": "graphite", "weightPct": 45.0 }],
            "cathodeMaterial": [{ "name": "lithium-iron-phosphate", "weightPct": 30.0 }],
            "electrolyteMaterial": [{ "name": "LiPF6", "weightPct": 12.0 }],
            "criticalRawMaterials": [{ "name": "cobalt", "casNumber": "7440-48-4", "weightGrams": 40.0, "countryOfOrigin": "CD" }],
            "disassemblyInstructionsUrl": "https://acme.example.com/disassembly",
            "dueDiligenceUrl": "https://acme.example.com/due-diligence",
            "sohMethodology": "IEC 62660-1 capacity fade",
            "stateOfHealthPct": 97.5,
            "stateOfHealth": { "parameterSet": "electricVehicle", "socePct": 97.5 },
            "expectedLifetime": {
                "energyThroughputKwh": 12000.0,
                "capacityThroughputAh": 3200.0,
                "fullEquivalentCycles": 850.0,
                "harmfulEvents": {}
            }
        },
        "status": "active",
        "qrCodeUrl": null,
        "jwsSignature": null,
        "createdAt": "2026-01-01T00:00:00Z",
        "updatedAt": "2026-01-01T00:00:00Z",
        "publishedAt": "2026-01-01T00:00:00Z",
        "schemaVersion": "2.7.0"
    })
}

/// [`battery_passport_json`] as a vault serves it: the public view, which is what
/// it signs.
fn battery_public_view() -> serde_json::Value {
    let passport: dpp_domain::Passport =
        serde_json::from_value(battery_passport_json()).expect("a valid passport");
    dpp_domain::access::redact_passport(&passport, dpp_domain::Audience::Public).into_value()
}

async fn aas_app_serving(body: serde_json::Value) -> Router {
    let vault = Router::new().route(
        "/public/dpp/{id}",
        get(move || {
            let body = body.clone();
            async move { axum::Json(body) }
        }),
    );
    let port = start_mock_vault(vault).await;
    router::build(test_state(format!("http://127.0.0.1:{port}")))
}

async fn get_aas(app: Router, id: &str) -> axum::response::Response {
    let req = Request::builder()
        .uri(format!("/dpp/{id}"))
        .header("accept", "application/aas+json")
        .body(Body::empty())
        .unwrap();
    app.oneshot(req).await.unwrap()
}

/// What the AAS door answers in place of an environment, as a problem document
/// typed as one (never as the AAS media type the caller asked for).
async fn aas_refusal(resp: axum::response::Response, status: StatusCode) -> String {
    assert_eq!(resp.status(), status);
    assert_eq!(
        resp.headers()["content-type"].to_str().unwrap(),
        "application/problem+json"
    );
    let bytes = axum::body::to_bytes(resp.into_body(), 1_000_000)
        .await
        .unwrap();
    let problem: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    problem["detail"].as_str().unwrap_or_default().to_owned()
}

/// An id that is not a UUID is refused before the vault is asked.
#[tokio::test]
async fn the_aas_door_refuses_an_id_that_is_not_a_uuid() {
    // A vault that serves a passport for any path, and counts what it is asked.
    let asked = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&asked);
    let vault = Router::new().fallback(move || {
        let counter = Arc::clone(&counter);
        async move {
            counter.fetch_add(1, Ordering::SeqCst);
            axum::Json(battery_passport_json())
        }
    });
    let port = start_mock_vault(vault).await;
    let app = router::build(test_state(format!("http://127.0.0.1:{port}")));

    let resp = get_aas(app.clone(), "not-a-uuid").await;
    assert_eq!(
        aas_refusal(resp, StatusCode::NOT_FOUND).await,
        "DPP not found"
    );
    assert_eq!(
        asked.load(Ordering::SeqCst),
        0,
        "the vault is not asked about an id that is not a UUID"
    );

    // The count is wired to the vault the resolver reads: an id that is a UUID
    // reaches it.
    get_aas(app, "00000000-0000-4000-8000-0000000000aa").await;
    assert_eq!(asked.load(Ordering::SeqCst), 1);
}

/// A payload the resolver cannot read as a passport is the vault's fault, not the
/// caller's: there is no projection to build from it.
#[tokio::test]
async fn the_aas_door_reports_a_payload_it_cannot_read_as_a_bad_gateway() {
    let app = aas_app_serving(json!({"id": "00000000-0000-4000-8000-0000000000aa"})).await;
    let resp = get_aas(app, "00000000-0000-4000-8000-0000000000aa").await;
    let detail = aas_refusal(resp, StatusCode::BAD_GATEWAY).await;
    assert!(detail.contains("could not be read"), "{detail}");
}

/// A passport that identifies no product has no AAS representation, so the door
/// answers `406` and does not invent an asset identity.
#[tokio::test]
async fn the_aas_door_answers_406_for_a_passport_that_identifies_no_product() {
    let mut passport = battery_passport_json();
    passport.as_object_mut().unwrap().remove("productGroupData");
    let app = aas_app_serving(passport).await;
    let resp = get_aas(app, "00000000-0000-4000-8000-0000000000aa").await;
    let detail = aas_refusal(resp, StatusCode::NOT_ACCEPTABLE).await;
    assert!(detail.contains("no product identifier"), "{detail}");
}

/// A proof that is wrong and one that cannot be checked now read differently: only the
/// second is worth another try. Every machine-readable door says so.
#[tokio::test]
async fn a_wrong_proof_and_one_that_cannot_be_checked_now_read_differently() {
    let id = "00000000-0000-4000-8000-0000000000aa";
    let mut signed = battery_passport_json();
    signed["publicJwsSignature"] = sign_jws(&battery_passport_json()).0.into();
    let did = serve_did(sign_jws(&json!({"id": id})).1).await;
    let no_answer = "http://127.0.0.1:1/.well-known/did.json".to_owned();

    for (served, did_url, status, says) in [
        (
            battery_passport_json(),
            did,
            StatusCode::CONFLICT,
            "signature could not be verified",
        ),
        (
            signed,
            no_answer,
            StatusCode::SERVICE_UNAVAILABLE,
            "try again later",
        ),
    ] {
        let app = router::build(test_state_did(serve_vault(served).await, did_url));
        for accept in ["application/aas+json", "application/json"] {
            let request = Request::builder()
                .uri(format!("/dpp/{id}"))
                .header("accept", accept)
                .body(Body::empty())
                .unwrap();
            let response = app.clone().oneshot(request).await.unwrap();
            let detail = aas_refusal(response, status).await;
            assert!(detail.contains(says), "{accept}: {detail}");
        }
    }
}

#[tokio::test]
async fn aas_accept_returns_an_environment() {
    let app = aas_app_serving(battery_passport_json()).await;
    let resp = get_aas(app, "00000000-0000-4000-8000-0000000000aa").await;

    assert_eq!(resp.status(), StatusCode::OK);
    let ct = resp
        .headers()
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_owned();
    assert!(
        ct.contains("application/aas+json"),
        "expected application/aas+json, got: {ct}"
    );

    let bytes = axum::body::to_bytes(resp.into_body(), 1 << 20)
        .await
        .unwrap();
    let env: serde_json::Value = serde_json::from_slice(&bytes).expect("valid JSON");
    assert!(env["assetAdministrationShells"].is_array());
    assert!(env["submodels"].is_array());
    assert_eq!(
        env["assetAdministrationShells"].as_array().unwrap().len(),
        1
    );

    // `conceptDescriptions` must be **absent**, not an empty array. The AAS
    // metamodel constrains it to `minItems: 1`, so `[]` makes the whole
    // Environment invalid — and this crate coins no concept descriptions, so
    // empty is the only value it could ever have. dpp-core 0.15.0 omits it;
    // before that it emitted `[]`, and this assertion was the wrong way round.
    assert!(
        env.get("conceptDescriptions").is_none(),
        "an empty conceptDescriptions array reached the wire: {env}"
    );

    // The shell carries no `kind`. It is not a member of
    // `AssetAdministrationShell` in the metamodel — `kind` arrives through
    // `HasKind`, which `Submodel` composes and the shell does not. No JSON
    // Schema catches it (IDTA sets `additionalProperties` nowhere), so a strict
    // AAS loader is what would reject the document. Asserted at this door
    // because this is where the bytes actually reach an integrator.
    let shell = &env["assetAdministrationShells"][0];
    assert!(
        shell.get("kind").is_none(),
        "the shell carries a `kind` member, which the metamodel does not define: {shell}"
    );
    assert_eq!(
        shell["assetInformation"]["assetKind"], "Instance",
        "assetKind is the only required member of AssetInformation"
    );
}

/// The merge gate. Every field battery's catalog entry classifies non-public
/// must be absent from a public AAS projection.
#[tokio::test]
async fn aas_door_emits_no_non_public_battery_field() {
    let app = aas_app_serving(battery_passport_json()).await;
    let resp = get_aas(app, "00000000-0000-4000-8000-0000000000aa").await;
    assert_eq!(resp.status(), StatusCode::OK);

    let bytes = axum::body::to_bytes(resp.into_body(), 1 << 20)
        .await
        .unwrap();
    let body = String::from_utf8(bytes.to_vec()).expect("utf-8");

    // Asserted by name rather than by re-reading the catalog, so that a change
    // to the disclosure map cannot silently change what this test demands. That
    // is working as intended: two fields left this list when `dpp-domain` moved
    // to battery schema v2.6.0, and each had to be checked against the schema's
    // stated basis rather than deleted to make the test pass.
    //
    // - `criticalRawMaterials` is now **public**: Annex XIII point 1(b) lists
    //   critical raw materials alongside chemistry and hazardous substances as
    //   part of the publicly accessible material composition.
    // - `dueDiligenceUrl` is now **public**: Annex XIII point 1(d).
    //
    // Both are widenings, so both deserved the scrutiny. The six below stay
    // non-public — `stateOfHealthPct` is `individual` and the rest `restricted`.
    for field in [
        "anodeMaterial",
        "cathodeMaterial",
        "electrolyteMaterial",
        "disassemblyInstructionsUrl",
        "sohMethodology",
        "stateOfHealthPct",
    ] {
        assert!(
            !body.contains(field),
            "non-public battery field '{field}' appears in the public AAS door's output"
        );
    }

    // And it is not vacuous: the projection still carries its public content.
    assert!(
        body.contains("nominalVoltageV") || body.contains("ProductIdentification"),
        "the public projection carries nothing at all"
    );
}

#[tokio::test]
async fn unacceptable_accept_returns_406_not_a_default_body() {
    let app = aas_app_serving(battery_passport_json()).await;
    let req = Request::builder()
        .uri("/dpp/00000000-0000-4000-8000-0000000000aa")
        .header("accept", "application/pdf")
        .body(Body::empty())
        .unwrap();

    let resp = app.oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::NOT_ACCEPTABLE);
}

/// `q=0` means "not acceptable", so naming AAS and refusing it must not serve
/// AAS.
///
/// Listing a type and weighting it to zero is the standard way to say *anything
/// but this*. Reading the name and ignoring the weight served the client the one
/// representation it asked not to receive — and left this route inconsistent
/// with `dpp-digital-link`'s own `Accept` parser, which has always honoured `q`.
#[tokio::test]
async fn a_zero_weighted_aas_type_is_refused_not_served() {
    let app = aas_app_serving(battery_public_view()).await;
    let req = Request::builder()
        .uri("/dpp/00000000-0000-4000-8000-0000000000aa")
        .header("accept", "application/aas+json;q=0, application/ld+json")
        .body(Body::empty())
        .unwrap();

    let resp = app.oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let ct = resp
        .headers()
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    assert!(
        ct.contains("application/ld+json"),
        "a q=0 AAS type was served anyway, got: {ct}"
    );
}

/// `text/*` resolves to HTML rather than `406`.
///
/// Its sibling `application/*` was already honoured; refusing this one was an
/// oversight.
#[tokio::test]
async fn a_text_subtype_wildcard_resolves_to_html() {
    let app = aas_app_serving(battery_passport_json()).await;
    let req = Request::builder()
        .uri("/dpp/00000000-0000-4000-8000-0000000000aa")
        .header("accept", "text/*")
        .body(Body::empty())
        .unwrap();

    let resp = app.oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let ct = resp
        .headers()
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    assert!(ct.contains("text/html"), "expected text/html, got: {ct}");
}

/// …but it must not take the decision away from a client that also accepts
/// JSON. `Accept: text/*, application/json` resolved to JSON before this route
/// understood `text/*`, and still must.
#[tokio::test]
async fn a_text_wildcard_alongside_json_still_resolves_to_json() {
    let app = aas_app_serving(battery_public_view()).await;
    let req = Request::builder()
        .uri("/dpp/00000000-0000-4000-8000-0000000000aa")
        .header("accept", "text/*, application/json")
        .body(Body::empty())
        .unwrap();

    let resp = app.oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let ct = resp
        .headers()
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    assert_eq!(ct, "application/json");
}

/// The permissive cases that must keep working, or every existing consumer of
/// this route breaks.
#[tokio::test]
async fn wildcard_and_absent_accept_still_reach_the_json_default() {
    for accept in ["*/*", "application/json", ""] {
        let app = aas_app_serving(battery_public_view()).await;
        let mut builder = Request::builder().uri("/dpp/00000000-0000-4000-8000-0000000000aa");
        if !accept.is_empty() {
            builder = builder.header("accept", accept);
        }
        let resp = app
            .oneshot(builder.body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::OK,
            "Accept '{accept}' must still resolve, not 406"
        );
    }
}

/// The AAS body is built from the **signed** payload, not the served row.
///
/// Every other AAS test here runs with verification disabled, so none of them
/// can tell the two apart — this is the only one that exercises the path the
/// door actually takes in production. A passport is signed carrying one product
/// name and then served carrying another; the projection must show what was
/// signed. Rendering the live row instead would attach a publish-time proof to
/// a body that can still change afterwards, which is the divergence
/// `public_view.rs` exists to close, reintroduced through a second door.
#[tokio::test]
async fn the_aas_door_projects_the_signed_payload_not_the_live_row() {
    let mut signed = battery_passport_json();
    signed["productName"] = json!("Signed Battery");
    let (jws, did_doc) = sign_jws(&signed);
    let did_url = serve_did(did_doc).await;

    // The row drifts after publish; the proof still covers the original.
    let mut served = signed.clone();
    served["productName"] = json!("Drifted Battery");
    served["publicJwsSignature"] = json!(jws);

    let vault = serve_vault(served).await;
    let app = router::build(test_state_did(vault, did_url));
    let resp = get_aas(app, "00000000-0000-4000-8000-0000000000aa").await;
    assert_eq!(resp.status(), StatusCode::OK);

    let bytes = axum::body::to_bytes(resp.into_body(), 1 << 20)
        .await
        .unwrap();
    let body = String::from_utf8(bytes.to_vec()).expect("utf-8");

    assert!(
        body.contains("Signed Battery"),
        "the projection does not carry the signed product name: {body}"
    );
    assert!(
        !body.contains("Drifted Battery"),
        "the projection carries the drifted live row rather than the signed payload"
    );
}

// ─── cross-door agreement ─────────────────────────────────────────────────────

/// Every object key in `value`, at any depth.
fn keys_at_any_depth(value: &serde_json::Value, out: &mut std::collections::BTreeSet<String>) {
    match value {
        serde_json::Value::Object(map) => {
            for (key, child) in map {
                out.insert(key.clone());
                keys_at_any_depth(child, out);
            }
        }
        serde_json::Value::Array(items) => {
            items.iter().for_each(|item| keys_at_any_depth(item, out));
        }
        _ => {}
    }
}

/// Every `idShort` in `value`, at any depth — the AAS equivalent of a field name.
fn id_shorts_at_any_depth(value: &serde_json::Value, out: &mut std::collections::BTreeSet<String>) {
    match value {
        serde_json::Value::Object(map) => {
            if let Some(name) = map.get("idShort").and_then(|v| v.as_str()) {
                out.insert(name.to_owned());
            }
            map.values()
                .for_each(|child| id_shorts_at_any_depth(child, out));
        }
        serde_json::Value::Array(items) => {
            items
                .iter()
                .for_each(|item| id_shorts_at_any_depth(item, out));
        }
        _ => {}
    }
}

async fn body_of(app: Router, id: &str, accept: &str) -> serde_json::Value {
    let req = Request::builder()
        .uri(format!("/dpp/{id}"))
        .header("accept", accept)
        .body(Body::empty())
        .unwrap();
    let resp = app.oneshot(req).await.unwrap();
    assert_eq!(
        resp.status(),
        StatusCode::OK,
        "Accept '{accept}' must resolve"
    );
    let bytes = axum::body::to_bytes(resp.into_body(), 1 << 20)
        .await
        .unwrap();
    serde_json::from_slice(&bytes).expect("a JSON body")
}

/// **The anti-drift gate.** Nothing the data doors hold back may appear in the
/// AAS door's output.
///
/// The two reach the same passport at the same URL through entirely separate
/// code: `resolve_json` checks the view against `filter_by_audience` here in the
/// resolver, while `resolve_aas` delegates field selection to `dpp-aas` in the
/// core library. Each has its own masking test. Until now nothing compared them
/// — which is exactly the shape that drifts, because both tests keep passing
/// while the two definitions of "public" separate.
///
/// The comparison is driven from the *source* passport rather than from a
/// hand-written list of expected names: any key the passport carries that the
/// resolver's filter drops must also be absent from the AAS projection. That
/// needs no allowance for the structural names the AAS invents
/// (`ProductIdentification`, `passportId`, …) — they are not in the source, so
/// they never enter the comparison, and they cannot be used to smuggle one in.
#[tokio::test]
async fn the_aas_door_withholds_everything_the_data_doors_hold_back() {
    let passport = battery_passport_json();
    let id = "00000000-0000-4000-8000-0000000000aa";
    let app = aas_app_serving(passport.clone()).await;

    let view = crate::handlers::resolve_json::apply_access_tier_filter(
        passport.clone(),
        dpp_domain::Audience::Public,
    );
    let aas = body_of(app, id, "application/aas+json").await;

    let mut source = std::collections::BTreeSet::new();
    keys_at_any_depth(&passport, &mut source);
    let mut public = std::collections::BTreeSet::new();
    keys_at_any_depth(&view, &mut public);
    let mut projected = std::collections::BTreeSet::new();
    id_shorts_at_any_depth(&aas, &mut projected);

    let withheld: Vec<&String> = source.difference(&public).collect();

    // Non-vacuity, anchored to battery's catalog entry rather than to a count:
    // every field the catalog classifies non-public must actually have been
    // withheld here, or the comparison below is being run against a passport
    // that carried nothing worth withholding. Named explicitly so that
    // reclassifying a field shows up as a diff in this list.
    // `dueDiligenceUrl` and `criticalRawMaterials` left this list at battery
    // schema v2.6.0, which reclassified both as public (Annex XIII points 1(d)
    // and 1(b)). The list is named explicitly precisely so that shows up as a
    // diff here rather than as a quietly weaker check.
    for field in [
        "disassemblyInstructionsUrl",
        "cathodeMaterial",
        "anodeMaterial",
        "electrolyteMaterial",
        "sohMethodology",
        "stateOfHealth",
        "stateOfHealthPct",
        "expectedLifetime",
    ] {
        assert!(
            withheld.iter().any(|w| *w == field),
            "'{field}' is non-public in battery's catalog entry but the \
             resolver's filter did not drop it — either the fixture stopped \
             carrying it, or the public view has regressed"
        );
    }

    let leaked: Vec<&&String> = withheld
        .iter()
        .filter(|field| projected.contains(**field))
        .collect();
    assert!(
        leaked.is_empty(),
        "the AAS door emits {leaked:?}, which the data doors hold back from the \
         same passport at the same URL. Two definitions of 'public' have drifted, \
         and this is the direction that leaks."
    );

    // The AAS door must also not be *emptier* by accident — a projection that
    // carried nothing would satisfy the assertion above and be worthless.
    assert!(
        projected.len() > 5,
        "the AAS projection carries almost nothing ({projected:?}); the gate above \
         passed vacuously"
    );
}

/// The AAS response points a verifier at the signed canonical view.
///
/// The body is unsigned and cannot carry the public proof — that signature
/// covers the canonical payload, not this serialisation of it — so the `Link`
/// header is the only thing standing between "here is some AAS" and "here is
/// AAS, and here is the signed thing it derives from".
///
/// End-to-end through the router, on the uncached path. The cache-hit path
/// shares this response constructor and is covered in `resolve_aas`'s own
/// tests, since populating a cache hit here would need a live Redis.
#[tokio::test]
async fn the_aas_response_links_to_the_signed_canonical_view() {
    let app = aas_app_serving(battery_passport_json()).await;
    let resp = get_aas(app, "00000000-0000-4000-8000-0000000000aa").await;
    assert_eq!(resp.status(), StatusCode::OK);

    let link = resp
        .headers()
        .get(axum::http::header::LINK)
        .and_then(|v| v.to_str().ok())
        .expect("a 200 from the AAS door carries a Link header");

    // `test_state` configures this base; the target must be the resolver's own
    // URL for the same passport, not the passport's mutable `qrCodeUrl`.
    assert_eq!(
        link,
        r#"<https://id.odal-node.io/dpp/00000000-0000-4000-8000-0000000000aa>; rel="alternate"; type="application/ld+json""#
    );
}

/// A `406` carries no `Link`.
///
/// There is no representation to link *from*, and advertising an alternate on
/// an error would tell a client the negotiation half-succeeded.
#[tokio::test]
async fn an_unacceptable_request_carries_no_link_header() {
    let app = aas_app_serving(battery_passport_json()).await;
    let req = Request::builder()
        .uri("/dpp/00000000-0000-4000-8000-0000000000aa")
        .header("accept", "application/pdf")
        .body(Body::empty())
        .unwrap();

    let resp = app.oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::NOT_ACCEPTABLE);
    assert!(
        resp.headers().get(axum::http::header::LINK).is_none(),
        "a 406 must not advertise an alternate representation"
    );
}

/// The same passport yields byte-identical bytes twice, so the response can be
/// cached and compared.
#[tokio::test]
async fn the_aas_body_is_byte_identical_across_requests() {
    let app = aas_app_serving(battery_passport_json()).await;

    let first = get_aas(app.clone(), "00000000-0000-4000-8000-0000000000aa").await;
    let second = get_aas(app, "00000000-0000-4000-8000-0000000000aa").await;
    assert_eq!(first.status(), StatusCode::OK);
    assert_eq!(second.status(), StatusCode::OK);

    let read = async |resp: axum::response::Response| {
        axum::body::to_bytes(resp.into_body(), 1 << 20)
            .await
            .unwrap()
    };
    assert_eq!(
        read(first).await,
        read(second).await,
        "two reads of an unchanged passport produced different bytes"
    );
}

/// Guard: the fixture above must be a genuinely valid passport. Without this,
/// a fixture that silently stopped deserialising would turn every AAS
/// assertion into a vacuous pass against a 502.
#[test]
fn battery_fixture_is_a_valid_passport() {
    let value = battery_passport_json();
    let parsed: Result<dpp_domain::Passport, _> = serde_json::from_value(value);
    if let Err(e) = &parsed {
        panic!("battery fixture is not a valid Passport: {e}");
    }
}

/// Both public doors must describe a failure in the same vocabulary. The GS1
/// route answered with an ad-hoc `{"error","message"}` object while `/dpp/{id}`
/// answered with RFC 9457, so a client had to know which door it had knocked on
/// to read the reply.
#[tokio::test]
async fn the_gs1_route_answers_with_a_problem_document() {
    let vault = Router::new().route(
        "/public/dpp/by-gtin/{gtin}",
        get(|| async { StatusCode::NOT_FOUND }),
    );
    let port = start_mock_vault(vault).await;
    let app = router::build(test_state(format!("http://127.0.0.1:{port}")));

    let req = Request::builder()
        .uri("/01/09506000134352")
        .body(Body::empty())
        .unwrap();

    let resp = app.oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    assert_eq!(
        resp.headers()
            .get("content-type")
            .and_then(|v| v.to_str().ok()),
        Some("application/problem+json")
    );

    let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let problem: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(problem["status"], 404, "{problem}");
    assert_eq!(problem["title"], "Not Found", "{problem}");
    // Deliberately does not claim the GTIN is unknown: the lookup filters to
    // published, so this route cannot tell that apart from a withdrawal.
    assert!(
        problem["detail"]
            .as_str()
            .is_some_and(|d| d.contains("No published DPP")),
        "{problem}"
    );
}

/// Each answer of the vault reads differently to the person who scanned the label.
#[tokio::test]
async fn the_gs1_route_says_why_a_label_resolves_to_nothing() {
    for (vault_says, status, detail) in [
        (404, StatusCode::NOT_FOUND, "No published DPP"),
        (400, StatusCode::NOT_FOUND, "No published DPP"),
        (410, StatusCode::GONE, "has been withdrawn"),
        (
            422,
            StatusCode::BAD_REQUEST,
            "GTIN in the request is not valid",
        ),
        (500, StatusCode::BAD_GATEWAY, ""),
    ] {
        let vault = Router::new().route(
            "/public/dpp/by-gtin/{gtin}",
            get(move || async move { StatusCode::from_u16(vault_says).unwrap() }),
        );
        let port = start_mock_vault(vault).await;
        let app = router::build(test_state(format!("http://127.0.0.1:{port}")));
        let req = Request::builder()
            .uri("/01/09506000134352")
            .body(Body::empty())
            .unwrap();
        let resp = app.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), status, "the vault said {vault_says}");
        let body = axum::body::to_bytes(resp.into_body(), 1_000_000)
            .await
            .unwrap();
        let problem: serde_json::Value = serde_json::from_slice(&body).unwrap();
        let said = problem["detail"].as_str().unwrap_or_default();
        assert!(said.contains(detail), "the vault said {vault_says}: {said}");
    }
}

/// The same for the passport's own address, whichever format was asked for.
#[tokio::test]
async fn the_passport_route_says_why_there_is_no_passport() {
    for (vault_says, status, says) in [
        (404, StatusCode::NOT_FOUND, "DPP not found"),
        (400, StatusCode::NOT_FOUND, "DPP not found"),
        (410, StatusCode::GONE, "has been withdrawn"),
        (500, StatusCode::BAD_GATEWAY, "could not be read"),
    ] {
        let vault = Router::new().route(
            "/public/dpp/{id}",
            get(move || async move { StatusCode::from_u16(vault_says).unwrap() }),
        );
        let port = start_mock_vault(vault).await;
        let app = router::build(test_state(format!("http://127.0.0.1:{port}")));
        for accept in ["application/json", "application/aas+json"] {
            let request = Request::builder()
                .uri("/dpp/00000000-0000-4000-8000-000000000001")
                .header("accept", accept)
                .body(Body::empty())
                .unwrap();
            let response = app.clone().oneshot(request).await.unwrap();
            let detail = aas_refusal(response, status).await;
            assert!(
                detail.contains(says),
                "the vault said {vault_says}: {detail}"
            );
        }
    }
}
