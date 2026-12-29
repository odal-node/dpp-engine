//! A component's list of its own components is read from what its issuer signed.

use std::collections::HashMap;
use std::future::ready;

use base64::Engine;
use dpp_domain::passport::{ComponentRef, PassportRef};
use dpp_vault::domain::verify::{DEFAULT_NODE_CAP, verify_tree};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

fn proof_over(payload: &Value) -> String {
    let b64 = |bytes: &[u8]| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
    format!(
        "{}.{}.{}",
        b64(br#"{"alg":"EdDSA","kid":"k"}"#),
        b64(payload.to_string().as_bytes()),
        b64(&[7; 64])
    )
}

fn pin(jws: &str) -> String {
    hex::encode(Sha256::digest(jws.as_bytes()))
}

fn cites(uri: &str, jws: &str) -> Value {
    json!([{ "uri": uri, "publicJwsHash": pin(jws) }])
}

async fn walk(body: Value, proof: &str, pages: HashMap<String, Value>) -> (bool, Vec<Vec<String>>) {
    let mut pages = pages;
    pages.insert("https://a.example/pack".into(), body);
    let root = ComponentRef {
        reference: PassportRef {
            uri: "https://a.example/pack".into(),
            public_jws_hash: pin(proof),
        },
        quantity: None,
        role: None,
    };
    let report = verify_tree(
        &[root],
        |url: String| ready(pages.get(&url).cloned().ok_or(())),
        |_, _| ready(None),
        6,
        DEFAULT_NODE_CAP,
    )
    .await;
    (
        report.verified,
        report.nodes.into_iter().map(|n| n.path).collect(),
    )
}

/// The signed view names a cell that cannot be fetched. The body beside the same
/// signature names none.
#[tokio::test]
async fn a_component_taken_out_of_the_body_is_still_checked() {
    let signed =
        json!({ "id": "pack", "componentRefs": cites("https://b.example/cell", "cell-proof") });
    let proof = proof_over(&signed);
    let honest = json!({ "id": "pack", "componentRefs": signed["componentRefs"], "publicJwsSignature": proof });
    let edited = json!({ "id": "pack", "componentRefs": [], "publicJwsSignature": proof });

    let (verified, _) = walk(honest, &proof, HashMap::new()).await;
    assert!(!verified, "the signed cell cannot be fetched");
    let (verified, nodes) = walk(edited, &proof, HashMap::new()).await;
    assert!(!verified, "the signed view still names the cell: {nodes:?}");
}

/// The signed view names one cell; the body names another, which verifies.
#[tokio::test]
async fn a_component_swapped_in_the_body_is_not_the_one_walked() {
    let signed =
        json!({ "id": "pack", "componentRefs": cites("https://b.example/cell", "cell-proof") });
    let proof = proof_over(&signed);
    let edited = json!({
        "id": "pack",
        "componentRefs": cites("https://c.example/other", "other-proof"),
        "publicJwsSignature": proof,
    });
    let pages = HashMap::from([(
        "https://c.example/other".to_owned(),
        json!({ "publicJwsSignature": "other-proof" }),
    )]);
    let (_, nodes) = walk(edited, &proof, pages).await;
    assert!(
        !nodes
            .iter()
            .flatten()
            .any(|uri| uri == "https://c.example/other"),
        "walked a component nobody signed: {nodes:?}"
    );
}

/// A list that is not a list is not an empty one.
#[tokio::test]
async fn a_component_list_that_is_not_a_list_does_not_verify() {
    let signed = json!({ "id": "pack", "componentRefs": { "uri": "https://b.example/cell" } });
    let proof = proof_over(&signed);
    let body = json!({ "componentRefs": signed["componentRefs"], "publicJwsSignature": proof });
    let (verified, nodes) = walk(body, &proof, HashMap::new()).await;
    assert!(!verified, "{nodes:?}");
}
