//! Recursive verification of a passport's component tree (its bill of materials).
//!
//! Walks `component_refs` downward from a root, fetching each node and checking
//! its pin exactly as the single-hop [`super::verify_ref`] does — but keeping the
//! fetched body so it can recurse into that node's own components. Fails closed
//! on every ambiguity and bounds itself four ways so a hostile or malformed graph
//! can't turn one request into an unbounded fetch storm, or a small answer into a
//! huge report:
//!
//! - a **depth cap** on the path length from the root,
//! - a **node cap** on the total nodes fetched per call — independent of depth,
//!   so a shallow-but-very-wide graph is bounded too,
//! - a **report cap** on the bytes the report takes. Every entry repeats the
//!   addresses above it, and how long an address is, is up to the peer that
//!   states it, and
//! - a **queue cap** on the bytes of the references queued to be walked, which the
//!   report does not hold.
//!
//! A node's `verified` is the same hash-pin integrity check as `verify_ref`: a
//! change to any node's signed public view breaks its pin and is named here, with
//! the path from the root to the broken node.
//!
//! A node whose pin matched has its signature checked as well, over the pinned
//! proof, under the key that the `did:web` document of the issuer its `kid` names
//! lists. The issuer is the supplier's to choose, so one walk asks no more than
//! [`MAX_ISSUERS`] of them and each at most once, or twice where the signature does
//! not verify under a held copy of its document. A valid signature says who signed, not that the
//! signer is the maker of the component or is trusted.
//!
//! A node's components are read from that
//! signed view, the payload of the pinned proof, and never from the body the proof
//! came in, which no pin covers. Cycle detection is *path-based* — a
//! node reappearing among its own ancestors is a cycle, but a shared
//! sub-assembly reached by two distinct paths (a diamond) is not.

use std::collections::{HashMap, VecDeque};

use dpp_crypto::jws::{extract_kid_from_jws, is_allowed_alg, verify_jws};
use dpp_domain::passport::{ComponentRef, PassportRef};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::jws::{decode_header_alg, decode_payload_bytes, resolve_public_key};
use super::reference::{RefUnverifiable, public_jws_hash};

/// Most `componentRefs` one node may list, which bounds the work a single response
/// can cause.
const MAX_CHILDREN_PER_NODE: usize = 256;

/// Most bytes the paths and signers of a report may take, as [`path_cost`] and
/// [`text_cost`] count them. The walk ends where the next one would pass it.
///
/// A full walk of [`DEFAULT_NODE_CAP`] nodes, each at the deepest level and with
/// addresses of 2 KB, stays under it.
const MAX_REPORT_BYTES: usize = 4 * 1024 * 1024;

/// Most bytes of references, address and pin, that one walk may queue. Both are the
/// supplier's to choose, and all of them can wait at once. The walk ends where the
/// next one would pass it.
const MAX_QUEUED_BYTES: usize = 4 * 1024 * 1024;

/// What one address in a path takes beside its own bytes: its `String`, and the
/// quotes, commas and entry around it.
const SEGMENT_OVERHEAD: usize = 64;

/// Most different issuers whose documents one walk asks for.
const MAX_ISSUERS: usize = 32;

/// The default cap on total nodes fetched per [`verify_tree`] call.
pub const DEFAULT_NODE_CAP: usize = 256;

/// What the walk found about a node's signature. Declared from best to worst, so
/// that the greatest of several is the worst.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum SignatureStatus {
    /// The signature verifies under a key the DID document of the issuer lists.
    Valid,
    /// The question could not be put: the DID document could not be read, or what
    /// was served is not that issuer's; the proof names no `did:web`; its algorithm
    /// is one this build does not verify; or the walk had asked as many issuers as
    /// it asks.
    Unconfirmed,
    /// The document was read, and the signature does not verify under it, or it
    /// does not list the key the proof names.
    Invalid,
}

/// One node in a verified component tree, with the path taken to reach it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct NodeReport {
    /// Component-ref URIs from the root's first edge down to this node.
    pub path: Vec<String>,
    /// `true` iff this node fetched, was published, and its pin matched.
    pub verified: bool,
    /// The failure reason when `verified` is false.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<RefUnverifiable>,
    /// What the node's signature came to. Only a node whose pin matched has one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signature: Option<SignatureStatus>,
    /// The `did:web` the `kid` of the node's proof names, where it names one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signed_by: Option<String>,
}

/// The aggregate result of walking a passport's component tree.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TreeReport {
    /// `true` iff every visited node verified and no signature is invalid.
    pub verified: bool,
    /// The worst of the nodes' signature answers. `None` when no node has one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signatures: Option<SignatureStatus>,
    /// One entry per visited node, in breadth-first walk order.
    pub nodes: Vec<NodeReport>,
}

/// Recursively verify the component tree rooted at `root_refs` (a passport's
/// `component_refs`). `fetch` returns the JSON at a URL or `Err(())`; production
/// wires the SSRF-guarded fetch, tests wire a fixture map. `issuer_document`
/// returns the DID document of a `did:web`, or `None` when it cannot be read, and
/// is wired the same way. It may answer from a copy it holds, unless its second
/// argument asks for the document as it is now.
pub async fn verify_tree<F, Fut, G, Doc>(
    root_refs: &[ComponentRef],
    fetch: F,
    issuer_document: G,
    depth_cap: usize,
    node_cap: usize,
) -> TreeReport
where
    F: Fn(String) -> Fut,
    Fut: std::future::Future<Output = Result<Value, ()>>,
    G: Fn(String, bool) -> Doc,
    Doc: std::future::Future<Output = Option<Value>>,
{
    let mut nodes: Vec<NodeReport> = Vec::new();
    // The pin each URI was first referenced with.
    let mut pins: HashMap<String, String> = HashMap::new();
    // Only the reference is walked: `quantity` and `role` qualify an edge, and
    // neither changes which node is fetched or what its pin must match.
    //
    // A child is queued with the index of its parent's entry in `nodes`, which has
    // the path. A copy of the path for each would multiply the parent's address by
    // the number of its children before a limit is looked at.
    let mut queue: VecDeque<(PassportRef, Option<usize>)> = root_refs
        .iter()
        .map(|c| (c.reference.clone(), None))
        .collect();
    let mut fetched = 0usize;
    let mut room = MAX_REPORT_BYTES;
    let mut queue_room = MAX_QUEUED_BYTES;
    let mut issuers: HashMap<String, Asked> = HashMap::new();

    'walk: while let Some((reference, parent)) = queue.pop_front() {
        let parent_path: &[String] = parent.map_or(&[], |i| nodes[i].path.as_slice());
        // Depth, cycle and pin are all judged before the path is copied, so a
        // reference that adds no entry costs none.
        let too_deep = parent_path.len() >= depth_cap;
        // A node among its own ancestors is a cycle (fail closed). A node reached
        // again by a *different* path (a diamond) is deduped, not failed.
        let is_cycle = parent_path.contains(&reference.uri);
        if !too_deep && !is_cycle && pins.get(&reference.uri) == Some(&reference.public_jws_hash) {
            continue;
        }

        let mut path = parent_path.to_vec();
        path.push(reference.uri.clone());
        if !fits(&path, &mut room) {
            nodes.push(fail(path, RefUnverifiable::NodeCapExceeded));
            break;
        }
        if too_deep {
            nodes.push(fail(path, RefUnverifiable::DepthExceeded));
            continue;
        }
        if is_cycle {
            nodes.push(fail(path, RefUnverifiable::Cycle));
            continue;
        }
        // A URI reached again is the same node, but only the pin it was first
        // checked against is the one the graph states. A second reference that pins
        // something else is an integrity failure, not a duplicate to skip.
        if pins.contains_key(&reference.uri) {
            nodes.push(fail(path, RefUnverifiable::HashMismatch));
            continue;
        }
        pins.insert(reference.uri.clone(), reference.public_jws_hash.clone());
        if fetched >= node_cap {
            nodes.push(fail(path, RefUnverifiable::NodeCapExceeded));
            continue;
        }
        fetched += 1;

        let proof = match fetch_pinned(&reference, &fetch).await {
            Ok(proof) => proof,
            Err(reason) => {
                nodes.push(fail(path, reason));
                continue;
            }
        };
        let signer = signer_of(&proof);
        if let Some(did) = &signer
            && !take(text_cost(did), &mut room)
        {
            nodes.push(fail(path, RefUnverifiable::NodeCapExceeded));
            break;
        }
        let signature =
            signature_of(&proof, signer.as_deref(), &issuer_document, &mut issuers).await;

        let this = nodes.len();
        nodes.push(NodeReport {
            path,
            verified: true,
            reason: None,
            signature: Some(signature),
            signed_by: signer,
        });
        match children_of(&proof) {
            Ok((children, malformed)) => {
                // A malformed child ref lives in this node's *signed* content, so
                // surface it (fail closed) with the path to the offending index —
                // never silently drop it.
                for i in malformed {
                    let mut p = nodes[this].path.clone();
                    p.push(format!("componentRefs[{i}]"));
                    if !fits(&p, &mut room) {
                        nodes.push(fail(p, RefUnverifiable::NodeCapExceeded));
                        break 'walk;
                    }
                    nodes.push(fail(p, RefUnverifiable::MalformedRef));
                }
                for child in children {
                    let cost = child.uri.len() + child.public_jws_hash.len();
                    let Some(left) = queue_room.checked_sub(cost) else {
                        let mut p = nodes[this].path.clone();
                        p.push(child.uri);
                        nodes.push(fail(p, RefUnverifiable::NodeCapExceeded));
                        break 'walk;
                    };
                    queue_room = left;
                    queue.push_back((child, Some(this)));
                }
            }
            Err(reason) => {
                nodes[this].verified = false;
                nodes[this].reason = Some(reason);
            }
        }
    }

    let signatures = nodes.iter().filter_map(|n| n.signature).max();
    TreeReport {
        verified: nodes.iter().all(|n| n.verified) && signatures != Some(SignatureStatus::Invalid),
        signatures,
        nodes,
    }
}

/// Takes what an entry with `path` costs out of `room`, or answers `false` when it
/// is not there.
fn fits(path: &[String], room: &mut usize) -> bool {
    take(path_cost(path), room)
}

/// Takes `cost` out of `room`, or answers `false` when it is not there.
fn take(cost: usize, room: &mut usize) -> bool {
    match room.checked_sub(cost) {
        Some(left) => {
            *room = left;
            true
        }
        None => false,
    }
}

/// What an entry with `path` adds to a report, in bytes.
fn path_cost(path: &[String]) -> usize {
    path.iter().map(|uri| text_cost(uri)).sum()
}

/// What a text a supplier chose, an address or an issuer's name, adds to a report.
fn text_cost(text: &str) -> usize {
    json_len(text) + SEGMENT_OVERHEAD
}

/// The bytes of `text` as JSON writes it, without the quotes around it: one control
/// character becomes six.
fn json_len(text: &str) -> usize {
    text.bytes()
        .map(|byte| match byte {
            b'"' | b'\\' | b'\n' | b'\r' | b'\t' | 0x08 | 0x0C => 2,
            0x00..=0x1F => 6,
            _ => 1,
        })
        .sum()
}

fn fail(path: Vec<String>, reason: RefUnverifiable) -> NodeReport {
    NodeReport {
        path,
        verified: false,
        reason: Some(reason),
        signature: None,
        signed_by: None,
    }
}

/// Fetch one node and return its public proof, if it is the one the pin names.
async fn fetch_pinned<F, Fut>(reference: &PassportRef, fetch: &F) -> Result<String, RefUnverifiable>
where
    F: Fn(String) -> Fut,
    Fut: std::future::Future<Output = Result<Value, ()>>,
{
    let json = fetch(reference.uri.clone())
        .await
        .map_err(|()| RefUnverifiable::Unreachable)?;
    let jws = json
        .get("publicJwsSignature")
        .and_then(Value::as_str)
        .ok_or(RefUnverifiable::NotPublished)?;
    if public_jws_hash(jws) != reference.public_jws_hash {
        return Err(RefUnverifiable::HashMismatch);
    }
    Ok(jws.to_owned())
}

/// The `did:web` the `kid` of `proof` names, where it names one.
fn signer_of(proof: &str) -> Option<String> {
    let kid = extract_kid_from_jws(proof)?;
    let did = kid.split('#').next()?;
    did.starts_with("did:web:").then(|| did.to_owned())
}

/// What an issuer asked in this walk answered, silence included.
struct Asked {
    document: Option<Value>,
    /// Whether `document` was read now, and not from a copy held.
    now: bool,
}

/// What the signature of a pinned `proof` comes to, asking `signer`'s document of
/// `issuer_document` unless `asked` already holds its answer.
async fn signature_of<G, Doc>(
    proof: &str,
    signer: Option<&str>,
    issuer_document: &G,
    asked: &mut HashMap<String, Asked>,
) -> SignatureStatus
where
    G: Fn(String, bool) -> Doc,
    Doc: std::future::Future<Output = Option<Value>>,
{
    let Some(did) = signer else {
        return SignatureStatus::Unconfirmed;
    };
    // Asked of nobody: no document would settle it.
    if !decode_header_alg(proof).is_some_and(|alg| is_allowed_alg(&alg)) {
        return SignatureStatus::Unconfirmed;
    }
    if !asked.contains_key(did) {
        if asked.len() >= MAX_ISSUERS {
            return SignatureStatus::Unconfirmed;
        }
        let document = issuer_document(did.to_owned(), false).await;
        asked.insert(
            did.to_owned(),
            Asked {
                document,
                now: false,
            },
        );
    }
    let Some(answer) = asked.get_mut(did) else {
        return SignatureStatus::Unconfirmed;
    };
    let judged = |document: &Option<Value>| {
        // Whatever is served in its place, it has said nothing about the key.
        let Some(document) = document
            .as_ref()
            .filter(|d| d.get("id").and_then(Value::as_str) == Some(did))
        else {
            return SignatureStatus::Unconfirmed;
        };
        match resolve_public_key(proof, document) {
            Some(key) if verify_jws(proof, &key).is_ok() => SignatureStatus::Valid,
            _ => SignatureStatus::Invalid,
        }
    };
    let status = judged(&answer.document);
    // A held copy may be older than the key. Calling a sound signature invalid for
    // that would accuse the supplier, and a dossier keeps the answer.
    if status == SignatureStatus::Invalid && !answer.now {
        *answer = Asked {
            document: issuer_document(did.to_owned(), true).await,
            now: true,
        };
        return judged(&answer.document);
    }
    status
}

/// The components a pinned `proof` lists, and the indices of any `componentRefs`
/// entries that were **not** well-formed references (so the caller can surface
/// them rather than drop them).
///
/// The children are those of the signed view. A `componentRefs` there that is not a list
/// is refused, not read as an empty one.
fn children_of(jws: &str) -> Result<(Vec<PassportRef>, Vec<usize>), RefUnverifiable> {
    let signed: Value = decode_payload_bytes(jws)
        .ok()
        .and_then(|payload| serde_json::from_slice(&payload).ok())
        .ok_or(RefUnverifiable::NotPublished)?;
    let mut children = Vec::new();
    let mut malformed = Vec::new();
    if let Some(listed) = signed.get("componentRefs") {
        let arr = listed.as_array().ok_or(RefUnverifiable::MalformedRef)?;
        // Every child is copied and queued, so a peer's array is bounded before any
        // of it is copied. A node with more children
        // than a real bill of materials has is refused, and fails closed.
        if arr.len() > MAX_CHILDREN_PER_NODE {
            return Err(RefUnverifiable::NodeCapExceeded);
        }
        for (i, c) in arr.iter().enumerate() {
            // Read as `ComponentRef`, whose `Deserialize` accepts both the
            // qualified shape and the bare `PassportRef` it replaced. Reading
            // the bare type here instead would refuse every entry a node on the
            // current shape publishes — and a rejected entry is reported as
            // `MalformedRef`, which grades as an integrity violation. This
            // passport belongs to another operator and is signed, so it cannot
            // be rewritten to suit us: the node would be accusing a correct,
            // unforgeable document of tampering over a version difference.
            // Nodes here are independent per-operator deployments, so that skew
            // is the steady state rather than a migration window.
            match serde_json::from_value::<ComponentRef>(c.clone()) {
                Ok(r) => children.push(r.reference),
                Err(_) => malformed.push(i),
            }
        }
    }
    Ok((children, malformed))
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::future::{Ready, ready};

    use std::cell::RefCell;

    use base64::Engine as _;
    use ed25519_dalek::{Signer as _, SigningKey};
    use serde_json::json;

    use super::*;

    /// A published passport as its address answers: the proof, and the view it signs beside it.
    struct Node {
        uri: String,
        proof: String,
        body: Value,
    }

    impl Node {
        /// A citation of this node, in the bare shape.
        fn cited(&self) -> Value {
            json!({ "uri": self.uri, "publicJwsHash": public_jws_hash(&self.proof) })
        }

        /// The same, in the shape that says how much of it and what for.
        fn cited_with_quantity(&self) -> Value {
            json!({
                "reference": self.cited(),
                "quantity": { "value": 2.0, "unit": "kg" },
                "role": "cell",
            })
        }

        fn as_root(&self) -> ComponentRef {
            ComponentRef {
                reference: PassportRef {
                    uri: self.uri.clone(),
                    public_jws_hash: public_jws_hash(&self.proof),
                },
                quantity: None,
                role: None,
            }
        }
    }

    /// A compact token over `payload`. The walk does not check the signature.
    fn proof_over(payload: &[u8]) -> String {
        let b64 = |bytes: &[u8]| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
        format!(
            "{}.{}.{}",
            b64(b"{\"alg\":\"EdDSA\"}"),
            b64(payload),
            b64(&[7; 64])
        )
    }

    /// A node whose signed view states `component_refs`.
    fn stating(uri: &str, component_refs: Value) -> Node {
        let view = json!({ "id": uri, "componentRefs": component_refs });
        let proof = proof_over(view.to_string().as_bytes());
        let mut body = view;
        body["publicJwsSignature"] = json!(proof);
        Node {
            uri: uri.to_owned(),
            proof,
            body,
        }
    }

    fn node(uri: &str, components: &[&Node]) -> Node {
        stating(uri, components.iter().map(|c| c.cited()).collect())
    }

    fn fetcher(nodes: &[&Node]) -> impl Fn(String) -> Ready<Result<Value, ()>> + use<> {
        let pages: HashMap<String, Value> = nodes
            .iter()
            .map(|n| (n.uri.clone(), n.body.clone()))
            .collect();
        move |url: String| ready(pages.get(&url).cloned().ok_or(()))
    }

    async fn walk(roots: &[&Node], online: &[&Node], depth: usize, cap: usize) -> TreeReport {
        let roots: Vec<ComponentRef> = roots.iter().map(|n| n.as_root()).collect();
        verify_tree(&roots, fetcher(online), no_issuers, depth, cap).await
    }

    /// No issuer publishes anything.
    fn no_issuers(_: String, _: bool) -> Ready<Option<Value>> {
        ready(None)
    }

    fn reasons(report: &TreeReport) -> Vec<RefUnverifiable> {
        report.nodes.iter().filter_map(|n| n.reason).collect()
    }

    #[tokio::test]
    async fn intact_three_level_tree_verifies() {
        let leaf = node("u://leaf", &[]);
        let c1 = node("u://c1", &[&leaf]);
        let c2 = node("u://c2", &[]);
        let report = walk(&[&c1, &c2], &[&c1, &c2, &leaf], 6, DEFAULT_NODE_CAP).await;
        assert!(report.verified, "{:?}", report.nodes);
        assert_eq!(report.nodes.len(), 3); // c1, c2, leaf
    }

    /// A peer serving the qualified shape is walked, not accused of tampering.
    ///
    /// Those passports belong to other operators and are signed, so they cannot be
    /// rewritten to suit this node. Asserting `verified` alone would pass on an empty
    /// walk, so the node count is checked too: the child has to be followed.
    #[tokio::test]
    async fn a_qualified_component_ref_is_followed_not_called_malformed() {
        let leaf = node("u://leaf", &[]);
        let c1 = stating("u://c1", json!([leaf.cited_with_quantity()]));
        let report = walk(&[&c1], &[&c1, &leaf], 6, DEFAULT_NODE_CAP).await;
        assert!(report.verified, "{:?}", report.nodes);
        assert_eq!(
            report.nodes.len(),
            2,
            "the child must be walked, not skipped"
        );
    }

    #[tokio::test]
    async fn tampered_leaf_names_the_path_to_the_break() {
        // c1 pins the original leaf proof, but the leaf now serves a different one.
        let leaf = node("u://leaf", &[]);
        let c1 = node("u://c1", &[&leaf]);
        let changed = stating("u://leaf", json!([c1.cited()]));
        let report = walk(&[&c1], &[&c1, &changed], 6, DEFAULT_NODE_CAP).await;
        assert!(!report.verified);
        let broken = report
            .nodes
            .iter()
            .find(|n| !n.verified)
            .expect("a broken node");
        assert_eq!(broken.reason, Some(RefUnverifiable::HashMismatch));
        assert_eq!(broken.path, vec!["u://c1", "u://leaf"]);
    }

    /// The pin covers the proof and what it signs. The body the proof came in can say
    /// anything, and says nothing about the components.
    #[tokio::test]
    async fn the_components_are_the_signed_ones_whatever_the_body_says() {
        let cell = node("u://cell", &[]);
        let other = node("u://other", &[]);
        for served in [
            json!([]),
            json!([other.cited()]),
            json!("none"),
            Value::Null,
        ] {
            let mut pack = node("u://pack", &[&cell]);
            pack.body["componentRefs"] = served.clone();
            let report = walk(&[&pack], &[&pack, &cell, &other], 6, DEFAULT_NODE_CAP).await;
            assert!(report.verified, "{served}: {:?}", report.nodes);
            assert_eq!(report.nodes[1].path, ["u://pack", "u://cell"], "{served}");

            let without_cell = walk(&[&pack], &[&pack, &other], 6, DEFAULT_NODE_CAP).await;
            assert_eq!(
                reasons(&without_cell),
                [RefUnverifiable::Unreachable],
                "{served}"
            );
        }
    }

    #[tokio::test]
    async fn a_proof_that_signs_no_view_is_refused() {
        let mut odd = node("u://odd", &[]);
        for proof in ["not-a-token".to_owned(), proof_over(b"not json")] {
            odd.body["publicJwsSignature"] = json!(proof);
            odd.proof = proof;
            let report = walk(&[&odd], &[&odd], 6, DEFAULT_NODE_CAP).await;
            assert_eq!(
                reasons(&report),
                [RefUnverifiable::NotPublished],
                "{}",
                odd.proof
            );
        }
    }

    #[tokio::test]
    async fn unreachable_child_fails_closed() {
        let gone = node("u://gone", &[]);
        let report = walk(&[&gone], &[], 6, DEFAULT_NODE_CAP).await;
        assert!(!report.verified);
        assert_eq!(report.nodes[0].reason, Some(RefUnverifiable::Unreachable));
    }

    /// A signed view cannot pin a view that pins it back, so a cycle is an address that
    /// comes again beneath itself, under whatever pin.
    #[tokio::test]
    async fn cross_operator_cycle_is_caught_mid_walk() {
        let earlier_a = node("u://a", &[]);
        let b = node("u://b", &[&earlier_a]);
        let a = node("u://a", &[&b]);
        let report = walk(&[&a], &[&a, &b], 6, DEFAULT_NODE_CAP).await;
        assert!(!report.verified);
        assert_eq!(reasons(&report), [RefUnverifiable::Cycle]);
    }

    #[tokio::test]
    async fn diamond_is_not_a_cycle() {
        // a → {b, c}; b → d; c → d. d is shared, not cyclic.
        let d = node("u://d", &[]);
        let b = node("u://b", &[&d]);
        let c = node("u://c", &[&d]);
        let a = node("u://a", &[&b, &c]);
        let report = walk(&[&a], &[&a, &b, &c, &d], 6, DEFAULT_NODE_CAP).await;
        assert!(report.verified, "a diamond must verify: {:?}", report.nodes);
        assert_eq!(report.nodes.len(), 4, "and the shared node is walked once");
    }

    #[tokio::test]
    async fn depth_cap_is_enforced() {
        let c = node("u://c", &[]);
        let b = node("u://b", &[&c]);
        let a = node("u://a", &[&b]);
        // Cap of 2 admits a and b (paths of length 1 and 2), refuses c (length 3).
        let report = walk(&[&a], &[&a, &b, &c], 2, DEFAULT_NODE_CAP).await;
        assert!(!report.verified);
        assert_eq!(reasons(&report), [RefUnverifiable::DepthExceeded]);
    }

    #[tokio::test]
    async fn a_node_at_the_depth_cap_is_admitted() {
        let a = node("u://a", &[]);
        let report = walk(&[&a], &[&a], 1, 1).await;
        assert!(
            report.verified,
            "a path equal to the cap is within the limit"
        );
        assert_eq!(report.nodes.len(), 1);
        assert_eq!(report.nodes[0].path, ["u://a"]);
    }

    #[tokio::test]
    async fn node_cap_is_enforced_for_wide_graphs() {
        let leaves: Vec<Node> = (0..3).map(|i| node(&format!("u://c{i}"), &[])).collect();
        let leaves: Vec<&Node> = leaves.iter().collect();
        // A shallow but too-wide tree: the cap of 2 refuses the third node.
        let report = walk(&leaves, &leaves, 6, 2).await;
        assert!(!report.verified);
        assert_eq!(reasons(&report), [RefUnverifiable::NodeCapExceeded]);
    }

    /// A URI reached a second time is skipped only when it carries the same pin.
    /// One that pins something else is a claim the first fetch contradicts, so it
    /// is an integrity failure, not a duplicate.
    #[tokio::test]
    async fn a_uri_referenced_with_two_different_pins_is_a_hash_mismatch() {
        let c = node("u://c", &[]);
        let another = stating("u://c", json!([c.cited()]));
        let report = walk(&[&c, &another], &[&c], 6, DEFAULT_NODE_CAP).await;
        assert!(!report.verified);
        assert_eq!(report.nodes.len(), 2, "{:?}", report.nodes);
        assert_eq!(report.nodes[1].reason, Some(RefUnverifiable::HashMismatch));
    }

    /// A node listing more children than `MAX_CHILDREN_PER_NODE` is refused before
    /// any child is copied or queued; one listing exactly that many is walked.
    #[tokio::test]
    async fn a_node_with_more_than_256_children_is_refused_and_256_are_walked() {
        async fn wide(count: usize) -> TreeReport {
            let leaves: Vec<Node> = (0..count)
                .map(|i| node(&format!("u://leaf{i}"), &[]))
                .collect();
            let root = node("u://root", &leaves.iter().collect::<Vec<_>>());
            let online: Vec<&Node> = leaves.iter().chain([&root]).collect();
            walk(&[&root], &online, 6, 10_000).await
        }

        let report = wide(MAX_CHILDREN_PER_NODE + 1).await;
        assert!(!report.verified);
        assert_eq!(report.nodes.len(), 1, "no child may be queued");
        assert_eq!(
            report.nodes[0].reason,
            Some(RefUnverifiable::NodeCapExceeded)
        );

        let report = wide(MAX_CHILDREN_PER_NODE).await;
        assert!(report.verified, "{:?}", report.nodes.first());
        assert_eq!(report.nodes.len(), MAX_CHILDREN_PER_NODE + 1);
    }

    /// The walk ended at the report cap: the report is no larger than that and its
    /// last entry, which says so, and it does not verify.
    fn assert_ended_at_the_report_cap(report: &TreeReport, what: &str) {
        let last = report.nodes.last().expect("an entry");
        let size = serde_json::to_vec(report)
            .expect("a report serializes")
            .len();
        assert!(
            size <= MAX_REPORT_BYTES + path_cost(&last.path),
            "{what}: a report of {size} bytes"
        );
        assert!(
            size > MAX_REPORT_BYTES / 4,
            "{what}: only {size} bytes, so the cap was not what ended it"
        );
        assert_eq!(
            last.reason,
            Some(RefUnverifiable::NodeCapExceeded),
            "{what}"
        );
        assert!(!report.verified, "{what}");
    }

    /// `count` references that name nothing which exists, below `under`.
    fn ghosts(under: &str, count: usize) -> Value {
        (0..count)
            .map(|i| json!({ "uri": format!("{under}/{i}"), "publicJwsHash": "00" }))
            .collect()
    }

    /// 🚨 A few hundred kilobytes from a supplier do not become a report of hundreds
    /// of megabytes.
    ///
    /// The address of a component is the supplier's to choose, and every entry
    /// below it repeats it. Here one address of 60 KB has 40 components, and each of
    /// those lists 40 more: 1,600 entries that all carry the long one, about 100 MB
    /// in the report, and the same again in the queue.
    #[tokio::test]
    async fn a_long_address_is_not_repeated_without_a_limit() {
        let modules: Vec<Node> = (0..40)
            .map(|m| stating(&format!("u://module{m}"), ghosts(&format!("u://{m}"), 40)))
            .collect();
        let long = format!("u://pack/{}", "a".repeat(60_000));
        let pack = node(&long, &modules.iter().collect::<Vec<_>>());
        let online: Vec<&Node> = modules.iter().chain([&pack]).collect();
        let sent: usize = online.iter().map(|n| n.body.to_string().len()).sum();
        assert!(sent < 512 * 1024, "the supplier sends {sent} bytes");

        for node_cap in [10, 10_000] {
            let report = walk(&[&pack], &online, 6, node_cap).await;
            assert_ended_at_the_report_cap(&report, &format!("{node_cap} nodes"));
        }
        let report = walk(&[&pack], &online, 2, 10_000).await;
        assert_ended_at_the_report_cap(&report, "too deep");
    }

    /// The process's peak resident memory, in KiB. A high-water mark, so a test sees
    /// growth past what the process had reached; each runs in its own under nextest.
    #[cfg(target_os = "linux")]
    fn peak_resident_kib() -> u64 {
        std::fs::read_to_string("/proc/self/status")
            .expect("procfs is readable")
            .lines()
            .find_map(|line| line.strip_prefix("VmHWM:"))
            .and_then(|value| value.trim().trim_end_matches("kB").trim().parse().ok())
            .expect("VmHWM is reported")
    }

    /// What waits to be walked is not in the report, so the report cap does not hold
    /// it: each waiting component had a copy of the path to its parent. Here 4,000
    /// wait below an address of 60 KB, which was about 240 MB.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn waiting_components_do_not_each_copy_the_path_above_them() {
        let modules: Vec<Node> = (0..40)
            .map(|m| stating(&format!("u://module{m}"), ghosts(&format!("u://{m}"), 100)))
            .collect();
        let long = format!("u://pack/{}", "a".repeat(60_000));
        let pack = node(&long, &modules.iter().collect::<Vec<_>>());
        let online: Vec<&Node> = modules.iter().chain([&pack]).collect();

        let before = peak_resident_kib();
        let report = walk(&[&pack], &online, 6, DEFAULT_NODE_CAP).await;
        let grown_mib = peak_resident_kib().saturating_sub(before) / 1024;

        assert_ended_at_the_report_cap(&report, "waiting");
        assert!(grown_mib < 64, "the walk took {grown_mib} MiB");
    }

    /// Entries that are no reference carry the address of the node that listed them.
    ///
    /// The address counts as JSON writes it: a quote takes two bytes there, and a
    /// control character six.
    #[tokio::test]
    async fn malformed_entries_below_a_long_address_are_limited_too() {
        for filler in ["a", "\"", "\\", "\n", "\u{1}"] {
            let long = format!("u://pack/{}", filler.repeat(60_000));
            let pack = stating(&long, json!(vec![1; MAX_CHILDREN_PER_NODE]));
            let after = node("u://after", &[]);

            let report = walk(&[&pack, &after], &[&pack, &after], 6, DEFAULT_NODE_CAP).await;

            assert_ended_at_the_report_cap(&report, &format!("malformed, {filler:?}"));
        }
    }

    #[test]
    fn an_address_counts_as_the_serializer_writes_it() {
        for text in (0..=0x7F_u8).map(char::from).chain(['é', '電', '🔋']) {
            let text = text.to_string();
            let written = serde_json::to_string(&text).expect("a string serializes");
            assert_eq!(json_len(&text), written.len() - 2, "{text:?}");
        }
    }

    /// What waits is limited before it is in the report. Here 20 components each list
    /// 100 more, with 5 MB of addresses, or of pins, between them, and none of the
    /// 2,000 is fetched.
    #[tokio::test]
    async fn the_references_waiting_to_be_walked_are_limited() {
        let long = "a".repeat(2_500);
        for (what, uri, pin) in [("addresses", long.as_str(), "00"), ("pins", "", &long)] {
            let modules: Vec<Node> = (0..20)
                .map(|m| {
                    let listed = (0..100)
                        .map(|i| json!({ "uri": format!("u://{m}/{i}/{uri}"), "publicJwsHash": pin }))
                        .collect();
                    stating(&format!("u://module{m}"), listed)
                })
                .collect();
            let modules: Vec<&Node> = modules.iter().collect();

            let report = walk(&modules, &modules, 6, DEFAULT_NODE_CAP).await;

            let (last, walked) = report.nodes.split_last().expect("an entry");
            assert!(!report.verified, "{what}");
            assert_eq!(
                last.reason,
                Some(RefUnverifiable::NodeCapExceeded),
                "{what}"
            );
            assert_eq!(last.path.len(), 2, "{what}: the reference that did not fit");
            assert_eq!(walked.len(), 17, "{what}: the modules read until then");
            assert!(walked.iter().all(|n| n.verified), "{what}");
        }
    }

    /// Short addresses take room as well: an entry is more than the text of its path.
    /// These 64,000 have half a megabyte of address and are 6 MB as a report.
    #[tokio::test]
    async fn a_flood_of_short_addresses_is_limited_too() {
        let modules: Vec<Node> = (0..250)
            .map(|m| {
                let own = format!("u:{m}");
                stating(&own, ghosts(&own, MAX_CHILDREN_PER_NODE))
            })
            .collect();
        let modules: Vec<&Node> = modules.iter().collect();

        let report = walk(&modules, &modules, 6, DEFAULT_NODE_CAP).await;

        assert_ended_at_the_report_cap(&report, "short addresses");
    }

    /// The largest tree the other two caps admit, with addresses of 2 KB, is walked in
    /// full: 256 nodes, all but five of them at the deepest level.
    #[tokio::test]
    async fn a_full_tree_with_long_ordinary_addresses_is_walked_whole() {
        const DEPTH: usize = 6;
        let address = |name: String| format!("u://{name}/{}", "a".repeat(2_048 - 32));
        let leaves: Vec<Node> = (0..DEFAULT_NODE_CAP - (DEPTH - 1))
            .map(|i| node(&address(format!("leaf{i}")), &[]))
            .collect();
        let mut above = vec![node(
            &address("5".into()),
            &leaves.iter().collect::<Vec<_>>(),
        )];
        for level in (1..DEPTH - 1).rev() {
            let below = above.last().expect("a level");
            above.push(node(&address(level.to_string()), &[below]));
        }
        let root = above.last().expect("the top");
        let online: Vec<&Node> = leaves.iter().chain(&above).collect();

        let report = walk(&[root], &online, DEPTH, DEFAULT_NODE_CAP).await;

        assert!(report.verified, "{:?}", reasons(&report));
        assert_eq!(report.nodes.len(), DEFAULT_NODE_CAP);
        assert_eq!(report.nodes.last().expect("a leaf").path.len(), DEPTH);
    }

    #[tokio::test]
    async fn unpublished_child_fails_closed() {
        // A child that fetches but carries no publicJwsSignature (e.g. a draft)
        // is not verifiable and must fail closed, never pass by omission.
        let mut c = node("u://c", &[]);
        c.body = json!({ "id": "x" });
        let report = walk(&[&c], &[&c], 6, DEFAULT_NODE_CAP).await;
        assert!(!report.verified);
        assert_eq!(report.nodes[0].reason, Some(RefUnverifiable::NotPublished));
    }

    #[tokio::test]
    async fn malformed_component_ref_is_surfaced_not_dropped() {
        // A verified node whose signed list holds an entry that is no reference.
        let a = stating("u://a", json!([{ "not": "a ref" }]));
        let report = walk(&[&a], &[&a], 6, DEFAULT_NODE_CAP).await;
        assert!(!report.verified, "a malformed child ref must fail the tree");
        let bad = report
            .nodes
            .iter()
            .find(|n| !n.verified)
            .expect("a broken node");
        assert_eq!(bad.reason, Some(RefUnverifiable::MalformedRef));
        assert_eq!(bad.path, vec!["u://a", "componentRefs[0]"]);
    }

    #[tokio::test]
    async fn a_signed_component_list_that_is_not_a_list_is_not_an_empty_one() {
        for listed in [json!({ "uri": "u://cell" }), json!("none"), Value::Null] {
            let a = stating("u://a", listed.clone());
            let report = walk(&[&a], &[&a], 6, DEFAULT_NODE_CAP).await;
            assert_eq!(
                reasons(&report),
                [RefUnverifiable::MalformedRef],
                "{listed}"
            );
        }
    }

    // ── Signatures ──────────────────────────────────────────────────────────

    const MAKER: &str = "did:web:maker.example";

    fn key(seed: u8) -> SigningKey {
        SigningKey::from_bytes(&[seed; 32])
    }

    fn b64(bytes: &[u8]) -> String {
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
    }

    /// The `kid` that names `key` in the document of `did`.
    fn kid_of(did: &str, key: &SigningKey) -> String {
        let public = dpp_crypto::jws::PublicKey::from_bytes(
            dpp_crypto::jws::KeyAlgorithm::Ed25519,
            key.verifying_key().as_bytes(),
        )
        .expect("an Ed25519 key");
        format!("{did}#{}", public.thumbprint_uri())
    }

    /// The DID document of `did`, listing `key` to assert with.
    fn document(did: &str, key: &SigningKey) -> Value {
        let id = kid_of(did, key);
        json!({
            "id": did,
            "verificationMethod": [{
                "id": id,
                "type": "JsonWebKey",
                "controller": did,
                "publicKeyJwk": {
                    "kty": "OKP",
                    "crv": "Ed25519",
                    "x": b64(key.verifying_key().as_bytes()),
                },
            }],
            "assertionMethod": [id],
        })
    }

    /// A component with no components of its own, signed by `key` under `header`.
    fn signed_under(uri: &str, header: &Value, key: &SigningKey) -> Node {
        let view = json!({ "id": uri });
        let input = format!(
            "{}.{}",
            b64(header.to_string().as_bytes()),
            b64(view.to_string().as_bytes())
        );
        let proof = format!("{input}.{}", b64(&key.sign(input.as_bytes()).to_bytes()));
        let mut body = view;
        body["publicJwsSignature"] = json!(proof);
        Node {
            uri: uri.to_owned(),
            proof,
            body,
        }
    }

    fn signed_by(uri: &str, did: &str, key: &SigningKey) -> Node {
        signed_under(
            uri,
            &json!({ "alg": "EdDSA", "kid": kid_of(did, key) }),
            key,
        )
    }

    /// Walks `components` as the roots, against the documents in `published`, and
    /// says which issuers were asked.
    async fn judged(components: &[&Node], published: &[Value]) -> (TreeReport, Vec<String>) {
        judged_from(components, published, published).await
    }

    /// The same, where the copies `held` are older than what is `published` now.
    async fn judged_from(
        components: &[&Node],
        held: &[Value],
        published: &[Value],
    ) -> (TreeReport, Vec<String>) {
        let roots: Vec<ComponentRef> = components.iter().map(|n| n.as_root()).collect();
        let asked = RefCell::new(Vec::new());
        let report = verify_tree(
            &roots,
            fetcher(components),
            |did: String, now: bool| {
                asked.borrow_mut().push(did.clone());
                let documents = if now { published } else { held };
                ready(documents.iter().find(|d| d["id"] == did.as_str()).cloned())
            },
            6,
            10_000,
        )
        .await;
        (report, asked.into_inner())
    }

    fn assert_signature(report: &TreeReport, expected: SignatureStatus, signer: Option<&str>) {
        assert_eq!(report.nodes.len(), 1, "{:?}", report.nodes);
        let node = &report.nodes[0];
        assert!(node.verified, "the pin matched: {node:?}");
        assert_eq!(node.signature, Some(expected), "{node:?}");
        assert_eq!(node.signed_by.as_deref(), signer, "{node:?}");
        assert_eq!(report.signatures, Some(expected));
        assert_eq!(report.verified, expected != SignatureStatus::Invalid);
    }

    #[tokio::test]
    async fn a_signature_under_the_key_its_issuer_lists_is_valid() {
        let cell = signed_by("u://cell", MAKER, &key(1));
        let (report, _) = judged(&[&cell], &[document(MAKER, &key(1))]).await;
        assert_signature(&report, SignatureStatus::Valid, Some(MAKER));
    }

    /// The pin is that of the altered proof, so only the signature is wrong.
    #[tokio::test]
    async fn an_altered_signature_under_a_matching_pin_is_invalid() {
        let mut cell = signed_by("u://cell", MAKER, &key(1));
        let input = cell.proof.rsplit_once('.').expect("three parts").0;
        cell.proof = format!("{input}.{}", b64(&[7; 64]));
        cell.body["publicJwsSignature"] = json!(cell.proof);
        let (report, _) = judged(&[&cell], &[document(MAKER, &key(1))]).await;
        assert_signature(&report, SignatureStatus::Invalid, Some(MAKER));
    }

    #[tokio::test]
    async fn a_key_the_issuer_does_not_list_is_invalid() {
        let cell = signed_by("u://cell", MAKER, &key(2));
        let (report, _) = judged(&[&cell], &[document(MAKER, &key(1))]).await;
        assert_signature(&report, SignatureStatus::Invalid, Some(MAKER));
    }

    /// The copy held is from before the issuer changed its key. It is read again,
    /// once for all that issuer signed.
    #[tokio::test]
    async fn a_key_newer_than_the_held_copy_is_looked_up_again() {
        let cells: Vec<Node> = (0..3)
            .map(|i| signed_by(&format!("u://cell{i}"), MAKER, &key(2)))
            .collect();
        let cells: Vec<&Node> = cells.iter().collect();
        let old = [document(MAKER, &key(1))];

        let (report, asked) = judged_from(&cells, &old, &[document(MAKER, &key(2))]).await;
        assert_eq!(report.signatures, Some(SignatureStatus::Valid));
        assert_eq!(asked, [MAKER, MAKER]);

        // It cannot be read now, so nobody knows whether the key is listed.
        let (report, asked) = judged_from(&cells, &old, &[]).await;
        assert_eq!(report.signatures, Some(SignatureStatus::Unconfirmed));
        assert_eq!(asked, [MAKER, MAKER]);

        // It does not list the key now either.
        let (report, asked) = judged_from(&cells, &old, &old).await;
        assert_eq!(report.signatures, Some(SignatureStatus::Invalid));
        assert_eq!(asked, [MAKER, MAKER]);
    }

    /// An issuer may put a new key under the name of the old one. The held copy then
    /// lists the name, and the signature does not verify under what it holds.
    #[tokio::test]
    async fn a_key_replaced_under_its_own_name_is_looked_up_again() {
        let kid = format!("{MAKER}#key-1");
        let listing = |key: &SigningKey| {
            let mut document = document(MAKER, key);
            document["verificationMethod"][0]["id"] = json!(kid);
            document["assertionMethod"] = json!([kid]);
            document
        };
        let cell = signed_under("u://cell", &json!({ "alg": "EdDSA", "kid": kid }), &key(2));

        let (report, asked) = judged_from(&[&cell], &[listing(&key(1))], &[listing(&key(2))]).await;
        assert_signature(&report, SignatureStatus::Valid, Some(MAKER));
        assert_eq!(asked, [MAKER, MAKER]);

        let (report, _) = judged(&[&cell], &[listing(&key(1))]).await;
        assert_signature(&report, SignatureStatus::Invalid, Some(MAKER));
    }

    /// An address that serves something else has not said anything about the key.
    #[tokio::test]
    async fn what_is_not_the_issuers_document_leaves_the_signature_unconfirmed() {
        let cell = signed_by("u://cell", MAKER, &key(1));
        for served in [
            json!({ "error": "not found" }),
            document("did:web:other.example", &key(1)),
        ] {
            let report = verify_tree(
                &[cell.as_root()],
                fetcher(&[&cell]),
                |_: String, _: bool| ready(Some(served.clone())),
                6,
                10,
            )
            .await;
            assert_signature(&report, SignatureStatus::Unconfirmed, Some(MAKER));
        }
    }

    #[tokio::test]
    async fn a_kid_naming_one_issuer_and_the_key_of_another_is_not_valid() {
        let other = "did:web:other.example";
        let public = kid_of(other, &key(2));
        let fragment = public.split_once('#').expect("a fragment").1;
        let cell = signed_under(
            "u://cell",
            &json!({ "alg": "EdDSA", "kid": format!("{MAKER}#{fragment}") }),
            &key(2),
        );
        let published = [document(MAKER, &key(1)), document(other, &key(2))];
        let (report, _) = judged(&[&cell], &published).await;
        assert_signature(&report, SignatureStatus::Invalid, Some(MAKER));
    }

    #[tokio::test]
    async fn an_issuer_that_cannot_be_read_leaves_the_signature_unconfirmed() {
        let cell = signed_by("u://cell", MAKER, &key(1));
        let (report, asked) = judged(&[&cell], &[]).await;
        assert_signature(&report, SignatureStatus::Unconfirmed, Some(MAKER));
        assert_eq!(asked, [MAKER]);
    }

    #[tokio::test]
    async fn a_proof_that_names_no_did_web_is_unconfirmed_and_asks_nobody() {
        for header in [
            json!({ "alg": "EdDSA" }),
            json!({ "alg": "EdDSA", "kid": "key-1" }),
            json!({ "alg": "EdDSA", "kid": "did:key:z6Mk#z6Mk" }),
        ] {
            let cell = signed_under("u://cell", &header, &key(1));
            let (report, asked) = judged(&[&cell], &[document(MAKER, &key(1))]).await;
            assert_signature(&report, SignatureStatus::Unconfirmed, None);
            assert!(asked.is_empty(), "{header}: {asked:?}");
        }
    }

    #[tokio::test]
    async fn an_algorithm_this_build_does_not_verify_is_unconfirmed() {
        let cell = signed_under(
            "u://cell",
            &json!({ "alg": "RS256", "kid": kid_of(MAKER, &key(1)) }),
            &key(1),
        );
        let (report, _) = judged(&[&cell], &[document(MAKER, &key(1))]).await;
        assert_signature(&report, SignatureStatus::Unconfirmed, Some(MAKER));
    }

    #[tokio::test]
    async fn the_33rd_issuer_is_not_asked_and_is_unconfirmed() {
        let did = |i: usize| format!("did:web:maker{i}.example");
        let cells: Vec<Node> = (0..33)
            .map(|i| signed_by(&format!("u://cell{i}"), &did(i), &key(1)))
            .collect();
        // One more of the first issuer, after the limit: its document is at hand.
        let again = signed_by("u://again", &did(0), &key(1));
        let components: Vec<&Node> = cells.iter().chain([&again]).collect();
        let published: Vec<Value> = (0..33).map(|i| document(&did(i), &key(1))).collect();

        let (report, asked) = judged(&components, &published).await;

        assert_eq!(asked.len(), 32);
        let answers: Vec<_> = report.nodes.iter().map(|n| n.signature).collect();
        assert_eq!(answers[..32], vec![Some(SignatureStatus::Valid); 32]);
        assert_eq!(answers[32], Some(SignatureStatus::Unconfirmed));
        assert_eq!(answers[33], Some(SignatureStatus::Valid));
        assert_eq!(report.signatures, Some(SignatureStatus::Unconfirmed));
        assert!(report.verified, "unconfirmed does not fail the tree");
    }

    #[tokio::test]
    async fn one_issuer_is_asked_once_whether_or_not_it_answers() {
        let cells: Vec<Node> = (0..5)
            .map(|i| signed_by(&format!("u://cell{i}"), MAKER, &key(1)))
            .collect();
        let cells: Vec<&Node> = cells.iter().collect();
        for published in [vec![document(MAKER, &key(1))], Vec::new()] {
            let (report, asked) = judged(&cells, &published).await;
            assert_eq!(report.nodes.len(), 5);
            assert_eq!(asked, [MAKER], "published: {}", published.len());
        }
    }

    #[tokio::test]
    async fn the_report_states_the_worst_signature_answer() {
        let good = signed_by("u://good", MAKER, &key(1));
        let silent = signed_by("u://silent", "did:web:silent.example", &key(1));
        let bad = signed_by("u://bad", MAKER, &key(2));
        let published = [document(MAKER, &key(1))];

        let (report, _) = judged(&[&good, &silent], &published).await;
        assert_eq!(report.signatures, Some(SignatureStatus::Unconfirmed));
        assert!(report.verified);

        let (report, _) = judged(&[&silent, &bad, &good], &published).await;
        assert_eq!(report.signatures, Some(SignatureStatus::Invalid));
        assert!(!report.verified);
        assert!(report.nodes.iter().all(|n| n.verified), "the pins matched");
    }

    /// A node whose components cannot be read still had its pin match, and one
    /// whose pin did not match has no signature to speak of.
    #[tokio::test]
    async fn only_a_node_whose_pin_matched_has_a_signature() {
        let odd = stating("u://odd", json!("none"));
        let moved = signed_by("u://moved", MAKER, &key(1));
        let mut roots = [odd.as_root(), moved.as_root()];
        roots[1].reference.public_jws_hash = "00".into();
        let report = verify_tree(
            &roots,
            fetcher(&[&odd, &moved]),
            no_issuers,
            6,
            DEFAULT_NODE_CAP,
        )
        .await;
        assert_eq!(
            report.nodes[0].signature,
            Some(SignatureStatus::Unconfirmed)
        );
        assert_eq!(report.nodes[1].signature, None);
        assert_eq!(report.nodes[1].signed_by, None);

        let (report, _) = judged(&[], &[]).await;
        assert_eq!(report.signatures, None);
    }

    /// 🚨 A `kid` is the supplier's to choose too, and it is in the report.
    #[tokio::test]
    async fn long_issuer_names_count_towards_the_report_limit() {
        let cells: Vec<Node> = (0..100)
            .map(|i| {
                let did = format!("did:web:maker.example:{i}{}", ":a".repeat(30_000));
                signed_by(&format!("u://cell{i}"), &did, &key(1))
            })
            .collect();
        let cells: Vec<&Node> = cells.iter().collect();

        let (report, _) = judged(&cells, &[]).await;

        assert_ended_at_the_report_cap(&report, "long issuer names");
        assert!(report.nodes.len() < 100);
    }

    /// One `kid` longer than the whole report gets no entry of its own size.
    #[tokio::test]
    async fn a_kid_longer_than_the_report_does_not_get_past_the_limit() {
        let did = format!("did:web:maker.example:{}", "a".repeat(MAX_REPORT_BYTES));
        let cell = signed_by("u://cell", &did, &key(1));
        let after = signed_by("u://after", MAKER, &key(1));

        let (report, asked) = judged(&[&cell, &after], &[]).await;

        assert_eq!(reasons(&report), [RefUnverifiable::NodeCapExceeded]);
        assert_eq!(report.nodes.len(), 1);
        assert!(serde_json::to_vec(&report).expect("serializes").len() < 1024);
        assert!(asked.is_empty());
    }
}
