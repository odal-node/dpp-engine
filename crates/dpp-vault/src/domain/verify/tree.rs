//! Recursive verification of a passport's component tree (its bill of materials).
//!
//! Walks `component_refs` downward from a root, fetching each node and checking
//! its pin exactly as the single-hop [`super::verify_ref`] does — but keeping the
//! fetched body so it can recurse into that node's own components. Fails closed
//! on every ambiguity and bounds itself two ways so a hostile or malformed graph
//! can't turn one request into an unbounded fetch storm:
//!
//! - a **depth cap** on the path length from the root, and
//! - a **node cap** on the total nodes fetched per call — independent of depth,
//!   so a shallow-but-very-wide graph is bounded too.
//!
//! Per-node verification is the same hash-pin integrity check as `verify_ref`
//! (see that module for why cryptographic signature-verify is deferred): a change
//! to any node's signed public view breaks its pin and is named here, with the
//! path from the root to the broken node. A node's components are read from that
//! signed view, the payload of the pinned proof, and never from the body the proof
//! came in, which no pin covers. Cycle detection is *path-based* — a
//! node reappearing among its own ancestors is a cycle, but a shared
//! sub-assembly reached by two distinct paths (a diamond) is not.

use std::collections::{HashMap, VecDeque};

use dpp_domain::passport::{ComponentRef, PassportRef};
use serde::Serialize;
use serde_json::Value;

use super::jws::decode_payload_bytes;
use super::reference::{RefUnverifiable, public_jws_hash};

/// Most `componentRefs` one node may list. Each child is queued with a copy of its
/// ancestry, so this bounds the work a single response can cause.
const MAX_CHILDREN_PER_NODE: usize = 256;

/// The default cap on total nodes fetched per [`verify_tree`] call.
pub const DEFAULT_NODE_CAP: usize = 256;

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
}

/// The aggregate result of walking a passport's component tree.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TreeReport {
    /// `true` iff every visited node verified.
    pub verified: bool,
    /// One entry per visited node, in breadth-first walk order.
    pub nodes: Vec<NodeReport>,
}

/// Recursively verify the component tree rooted at `root_refs` (a passport's
/// `component_refs`). `fetch` returns the JSON at a URL or `Err(())`; production
/// wires the SSRF-guarded fetch, tests wire a fixture map.
pub async fn verify_tree<F, Fut>(
    root_refs: &[ComponentRef],
    fetch: F,
    depth_cap: usize,
    node_cap: usize,
) -> TreeReport
where
    F: Fn(String) -> Fut,
    Fut: std::future::Future<Output = Result<Value, ()>>,
{
    let mut nodes = Vec::new();
    // The pin each URI was first referenced with.
    let mut pins: HashMap<String, String> = HashMap::new();
    // Only the reference is walked: `quantity` and `role` qualify an edge, and
    // neither changes which node is fetched or what its pin must match.
    let mut queue: VecDeque<(PassportRef, Vec<String>)> = root_refs
        .iter()
        .map(|c| (c.reference.clone(), Vec::new()))
        .collect();
    let mut fetched = 0usize;

    while let Some((reference, parent_path)) = queue.pop_front() {
        let mut path = parent_path.clone();
        path.push(reference.uri.clone());

        if path.len() > depth_cap {
            nodes.push(fail(path, RefUnverifiable::DepthExceeded));
            continue;
        }
        // A node among its own ancestors is a cycle (fail closed). A node reached
        // again by a *different* path (a diamond) is deduped, not failed.
        if parent_path.contains(&reference.uri) {
            nodes.push(fail(path, RefUnverifiable::Cycle));
            continue;
        }
        // A URI reached again is the same node, but only the pin it was first
        // checked against is the one the graph states. A second reference that pins
        // something else is an integrity failure, not a duplicate to skip.
        match pins.get(&reference.uri) {
            Some(pinned) if *pinned == reference.public_jws_hash => continue,
            Some(_) => {
                nodes.push(fail(path, RefUnverifiable::HashMismatch));
                continue;
            }
            None => {
                pins.insert(reference.uri.clone(), reference.public_jws_hash.clone());
            }
        }
        if fetched >= node_cap {
            nodes.push(fail(path, RefUnverifiable::NodeCapExceeded));
            continue;
        }
        fetched += 1;

        match verify_and_children(&reference, &fetch).await {
            Ok((children, malformed)) => {
                nodes.push(NodeReport {
                    path: path.clone(),
                    verified: true,
                    reason: None,
                });
                // A malformed child ref lives in this node's *signed* content, so
                // surface it (fail closed) with the path to the offending index —
                // never silently drop it.
                for i in malformed {
                    let mut p = path.clone();
                    p.push(format!("componentRefs[{i}]"));
                    nodes.push(fail(p, RefUnverifiable::MalformedRef));
                }
                for child in children {
                    queue.push_back((child, path.clone()));
                }
            }
            Err(reason) => nodes.push(fail(path, reason)),
        }
    }

    TreeReport {
        verified: nodes.iter().all(|n| n.verified),
        nodes,
    }
}

fn fail(path: Vec<String>, reason: RefUnverifiable) -> NodeReport {
    NodeReport {
        path,
        verified: false,
        reason: Some(reason),
    }
}

/// Fetch one node, check its pin, and return its component children on success,
/// alongside the indices of any `componentRefs` entries that were **not**
/// well-formed references (so the caller can surface them rather than drop them).
///
/// The children are those of the signed view. A `componentRefs` there that is not a list
/// is refused, not read as an empty one.
async fn verify_and_children<F, Fut>(
    reference: &PassportRef,
    fetch: &F,
) -> Result<(Vec<PassportRef>, Vec<usize>), RefUnverifiable>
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
    let signed: Value = decode_payload_bytes(jws)
        .ok()
        .and_then(|payload| serde_json::from_slice(&payload).ok())
        .ok_or(RefUnverifiable::NotPublished)?;
    let mut children = Vec::new();
    let mut malformed = Vec::new();
    if let Some(listed) = signed.get("componentRefs") {
        let arr = listed.as_array().ok_or(RefUnverifiable::MalformedRef)?;
        // Every child is copied with its whole ancestry and queued, so a peer's
        // array is bounded before any of it is copied. A node with more children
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

    use base64::Engine as _;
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
        verify_tree(&roots, fetcher(online), depth, cap).await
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
}
