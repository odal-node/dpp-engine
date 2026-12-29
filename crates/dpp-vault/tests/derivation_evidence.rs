#![cfg(feature = "integration-tests")]
//! Evidence for a `derivedFrom` edge: the route that attaches a document to one,
//! and what the lint says about each edge, over real PostgreSQL.
//!
//! An edge is named by its predecessor and its operation. What backs it is a
//! transfer of responsibility or a waste handover recorded on the predecessor,
//! or a document the operator supplies, and the last of these is only that.

mod helpers;

use chrono::Utc;
use dpp_dal::pg::{PgTransferRepo, sqlx};
use dpp_domain::{
    operator::ResponsibleOperator,
    passport::PassportId,
    transfer::{TransferChain, TransferReason, TransferRecord},
};
use dpp_types::{TransferStore, unsold_goods::EVIDENCE_FILE_MAX_BYTES};
use helpers::{
    PgContainer, TestClient, make_jwt, make_jwt_scoped, seed_complete_operator, send_checked,
    start_postgres, start_vault, start_vault_failing_signer,
};
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use uuid::Uuid;

const OPERATOR: &str = "00000000-0000-0000-0000-000000000078";
/// The DID the harness's signer gives this node.
const OWN_DID: &str = "did:web:test.mock";

const UNBACKED: &str = "lineage.derivation_unbacked";
const SUPPLIED: &str = "lineage.derivation_supplied_document_only";
const UNVERIFIABLE: &str = "lineage.derivation_unverifiable";

/// A predecessor no passport on this node is.
const ELSEWHERE: &str = "https://id.other.example/dpp/opaque-slug";

struct Setup {
    pg: PgContainer,
    base: String,
    client: TestClient,
    write: String,
}

async fn setup() -> Setup {
    let pg = start_postgres().await;
    let base = start_vault(pg.dal.clone()).await;
    seed_complete_operator(&pg.dal).await;
    Setup {
        client: TestClient::new(&base, make_jwt(OPERATOR)),
        write: make_jwt_scoped(OPERATOR, "write"),
        base,
        pg,
    }
}

/// What a citation of `uri` pins: the public signature of a passport this node
/// published, and a made-up hash for anything else.
async fn pin(s: &Setup, uri: &str) -> String {
    let id = uri.rsplit('/').next().expect("a last segment");
    if Uuid::parse_str(id).is_err() {
        return "a".repeat(64);
    }
    let cited = get(s, id).await;
    let jws = cited["publicJwsSignature"].as_str().expect("published");
    hex::encode(Sha256::digest(jws.as_bytes()))
}

fn body(edges: &[(&str, &str, String)]) -> Value {
    let edges: Vec<Value> = edges
        .iter()
        .map(|(uri, operation, pin)| {
            json!({
                "reference": {"uri": uri, "publicJwsHash": pin},
                "operation": operation,
            })
        })
        .collect();
    let mut body = json!({
        "productName": "Derived Passport",
        "manufacturer": {"name": "Acme Co", "address": "Test City"},
        "productGroupData": {
            "productGroup": "textile",
            "productIdentifier": {"scheme": "gs1", "gtin": "09506000134352"},
            "fibreComposition": [
                {"fibre": "cotton", "pct": 95.0},
                {"fibre": "elastane", "pct": 5.0}
            ],
            "countryOfOrigin": "GB",
            "careInstructions": "Wash at 30 degrees",
            "chemicalComplianceStandard": "OEKO-TEX 100"
        }
    });
    if !edges.is_empty() {
        body["derivedFrom"] = Value::Array(edges);
    }
    body
}

async fn json_of(response: reqwest::Response, status: u16) -> Value {
    let got = response.status().as_u16();
    let text = response.text().await.expect("a body");
    assert_eq!(got, status, "{text}");
    serde_json::from_str(&text).expect("a JSON body")
}

async fn create(s: &Setup, edges: &[(&str, &str)]) -> Value {
    let mut pinned = Vec::new();
    for (uri, operation) in edges {
        pinned.push((*uri, *operation, pin(s, uri).await));
    }
    json_of(s.client.post_json("/api/v1/dpp", body(&pinned)).await, 201).await
}

fn id_of(passport: &Value) -> String {
    passport["id"].as_str().expect("an id").to_owned()
}

async fn publish(s: &Setup, id: &str) -> Value {
    let response = s
        .client
        .post_json(&format!("/api/v1/dpp/{id}/publish"), json!({}))
        .await;
    json_of(response, 200).await
}

/// A published passport to derive from, and the URI an edge names it by.
async fn predecessor(s: &Setup) -> (String, String) {
    let id = id_of(&create(s, &[]).await);
    publish(s, &id).await;
    let uri = uri_of(&id);
    (id, uri)
}

fn uri_of(id: &str) -> String {
    format!("https://id.example/dpp/{id}")
}

async fn amend(s: &Setup, id: &str) -> Value {
    let response = s
        .client
        .post_json(
            &format!("/api/v1/dpp/{id}/amend"),
            json!({"patch": {"productName": "Corrected"}}),
        )
        .await;
    json_of(response, 201).await
}

async fn get(s: &Setup, id: &str) -> Value {
    json_of(s.client.get(&format!("/api/v1/dpp/{id}")).await, 200).await
}

async fn relint(s: &Setup, id: &str) -> Value {
    let response = s
        .client
        .post_json(&format!("/api/v1/dpp/{id}/lint"), json!({}))
        .await;
    json_of(response, 200).await
}

/// The derivation findings of a passport, as `(code, severity)`.
fn findings(passport: &Value) -> Vec<(String, String)> {
    passport["lintResult"]["findings"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|f| {
            f["code"]
                .as_str()
                .is_some_and(|code| code.starts_with("lineage.derivation_"))
        })
        .map(|f| {
            (
                f["code"].as_str().unwrap().to_owned(),
                f["severity"].as_str().unwrap().to_owned(),
            )
        })
        .collect()
}

fn messages(passport: &Value) -> String {
    passport["lintResult"]["findings"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|f| f["message"].as_str())
        .collect::<Vec<_>>()
        .join(" | ")
}

fn one(code: &str, severity: &str) -> Vec<(String, String)> {
    vec![(code.to_owned(), severity.to_owned())]
}

fn form(
    predecessor: &str,
    operation: &str,
    document_type: &str,
    bytes: Vec<u8>,
) -> reqwest::multipart::Form {
    reqwest::multipart::Form::new()
        .text("predecessor", predecessor.to_owned())
        .text("operation", operation.to_owned())
        .text("documentType", document_type.to_owned())
        .part(
            "file",
            reqwest::multipart::Part::bytes(bytes).file_name("delivery-note.pdf"),
        )
}

async fn send(
    s: &Setup,
    token: &str,
    id: &str,
    form: reqwest::multipart::Form,
) -> reqwest::Response {
    send_checked(
        reqwest::Client::new()
            .post(format!("{}/api/v1/dpp/{id}/derivation-evidence", s.base))
            .bearer_auth(token)
            .multipart(form),
    )
    .await
}

async fn attach(s: &Setup, id: &str, uri: &str, operation: &str, bytes: &[u8]) -> Value {
    let response = send(
        s,
        &s.write,
        id,
        form(uri, operation, "deliveryNote", bytes.to_vec()),
    )
    .await;
    json_of(response, 201).await
}

async fn listed(s: &Setup, token: &str, id: &str) -> Vec<Value> {
    let response = TestClient::new(&s.base, token)
        .get(&format!("/api/v1/dpp/{id}/derivation-evidence"))
        .await;
    serde_json::from_value(json_of(response, 200).await).expect("a list")
}

/// The superuser, for what the app role may not do.
async fn admin(s: &Setup) -> sqlx::PgPool {
    sqlx::PgPool::connect(s.pg.admin_url())
        .await
        .expect("admin connect")
}

async fn count(s: &Setup, sql: &'static str) -> i64 {
    sqlx::query_scalar(sql)
        .fetch_one(s.pg.dal.pool())
        .await
        .expect("count")
}

fn operator(did: &str) -> ResponsibleOperator {
    serde_json::from_value(json!({
        "did": did,
        "name": "Test Operator",
        "role": "distributor",
        "country": "DE"
    }))
    .expect("a responsible operator")
}

/// Record a handover on passport `id` in the node's own store, pending or completed.
async fn hand_over(s: &Setup, id: &str, reason: TransferReason, to: &str, complete: bool) {
    let passport_id = PassportId(Uuid::parse_str(id).expect("a UUID"));
    let from = operator("did:web:maker.example");
    let mut chain = TransferChain::new(passport_id, from.clone());
    chain
        .initiate_transfer(TransferRecord {
            transfer_id: Uuid::now_v7(),
            passport_id,
            from_operator: from,
            to_operator: operator(to),
            reason,
            from_signature: Some("test-signature".to_owned()),
            node_acceptance_attestation: None,
            initiated_at: Utc::now(),
            completed_at: None,
            rejected_at: None,
            cancelled_at: None,
            notes: None,
        })
        .expect("append the handover");
    if complete {
        chain
            .complete_pending("test-acceptance-attestation".to_owned())
            .expect("complete the handover");
    }
    PgTransferRepo::new(s.pg.dal.clone())
        .save_chain(&chain)
        .await
        .expect("store the chain");
}

// ─── What the lint says ───────────────────────────────────────────────────────

/// An edge with no evidence is a warning, on create, after an update and on a
/// re-check. A document turns it into a notice that says whose document it is.
#[tokio::test(flavor = "multi_thread")]
async fn an_edge_with_no_evidence_is_a_warning_and_a_document_makes_it_a_notice() {
    let s = setup().await;
    let (_, uri) = predecessor(&s).await;

    let created = create(&s, &[(&uri, "remanufacturing")]).await;
    let id = id_of(&created);
    assert_eq!(findings(&created), one(UNBACKED, "WARNING"));

    let updated = json_of(
        s.client
            .put_json(
                &format!("/api/v1/dpp/{id}"),
                json!({"productName": "Edited"}),
            )
            .await,
        200,
    )
    .await;
    assert_eq!(findings(&updated), one(UNBACKED, "WARNING"));
    assert_eq!(findings(&relint(&s, &id).await), one(UNBACKED, "WARNING"));

    attach(&s, &id, &uri, "remanufacturing", b"delivery note").await;

    // The draft's finding follows the attachment, without a re-check.
    let drafted = get(&s, &id).await;
    assert_eq!(findings(&drafted), one(SUPPLIED, "NOTICE"));
    let message = messages(&drafted);
    assert!(message.contains("the operator supplied"), "{message}");
    assert!(
        message.contains("nobody else stands behind it"),
        "{message}"
    );
    assert!(!message.to_lowercase().contains("substantiat"), "{message}");

    let updated = json_of(
        s.client
            .put_json(
                &format!("/api/v1/dpp/{id}"),
                json!({"productName": "Again"}),
            )
            .await,
        200,
    )
    .await;
    assert_eq!(findings(&updated), one(SUPPLIED, "NOTICE"));
    assert_eq!(findings(&relint(&s, &id).await), one(SUPPLIED, "NOTICE"));
}

/// A predecessor this node does not hold cannot be checked, which is a notice and
/// not a warning. A document attached to it is still only the operator's.
#[tokio::test(flavor = "multi_thread")]
async fn a_predecessor_this_node_does_not_hold_is_a_notice() {
    let s = setup().await;
    let created = create(&s, &[(ELSEWHERE, "repurposing")]).await;
    let id = id_of(&created);
    assert_eq!(findings(&created), one(UNVERIFIABLE, "NOTICE"));
    assert!(messages(&created).contains("cannot check"), "{created}");
    assert_eq!(
        findings(&relint(&s, &id).await),
        one(UNVERIFIABLE, "NOTICE")
    );

    attach(&s, &id, ELSEWHERE, "repurposing", b"purchase record").await;
    assert_eq!(findings(&get(&s, &id).await), one(SUPPLIED, "NOTICE"));
}

/// A completed transfer to this operator or a completed waste handover on the
/// predecessor answers the edge. A pending one does not, a waste handover does not
/// back `repurposing`, and a transfer to somebody else does not back anything.
#[tokio::test(flavor = "multi_thread")]
async fn a_handover_recorded_on_the_predecessor_leaves_no_finding() {
    let s = setup().await;
    let cases = [
        (
            TransferReason::Remanufacturing,
            "remanufacturing",
            OWN_DID,
            true,
            false,
        ),
        (
            TransferReason::Remanufacturing,
            "remanufacturing",
            OWN_DID,
            false,
            true,
        ),
        (
            TransferReason::WasteHandover,
            "remanufacturing",
            "did:web:recycler.example",
            true,
            false,
        ),
        (
            TransferReason::WasteHandover,
            "remanufacturing",
            "did:web:recycler.example",
            false,
            true,
        ),
        (
            TransferReason::WasteHandover,
            "repurposing",
            "did:web:recycler.example",
            true,
            true,
        ),
        (
            TransferReason::Remanufacturing,
            "remanufacturing",
            "did:web:stranger.example",
            true,
            true,
        ),
    ];
    for (reason, operation, to, complete, finding) in cases {
        let (source, uri) = predecessor(&s).await;
        let id = id_of(&create(&s, &[(&uri, operation)]).await);
        hand_over(&s, &source, reason.clone(), to, complete).await;

        let checked = relint(&s, &id).await;
        let expected = if finding {
            one(UNBACKED, "WARNING")
        } else {
            Vec::new()
        };
        assert_eq!(
            findings(&checked),
            expected,
            "{reason:?} for {operation}, complete {complete}, to {to}"
        );
        // The other party's identifier stays in the chain it is recorded in.
        assert!(!messages(&checked).contains("stranger"), "{checked}");

        // And the same at create, when the record is already there.
        let second = create(&s, &[(&uri, operation)]).await;
        assert_eq!(findings(&second), expected, "at create: {reason:?}");
    }
}

/// Another operator's address that ends in the id of a passport held here is not
/// that passport, so the handover recorded here says nothing about the edge.
#[tokio::test(flavor = "multi_thread")]
async fn a_handover_here_does_not_back_an_edge_to_another_operators_passport() {
    let s = setup().await;
    let (source, uri) = predecessor(&s).await;
    hand_over(&s, &source, TransferReason::Remanufacturing, OWN_DID, true).await;
    assert_eq!(
        findings(&create(&s, &[(&uri, "remanufacturing")]).await),
        Vec::new()
    );

    let theirs = format!("https://id.other.example/dpp/{source}");
    let edge = [(theirs.as_str(), "remanufacturing", "b".repeat(64))];
    let response = s.client.post_json("/api/v1/dpp", body(&edge)).await;
    let created = json_of(response, 201).await;
    assert_eq!(findings(&created), one(UNVERIFIABLE, "NOTICE"));
}

/// A correction of the predecessor does not lose the handover recorded on it.
#[tokio::test(flavor = "multi_thread")]
async fn a_handover_counts_after_the_predecessor_was_corrected() {
    let s = setup().await;
    let (source, _) = predecessor(&s).await;
    hand_over(&s, &source, TransferReason::Remanufacturing, OWN_DID, true).await;
    let corrected = id_of(&amend(&s, &source).await);

    let created = create(&s, &[(&uri_of(&corrected), "remanufacturing")]).await;
    assert_eq!(findings(&created), Vec::new(), "{created}");
}

/// A correction keeps the evidence attached to the passport it replaced.
#[tokio::test(flavor = "multi_thread")]
async fn a_corrected_passport_keeps_the_evidence_of_the_one_it_replaced() {
    let s = setup().await;
    let (_, uri) = predecessor(&s).await;
    let id = id_of(&create(&s, &[(&uri, "remanufacturing")]).await);
    attach(&s, &id, &uri, "remanufacturing", b"delivery note").await;
    publish(&s, &id).await;

    let successor = amend(&s, &id).await;
    assert_eq!(findings(&successor), one(SUPPLIED, "NOTICE"));
    let next = id_of(&successor);
    assert_eq!(findings(&relint(&s, &next).await), one(SUPPLIED, "NOTICE"));

    let held = listed(&s, &s.write, &next).await;
    assert_eq!(held.len(), 1);
    assert_eq!(held[0]["passportId"], id.as_str());
}

/// Two edges naming the same predecessor and operation make the same claim, so one
/// document answers both.
#[tokio::test(flavor = "multi_thread")]
async fn two_edges_with_one_name_share_their_evidence() {
    let s = setup().await;
    let (_, uri) = predecessor(&s).await;
    let created = create(&s, &[(&uri, "remanufacturing"), (&uri, "remanufacturing")]).await;
    let id = id_of(&created);
    assert_eq!(findings(&created).len(), 2);

    attach(&s, &id, &uri, "remanufacturing", b"delivery note").await;
    assert_eq!(
        findings(&get(&s, &id).await),
        [one(SUPPLIED, "NOTICE"), one(SUPPLIED, "NOTICE")].concat()
    );
}

// ─── Attaching ────────────────────────────────────────────────────────────────

/// The answer and the listing say what was attached, to any key, oldest first,
/// with the digest the node computed, and the audit trail records it.
#[tokio::test(flavor = "multi_thread")]
async fn an_attachment_is_listed_and_audited() {
    let s = setup().await;
    let (_, uri) = predecessor(&s).await;
    let id = id_of(&create(&s, &[(&uri, "remanufacturing")]).await);
    let sha256 = hex::encode(Sha256::digest(b"first"));

    let attached = attach(&s, &id, &uri, "remanufacturing", b"first").await;
    assert_eq!(attached["passportId"], id.as_str());
    assert_eq!(attached["predecessor"], uri.as_str());
    assert_eq!(attached["operation"], "remanufacturing");
    assert_eq!(attached["documentType"], "deliveryNote");
    assert_eq!(attached["sha256"], sha256.as_str());
    // The same document under another type is another attachment.
    json_of(
        send(
            &s,
            &s.write,
            &id,
            form(&uri, "remanufacturing", "  invoice ", b"first".to_vec()),
        )
        .await,
        201,
    )
    .await;

    let held = listed(&s, &make_jwt_scoped(OPERATOR, "read"), &id).await;
    assert_eq!(held.len(), 2);
    assert_eq!(held[0], attached);
    assert_eq!(held[1]["documentType"], "invoice");

    let trail = json_of(
        s.client.get(&format!("/api/v1/dpp/{id}/history")).await,
        200,
    )
    .await;
    let entry = trail
        .as_array()
        .expect("a trail")
        .iter()
        .find(|e| e["action"] == "derivation_evidence_attached")
        .expect("the attachment is audited")
        .clone();
    assert_eq!(
        entry["metadata"],
        json!({
            "predecessor": uri,
            "operation": "remanufacturing",
            "documentType": "deliveryNote",
            "sha256": sha256,
        })
    );
}

/// Evidence attached after publish is found by a re-check, which touches neither
/// signature, and no view of the passport carries it.
#[tokio::test(flavor = "multi_thread")]
async fn evidence_attached_after_publish_changes_no_signature_and_shows_in_no_view() {
    let s = setup().await;
    let (_, uri) = predecessor(&s).await;
    let id = id_of(&create(&s, &[(&uri, "remanufacturing")]).await);
    let published = publish(&s, &id).await;
    assert_eq!(findings(&published), one(UNBACKED, "WARNING"));

    attach(&s, &id, &uri, "remanufacturing", b"delivery note").await;
    let checked = relint(&s, &id).await;
    assert_eq!(findings(&checked), one(SUPPLIED, "NOTICE"));
    assert_eq!(checked["jwsSignature"], published["jwsSignature"]);
    assert_eq!(
        checked["publicJwsSignature"],
        published["publicJwsSignature"]
    );

    let sha256 = hex::encode(Sha256::digest(b"delivery note"));
    let public = json_of(s.client.get(&format!("/public/dpp/{id}")).await, 200).await;
    for view in [public, get(&s, &id).await] {
        let text = view.to_string();
        assert!(!text.contains(&sha256), "{text}");
        assert!(!text.contains("deliveryNote"), "{text}");
    }
}

/// Every error the route documents, and the file it must not keep.
#[tokio::test(flavor = "multi_thread")]
async fn each_documented_error_is_produced() {
    let s = setup().await;
    let (_, uri) = predecessor(&s).await;
    let id = id_of(&create(&s, &[(&uri, "remanufacturing")]).await);
    let good = || form(&uri, "remanufacturing", "deliveryNote", b"doc".to_vec());
    let status = async |token: &str, id: &str, form| send(&s, token, id, form).await.status();

    // 400: an id that is not one, and a body that is not a form.
    assert_eq!(status(&s.write, "not-a-uuid", good()).await, 400);
    let not_multipart = send_checked(
        reqwest::Client::new()
            .post(format!("{}/api/v1/dpp/{id}/derivation-evidence", s.base))
            .bearer_auth(&s.write)
            .header("content-type", "application/json")
            .body("{}"),
    )
    .await;
    assert_eq!(not_multipart.status(), 400);
    assert_eq!(
        TestClient::new(&s.base, &s.write)
            .get("/api/v1/dpp/not-a-uuid/derivation-evidence")
            .await
            .status(),
        400
    );

    // 403: a read key does not attach.
    let read = make_jwt_scoped(OPERATOR, "read");
    assert_eq!(status(&read, &id, good()).await, 403);

    // 404: no such passport.
    let unknown = Uuid::now_v7().to_string();
    assert_eq!(status(&s.write, &unknown, good()).await, 404);
    assert_eq!(
        TestClient::new(&s.base, &s.write)
            .get(&format!("/api/v1/dpp/{unknown}/derivation-evidence"))
            .await
            .status(),
        404
    );

    // 422: an edge the passport does not state, and a field that is no good.
    let long = "t".repeat(129);
    for (predecessor, operation, document_type) in [
        (ELSEWHERE, "remanufacturing", "deliveryNote"),
        (uri.as_str(), "repurposing", "deliveryNote"),
        (uri.as_str(), "recycling", "deliveryNote"),
        (uri.as_str(), "remanufacturing", "   "),
        (uri.as_str(), "remanufacturing", long.as_str()),
        (uri.as_str(), "remanufacturing", "delivery\nnote"),
    ] {
        let form = form(predecessor, operation, document_type, b"doc".to_vec());
        assert_eq!(
            status(&s.write, &id, form).await,
            422,
            "{predecessor} {operation} {document_type:?}"
        );
    }
    let without_file = reqwest::multipart::Form::new()
        .text("predecessor", uri.clone())
        .text("operation", "remanufacturing")
        .text("documentType", "deliveryNote");
    assert_eq!(status(&s.write, &id, without_file).await, 422);

    // 413: a file over the cap.
    let large = form(
        &uri,
        "remanufacturing",
        "deliveryNote",
        vec![0; EVIDENCE_FILE_MAX_BYTES + 1],
    );
    assert_eq!(status(&s.write, &id, large).await, 413);

    // Nothing refused above was kept.
    assert_eq!(
        count(&s, "SELECT count(*) FROM odal.evidence_file").await,
        0
    );

    // 409: the same document twice.
    assert_eq!(status(&s.write, &id, good()).await, 201);
    assert_eq!(status(&s.write, &id, good()).await, 409);
    assert_eq!(listed(&s, &s.write, &id).await.len(), 1);
    assert_eq!(
        count(
            &s,
            "SELECT count(*) FROM odal.passport_audit WHERE action = 'derivation_evidence_attached'"
        )
        .await,
        1,
        "a refused attachment leaves no entry"
    );

    // 409: a document that was erased.
    let sha256 = hex::encode(Sha256::digest(b"erased"));
    for sql in [
        "INSERT INTO odal.evidence_file (sha256) VALUES ($1)",
        "INSERT INTO odal.evidence_file_erasure (sha256, basis) VALUES ($1, 'uncited')",
    ] {
        sqlx::query(sql)
            .bind(&sha256)
            .execute(s.pg.dal.pool())
            .await
            .expect("record an erasure");
    }
    let erased = form(&uri, "remanufacturing", "deliveryNote", b"erased".to_vec());
    assert_eq!(status(&s.write, &id, erased).await, 409);
}

/// The identity service says who this operator is, which only a recorded handover is
/// compared with. A create that has none to compare does not wait for it.
#[tokio::test]
async fn a_passport_with_an_edge_is_created_while_the_identity_service_is_down() {
    let pg = start_postgres().await;
    let base = start_vault_failing_signer(pg.dal.clone()).await;
    let edge = (
        "https://supplier.example/dpp/1",
        "remanufacturing",
        "a".repeat(64),
    );

    let created = TestClient::new(&base, make_jwt(OPERATOR))
        .post_json("/api/v1/dpp", body(&[edge]))
        .await;
    assert_eq!(created.status(), 201);
}

/// A URI has no length limit and a database index entry has one. The tail is
/// random, because the index would compress a repeated letter.
#[tokio::test]
async fn a_very_long_predecessor_takes_evidence_once() {
    let s = setup().await;
    let tail: String = (0..200).map(|_| Uuid::new_v4().to_string()).collect();
    let uri = format!("https://supplier.example/dpp/{tail}");
    let id = id_of(&create(&s, &[(&uri, "remanufacturing")]).await);
    let same = || form(&uri, "remanufacturing", "deliveryNote", b"doc".to_vec());

    assert_eq!(send(&s, &s.write, &id, same()).await.status(), 201);
    assert_eq!(send(&s, &s.write, &id, same()).await.status(), 409);
}

/// The row and its audit entry commit together: a failure of either leaves neither.
#[tokio::test(flavor = "multi_thread")]
async fn a_failed_write_leaves_neither_the_row_nor_the_audit_entry() {
    let s = setup().await;
    let (_, uri) = predecessor(&s).await;
    let id = id_of(&create(&s, &[(&uri, "remanufacturing")]).await);
    let rows = "SELECT count(*) FROM odal.derivation_evidence";
    let entries =
        "SELECT count(*) FROM odal.passport_audit WHERE action = 'derivation_evidence_attached'";

    let admin = admin(&s).await;
    sqlx::raw_sql(
        "CREATE FUNCTION odal.refuse_for_test() RETURNS trigger LANGUAGE plpgsql AS \
         $$ BEGIN RAISE EXCEPTION 'refused by the test'; END $$",
    )
    .execute(&admin)
    .await
    .expect("a refusing function");

    for (table, when) in [
        (
            "odal.passport_audit",
            "WHEN (NEW.action = 'derivation_evidence_attached')",
        ),
        ("odal.derivation_evidence", ""),
    ] {
        sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
            "CREATE TRIGGER refuse_for_test BEFORE INSERT ON {table} FOR EACH ROW {when} \
             EXECUTE FUNCTION odal.refuse_for_test()"
        )))
        .execute(&admin)
        .await
        .expect("a refusing trigger");
        let form = form(&uri, "remanufacturing", "deliveryNote", b"doc".to_vec());
        // Sent unchecked: no route documents a `500`, and this one is forced.
        let answer = reqwest::Client::new()
            .post(format!("{}/api/v1/dpp/{id}/derivation-evidence", s.base))
            .bearer_auth(&s.write)
            .multipart(form)
            .send()
            .await
            .expect("an answer");
        assert_eq!(answer.status(), 500, "{table}");
        assert_eq!(count(&s, rows).await, 0, "{table}");
        assert_eq!(count(&s, entries).await, 0, "{table}");
        sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
            "DROP TRIGGER refuse_for_test ON {table}"
        )))
        .execute(&admin)
        .await
        .expect("drop the trigger");
    }
}

/// The rows are append-only, and a document one cites is not erasable however old.
#[tokio::test(flavor = "multi_thread")]
async fn a_cited_document_is_kept_and_its_row_cannot_be_changed() {
    let s = setup().await;
    let (_, uri) = predecessor(&s).await;
    let id = id_of(&create(&s, &[(&uri, "remanufacturing")]).await);
    attach(&s, &id, &uri, "remanufacturing", b"delivery note").await;

    let dal = s.pg.dal.clone();
    let erasable = dpp_vault::handlers::evidence_files::find_erasable_files(
        &dpp_dal::pg::PgEvidenceFileRepo::new(dal.clone()),
        &dpp_dal::pg::PgDiscardRecordRepo::new(dal.clone()),
        &dpp_dal::pg::PgUnsoldGoodsDisclosureRepo::new(dal),
        dpp_domain::unsold_goods::EnterpriseSize::Large,
        Utc::now() + chrono::Duration::days(3650),
    )
    .await
    .expect("what may be erased in ten years");
    assert!(erasable.is_empty(), "{erasable:?}");

    // The app role is stopped by its grants. The superuser gets past those, and is
    // stopped by the trigger.
    let superuser = admin(&s).await;
    for sql in [
        "UPDATE odal.derivation_evidence SET document_type = 'other'",
        "DELETE FROM odal.derivation_evidence",
    ] {
        let refused = sqlx::query(sql)
            .execute(s.pg.dal.pool())
            .await
            .expect_err("the app role has no such grant");
        assert!(
            refused.to_string().contains("permission denied"),
            "{refused}"
        );
        let refused = sqlx::query(sql)
            .execute(&superuser)
            .await
            .expect_err("the table is append-only");
        assert!(refused.to_string().contains("append-only"), "{refused}");
    }
}
