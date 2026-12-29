//! Transfer-chain signature verification.
//!
//! Nothing else in the engine verifies a whole [`TransferChain`] standalone —
//! signature checking normally happens inline, one record at a time, as
//! part of accepting a transfer. This is the "verify the whole chain
//! after the fact" implementation, using the same JWS verification as
//! everywhere else, applied per-record: `TransferRecord::signing_payload` for
//! the authorisation, and [`acceptance_payload`] for the attestation. The hosting
//! node signs both.

use std::collections::BTreeMap;

use dpp_domain::transfer::TransferChain;

use super::jws::{resolve_public_key, verify_jws_content};

/// The bytes the hosting node signs to attest that it ran the acceptance step.
///
/// Deliberately **not** `TransferRecord::signing_payload()`. That is the
/// initiation payload, and this node has already signed it — so re-signing it
/// says nothing the record did not already carry, and produces a JWS
/// byte-identical to `from_signature`. An attestation that can be produced by
/// copying a field which existed *before* the step it attests is not evidence
/// of that step.
///
/// So the payload is discriminated (`attests: "acceptance"`) and binds the
/// terms being accepted, not merely the record's identity: accepting transfer
/// `X` is a statement about the operators and reason in `X`, and an attestation
/// that named only the id would still verify if those changed.
///
/// It carries no timestamp. `TransferRecord::complete()` refuses until the
/// attestation exists — the attestation is what moves the record to `Accepted`
/// — so `completed_at` is not yet set when these bytes are signed. Binding a
/// second, separately-generated time would put two answers for one fact in the
/// record; the chain's honest claim is *that* this node accepted, and `when` is
/// `completed_at`'s job.
pub fn acceptance_payload(record: &dpp_domain::transfer::TransferRecord) -> serde_json::Value {
    serde_json::json!({
        "attests": "acceptance",
        "transferId": record.transfer_id,
        "passportId": record.passport_id,
        "fromOperator": record.from_operator,
        "toOperator": record.to_operator,
        "reason": record.reason,
        "initiatedAt": record.initiated_at,
    })
}

/// Which signature(s) on a transfer record failed to verify.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TransferSignatureIssue {
    /// The authorisation for the outgoing operator (`from_signature`) is missing,
    /// or failed to verify against the hosting node's key.
    From(String),
    /// The hosting node's acceptance attestation is missing from a completed
    /// transfer, or failed to verify against that node's key.
    ///
    /// It is checked against the **node's** DID, never the incoming operator's:
    /// the node produces it, and checking it against a counterparty would
    /// re-assert the two-party proof this crate deliberately stopped claiming.
    /// See [`verify_transfer_chain`] and [`acceptance_payload`].
    Acceptance(String),
}

/// The first broken record found while verifying a transfer chain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransferChainBreak {
    /// 0-based position of the offending record in `chain.transfers`.
    pub index: usize,
    pub issue: TransferSignatureIssue,
}

/// Verify every completed transfer record's signatures against the DID
/// documents available in `did_documents` (keyed by DID).
///
/// A **completed** record (has `completed_at`, not rejected/cancelled) must
/// carry the authorisation *and* the acceptance attestation — an absent one
/// fails closed rather than being treated as "nothing to verify", so a record a
/// producing node marked completed without signing can never pass with zero
/// checks.
///
/// **Both signatures are the hosting node's**, and both are checked against
/// `node_did`. A node serves one operator and holds no other party's key, so it
/// signs the authorisation whoever the outgoing operator is. Checking that one
/// against `from_operator.did`, as this function once did, worked only while the
/// outgoing operator was the node's own, and reported every second handover as
/// broken. Neither signature proves that the named party agreed: the authority
/// on who holds the obligations remains the EU registry.
///
/// `node_did` is the dossier's `issuer_did`, which an evidence dossier always
/// carries — the generator inserts its own DID document before any
/// counterparty's, so the key needed for this check is never the one that is
/// missing.
///
/// A still-`Initiated` record's not-yet-present signature is skipped. A
/// `node_did` whose document is missing from `did_documents` fails closed
/// (reported, not silently skipped).
///
/// # Errors
/// [`TransferChainBreak`] at the first record with a missing (on a completed
/// record), bad, or unverifiable signature.
pub fn verify_transfer_chain(
    chain: &TransferChain,
    did_documents: &BTreeMap<String, serde_json::Value>,
    node_did: &str,
) -> Result<(), TransferChainBreak> {
    for (index, record) in chain.records().iter().enumerate() {
        // A completed transfer must carry both signatures.
        let is_completed = record.completed_at.is_some()
            && record.rejected_at.is_none()
            && record.cancelled_at.is_none();

        let payload = record.signing_payload();

        match &record.from_signature {
            Some(sig) => {
                check_signature(node_did, sig, &payload, did_documents).map_err(|reason| {
                    TransferChainBreak {
                        index,
                        issue: TransferSignatureIssue::From(reason),
                    }
                })?;
            }
            None if is_completed => {
                return Err(TransferChainBreak {
                    index,
                    issue: TransferSignatureIssue::From(
                        "completed transfer is missing the from-operator signature".into(),
                    ),
                });
            }
            None => {}
        }

        // The acceptance attestation is the hosting node's, so it is verified
        // against `node_did` — never against `to_operator.did`, which this
        // function used to do and which asserted a two-party proof nobody
        // produced. The core type is named `node_acceptance_attestation` for
        // that reason, and that correction stands.
        //
        // What changed is that the bit it carries is now actually carried.
        // Presence alone was the check, and the value was
        // `signing_payload()` — the *initiation* payload, which this node has
        // already signed. So the attestation came
        // out byte-identical to `from_signature`: 896 bytes, both, verified in
        // Postgres. Anything holding the initiated record could therefore
        // produce the "acceptance" by copying a field that existed before the
        // acceptance happened, and presence-checking it would pass.
        //
        // Signing a distinct payload is what makes the bit unforgeable from
        // data that predates the step. Who actually holds the obligations
        // remains a question for the EU registry under Impl. Reg. (EU)
        // 2026/1778 Art. 6a, not for this chain.
        match &record.node_acceptance_attestation {
            Some(sig) => {
                check_signature(node_did, sig, &acceptance_payload(record), did_documents)
                    .map_err(|reason| TransferChainBreak {
                        index,
                        issue: TransferSignatureIssue::Acceptance(reason),
                    })?;
            }
            None if is_completed => {
                return Err(TransferChainBreak {
                    index,
                    issue: TransferSignatureIssue::Acceptance(
                        "completed transfer is missing the node's acceptance attestation".into(),
                    ),
                });
            }
            None => {}
        }
    }
    Ok(())
}

fn check_signature(
    did: &str,
    jws: &str,
    payload: &serde_json::Value,
    did_documents: &BTreeMap<String, serde_json::Value>,
) -> Result<(), String> {
    let did_doc = did_documents
        .get(did)
        .ok_or_else(|| format!("no DID document available for {did} — cannot verify"))?;
    let key = resolve_public_key(jws, did_doc)
        .ok_or_else(|| format!("no usable assertion key found in DID document for {did}"))?;

    match verify_jws_content(jws, &key, payload) {
        Ok(true) => Ok(()),
        Ok(false) => Err(format!(
            "signature does not verify against {did}'s key, or covers different content than the transfer terms"
        )),
        Err(e) => Err(format!("malformed signature: {e}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine;
    use chrono::Utc;
    use dpp_crypto::jws::canonicalize;
    use dpp_domain::{
        operator::{OperatorRole, ResponsibleOperator},
        passport::PassportId,
        transfer::{TransferReason, TransferRecord},
    };
    use ed25519_dalek::{Signer, SigningKey};
    use uuid::Uuid;

    /// A chain holding `record`, opened by the outgoing operator. Core checks a
    /// chain as it is built, so a record it refuses never reaches verification.
    fn chain_of(record: TransferRecord) -> TransferChain {
        let mut chain = TransferChain::new(record.passport_id, operator("did:web:from.example"));
        chain
            .initiate_transfer(record)
            .expect("core accepts the record");
        chain
    }

    /// Core refuses `record` both ways a chain comes into being: appended, and
    /// read from a stored or uploaded document.
    fn assert_core_refuses(record: TransferRecord) {
        let mut chain = TransferChain::new(record.passport_id, operator("did:web:from.example"));
        assert!(
            chain.initiate_transfer(record.clone()).is_err(),
            "core appended a record it must refuse"
        );
        let stored = serde_json::json!({
            "passportId": record.passport_id,
            "originalOperator": operator("did:web:from.example"),
            "transfers": [record],
        });
        assert!(
            serde_json::from_value::<TransferChain>(stored).is_err(),
            "core read a chain it must refuse"
        );
    }

    fn operator(did: &str) -> ResponsibleOperator {
        ResponsibleOperator {
            did: did.to_owned(),
            name: "Acme".into(),
            role: OperatorRole::Distributor,
            eu_operator_id: None,
            eu_operator_id_scheme: None,
            registered_trade_name: None,
            postal_address: None,
            electronic_address: None,
            country: "DE".into(),
            identifier: None,
        }
    }

    /// The document `did` publishes: one method, `{did}#root`, controlled by it.
    fn did_doc_for(did: &str, signing_key: &SigningKey) -> serde_json::Value {
        let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD;
        let x = b64.encode(signing_key.verifying_key().to_bytes());
        serde_json::json!({
            "id": did,
            "verificationMethod": [{
                "id": format!("{did}#root"),
                "type": "JsonWebKey",
                "controller": did,
                "publicKeyJwk": { "kty": "OKP", "crv": "Ed25519", "x": x },
            }],
            "assertionMethod": [format!("{did}#root")],
        })
    }

    /// A signature by `did`'s key, naming it by the absolute URL of its method.
    fn sign(did: &str, signing_key: &SigningKey, payload: &serde_json::Value) -> String {
        let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD;
        let header = b64.encode(
            serde_json::to_vec(&serde_json::json!({"alg": "EdDSA", "kid": format!("{did}#root")}))
                .unwrap(),
        );
        let body = b64.encode(canonicalize(payload).unwrap());
        let signing_input = format!("{header}.{body}");
        let sig = signing_key.sign(signing_input.as_bytes());
        format!("{signing_input}.{}", b64.encode(sig.to_bytes()))
    }

    /// The DID of the node hosting the chain, whose key makes both signatures.
    /// Distinct from the two operators, who sign nothing.
    const NODE_DID: &str = "did:web:node.example";

    fn record_with_signatures(
        node_key: &SigningKey,
        from_did: &str,
        to_did: &str,
    ) -> TransferRecord {
        let mut record = TransferRecord {
            transfer_id: Uuid::now_v7(),
            passport_id: PassportId::new(),
            from_operator: operator(from_did),
            to_operator: operator(to_did),
            reason: TransferReason::Sale,
            from_signature: None,
            node_acceptance_attestation: None,
            initiated_at: Utc::now(),
            completed_at: None,
            rejected_at: None,
            cancelled_at: None,
            notes: None,
            effective_at: None,
            evidence_refs: None,
        };
        record.from_signature = Some(sign(NODE_DID, node_key, &record.signing_payload()));
        record.node_acceptance_attestation =
            Some(sign(NODE_DID, node_key, &acceptance_payload(&record)));
        record
    }

    #[test]
    fn core_refuses_completed_transfer_records_missing_either_signature() {
        let node_key = SigningKey::from_bytes(&[2u8; 32]);

        let mut missing_from =
            record_with_signatures(&node_key, "did:web:from.example", "did:web:to.example");
        missing_from.completed_at = Some(Utc::now());
        missing_from.from_signature = None;
        assert_core_refuses(missing_from);

        let mut missing_acceptance =
            record_with_signatures(&node_key, "did:web:from.example", "did:web:to.example");
        missing_acceptance.completed_at = Some(Utc::now());
        missing_acceptance.node_acceptance_attestation = None;
        assert_core_refuses(missing_acceptance);
    }

    #[test]
    fn intact_chain_verifies() {
        let node_key = SigningKey::from_bytes(&[2u8; 32]);
        let record =
            record_with_signatures(&node_key, "did:web:from.example", "did:web:to.example");
        let chain = chain_of(record);
        let mut docs = BTreeMap::new();
        docs.insert(NODE_DID.to_string(), did_doc_for(NODE_DID, &node_key));

        assert!(verify_transfer_chain(&chain, &docs, NODE_DID).is_ok());
    }

    #[test]
    fn a_tampered_acceptance_attestation_is_detected() {
        let node_key = SigningKey::from_bytes(&[2u8; 32]);
        let mut record =
            record_with_signatures(&node_key, "did:web:from.example", "did:web:to.example");
        record.node_acceptance_attestation = record
            .node_acceptance_attestation
            .map(|s| format!("{s}tampered"));
        let chain = chain_of(record);
        let mut docs = BTreeMap::new();
        docs.insert(NODE_DID.to_string(), did_doc_for(NODE_DID, &node_key));

        // This assertion has now been both ways, and the previous comment asked
        // for exactly this moment: it said that if verification were
        // reintroduced "against the node's own identity, where it would be
        // truthful — this test fails and the decision gets made again rather
        // than drifting back silently." It failed. This is that decision.
        //
        // What was wrong before was the *party*, not the checking. Verifying
        // against `to_operator.did` claimed the incoming operator had signed
        // something they never did. Verifying against the node claims only what
        // the node itself did, which is all this value has ever been.
        let brk = verify_transfer_chain(&chain, &docs, NODE_DID)
            .expect_err("a tampered attestation must not verify against the node key");
        assert!(
            matches!(brk.issue, TransferSignatureIssue::Acceptance(_)),
            "expected an Acceptance issue, got {:?}",
            brk.issue
        );
    }

    /// The defect that motivated verifying this at all.
    ///
    /// When the node key and the from-operator key are the same — every
    /// single-operator deployment — signing the *initiation* payload for both
    /// produced two byte-identical JWS values. Anyone holding the initiated
    /// record could then produce the "acceptance" by copying `from_signature`,
    /// and a presence check would accept it.
    ///
    /// Signing a discriminated payload is what breaks that equality, so this
    /// asserts on the one key where the old code could not tell them apart.
    #[test]
    fn the_attestation_differs_from_the_from_signature_under_one_key() {
        let one_key = SigningKey::from_bytes(&[3u8; 32]);
        let record = record_with_signatures(&one_key, "did:web:solo.example", "did:web:to.example");

        assert_ne!(
            record.from_signature, record.node_acceptance_attestation,
            "one key signing both payloads must still yield two distinct signatures,              or the acceptance is copyable from the initiation"
        );
    }

    #[test]
    fn missing_did_document_fails_closed() {
        let node_key = SigningKey::from_bytes(&[2u8; 32]);
        let record =
            record_with_signatures(&node_key, "did:web:from.example", "did:web:to.example");
        let chain = chain_of(record);
        // Every document but the node's own, whose key made both signatures. An
        // unresolvable DID must be reported, never skipped into a false green.
        let other_key = SigningKey::from_bytes(&[1u8; 32]);
        let docs = ["did:web:from.example", "did:web:to.example"]
            .map(|did| (did.to_string(), did_doc_for(did, &other_key)))
            .into();

        let brk = verify_transfer_chain(&chain, &docs, NODE_DID).expect_err("must fail closed");
        assert!(matches!(brk.issue, TransferSignatureIssue::From(_)));
    }

    /// From A to B, then from B to C. B is not this node, so B's document lists no
    /// key this node signs with, and a check against it could never pass.
    #[test]
    fn a_second_handover_verifies() {
        let node_key = SigningKey::from_bytes(&[2u8; 32]);
        let first = record_with_signatures(&node_key, "did:web:from.example", "did:web:to.example");
        let attestation = first.node_acceptance_attestation.clone().unwrap();
        let mut second =
            record_with_signatures(&node_key, "did:web:to.example", "did:web:third.example");
        second.passport_id = first.passport_id;
        second.from_signature = Some(sign(NODE_DID, &node_key, &second.signing_payload()));
        second.node_acceptance_attestation = None;

        let mut chain = chain_of(TransferRecord {
            node_acceptance_attestation: None,
            ..first
        });
        chain.complete_pending(attestation).expect("first handover");
        let attestation = sign(NODE_DID, &node_key, &acceptance_payload(&second));
        chain.initiate_transfer(second).expect("second handover");
        chain.complete_pending(attestation).expect("accepted");

        let buyer_key = SigningKey::from_bytes(&[1u8; 32]);
        let docs = BTreeMap::from([
            (NODE_DID.to_string(), did_doc_for(NODE_DID, &node_key)),
            (
                "did:web:to.example".to_string(),
                did_doc_for("did:web:to.example", &buyer_key),
            ),
        ]);
        assert_eq!(verify_transfer_chain(&chain, &docs, NODE_DID), Ok(()));
    }

    /// The authorisation is a check and not a formality: terms changed after they
    /// were signed fail it, and so does a signature by a key that is not this node's.
    #[test]
    fn an_authorisation_that_this_node_did_not_give_is_detected() {
        let node_key = SigningKey::from_bytes(&[2u8; 32]);
        let other_key = SigningKey::from_bytes(&[1u8; 32]);
        let intact =
            record_with_signatures(&node_key, "did:web:from.example", "did:web:to.example");
        let mut changed = intact.clone();
        changed.to_operator = operator("did:web:somebody-else.example");
        let mut foreign = intact.clone();
        foreign.from_signature = Some(sign(NODE_DID, &other_key, &intact.signing_payload()));
        let mut by_the_operator = intact;
        by_the_operator.from_signature = Some(sign(
            "did:web:from.example",
            &other_key,
            &by_the_operator.signing_payload(),
        ));

        let docs = BTreeMap::from([
            (NODE_DID.to_string(), did_doc_for(NODE_DID, &node_key)),
            (
                "did:web:from.example".to_string(),
                did_doc_for("did:web:from.example", &other_key),
            ),
        ]);
        for record in [changed, foreign, by_the_operator] {
            let brk = verify_transfer_chain(&chain_of(record), &docs, NODE_DID)
                .expect_err("not this node's authorisation of these terms");
            assert!(matches!(brk.issue, TransferSignatureIssue::From(_)));
        }
    }

    #[test]
    fn a_completed_record_missing_only_the_attestation_fails_closed() {
        // The outgoing signature is present and valid, so verification reaches
        // the acceptance check rather than returning on the one before it.
        //
        // `completed_record_without_signatures_fails_closed` leaves both absent
        // and therefore stops at `From`, so it never exercised this branch —
        // which meant the acceptance check had no test at all.
        let node_key = SigningKey::from_bytes(&[8u8; 32]);
        let mut record =
            record_with_signatures(&node_key, "did:web:from.example", "did:web:to.example");
        record.completed_at = Some(Utc::now());
        record.node_acceptance_attestation = None;

        // dpp-core 0.24.0 refuses such a chain before verification can see it:
        // a completion without both signatures is neither appended nor read. The
        // acceptance branch below it stays as a second line, and this pins the
        // first.
        assert_core_refuses(record);
    }

    #[test]
    fn an_initiated_record_may_lack_the_attestation() {
        // The mirror of the above, and the reason the check is conditioned on
        // completion: a transfer awaiting acceptance legitimately has none.
        let node_key = SigningKey::from_bytes(&[8u8; 32]);
        let mut record =
            record_with_signatures(&node_key, "did:web:from.example", "did:web:to.example");
        record.node_acceptance_attestation = None;

        let chain = chain_of(record);
        let mut docs = BTreeMap::new();
        docs.insert(NODE_DID.to_string(), did_doc_for(NODE_DID, &node_key));

        assert!(verify_transfer_chain(&chain, &docs, NODE_DID).is_ok());
    }

    #[test]
    fn completed_record_without_signatures_fails_closed() {
        // A record marked completed but carrying no signatures (a producing-node
        // workflow bug) must fail closed, not pass with zero cryptographic checks.
        let record = TransferRecord {
            transfer_id: Uuid::now_v7(),
            passport_id: PassportId::new(),
            from_operator: operator("did:web:from.example"),
            to_operator: operator("did:web:to.example"),
            reason: TransferReason::Sale,
            from_signature: None,
            node_acceptance_attestation: None,
            initiated_at: Utc::now(),
            completed_at: Some(Utc::now()),
            rejected_at: None,
            cancelled_at: None,
            notes: None,
            effective_at: None,
            evidence_refs: None,
        };
        // As above: dpp-core 0.24.0 refuses the chain before verification runs.
        assert_core_refuses(record);
    }

    #[test]
    fn initiated_record_pending_countersignature_is_skipped() {
        // Still-Initiated (not completed): from signed, awaiting the to-operator.
        // The absent to-signature is skipped, not treated as a failure.
        let node_key = SigningKey::from_bytes(&[2u8; 32]);
        let mut record = TransferRecord {
            transfer_id: Uuid::now_v7(),
            passport_id: PassportId::new(),
            from_operator: operator("did:web:from.example"),
            to_operator: operator("did:web:to.example"),
            reason: TransferReason::Sale,
            from_signature: None,
            node_acceptance_attestation: None,
            initiated_at: Utc::now(),
            completed_at: None,
            rejected_at: None,
            cancelled_at: None,
            notes: None,
            effective_at: None,
            evidence_refs: None,
        };
        let payload = record.signing_payload();
        record.from_signature = Some(sign(NODE_DID, &node_key, &payload));
        let chain = chain_of(record);
        let mut docs = BTreeMap::new();
        docs.insert(NODE_DID.to_string(), did_doc_for(NODE_DID, &node_key));
        assert!(
            verify_transfer_chain(&chain, &docs, NODE_DID).is_ok(),
            "an initiated (uncompleted) record must not fail on its pending countersignature"
        );
    }
}
