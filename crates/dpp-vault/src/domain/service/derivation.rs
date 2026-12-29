//! What backs a passport's `derivedFrom` edges: the documents attached to them,
//! and the handovers this node recorded on their predecessors. Judging it is
//! `dpp-core`'s rule; this module finds it and words the answer.

use chrono::{SubsecRound as _, Utc};
use dpp_domain::{
    LintFinding, LintSeverity,
    error::DppError,
    passport::{Passport, PassportId, SecondLifeOperation},
    transfer::{TransferReason, TransferRecord},
};
use dpp_rules::lineage::{
    DerivationEdge, DocumentEvidence, Evidence, SubstantiationBasis, SubstantiationDefect,
    TransferEvidence, WasteHandoverEvidence, check_derivation_substantiation,
};
use dpp_types::{
    audit::PassportAuditEntry, auth::AuthContext, derivation_evidence::DerivationEvidence,
    state_change::StateChange,
};

use super::PassportService;
use super::create::local_component_id;
use crate::domain::verify::public_jws_hash;

/// The audit action recording an attachment (migration 0060).
const DERIVATION_EVIDENCE_ATTACHED: &str = "derivation_evidence_attached";

/// What the node found for one edge.
#[derive(Debug, Default)]
pub(super) struct FoundForEdge {
    /// Whether this node holds the passport the edge pins.
    pub(super) predecessor_held: bool,
    /// The handovers recorded on it, and on the passports it replaced.
    pub(super) handovers: Vec<TransferRecord>,
    /// The documents attached to the edge.
    pub(super) documents: Vec<DerivationEvidence>,
}

/// What the node found for a passport's edges, one entry per edge in edge order.
/// Empty for a passport with none.
#[derive(Debug, Default)]
pub(super) struct FoundEvidence {
    /// This operator's DID, which a transfer has to name as the incoming one. `None`
    /// where no transfer was found, and where the identity service did not answer.
    pub(super) operator_did: Option<String>,
    /// What was found, per edge.
    pub(super) edges: Vec<FoundForEdge>,
}

/// One advisory finding per edge that no handover on the predecessor backs.
pub(super) fn findings(passport: &Passport, found: &FoundEvidence) -> Vec<LintFinding> {
    let items: Vec<Vec<Evidence<'_>>> = found
        .edges
        .iter()
        .map(|edge| {
            edge.handovers
                .iter()
                .filter(|record| found.operator_did.is_some() || !names_an_operator(record))
                .map(handover_evidence)
                .chain(edge.documents.iter().map(|document| {
                    Evidence::Document(DocumentEvidence {
                        document_type: &document.document_type,
                        sha256: &document.sha256,
                    })
                }))
                .collect()
        })
        .collect();
    let edges: Vec<DerivationEdge<'_>> = passport
        .derived_from
        .iter()
        .zip(&items)
        .map(|(edge, evidence)| DerivationEdge {
            operation: edge.operation.wire_str(),
            evidence,
        })
        .collect();

    let operator_did = found.operator_did.as_deref().unwrap_or_default();
    check_derivation_substantiation(operator_did, &edges)
        .into_iter()
        .filter_map(|outcome| {
            let index = outcome.edge_index;
            let edge = &passport.derived_from[index];
            let operation = edge.operation.wire_str();
            let uri = &edge.reference.uri;
            let held = found.edges[index].predecessor_held;
            // A transfer that was left out above, because there was nothing to compare it
            // with.
            let unread = found.operator_did.is_none()
                && found.edges[index].handovers.iter().any(names_an_operator);
            let (code, severity, message) = match outcome.outcome {
                Ok(
                    SubstantiationBasis::PredecessorTransfer
                    | SubstantiationBasis::PredecessorWasteHandover,
                ) => return None,
                _ if unread => (
                    "lineage.derivation_unverifiable",
                    LintSeverity::Notice,
                    format!(
                        "this node cannot check the '{operation}' edge to {uri} now: a transfer is \
                         recorded on that passport, and the identity service did not say which \
                         operator this node is"
                    ),
                ),
                Ok(SubstantiationBasis::SuppliedDocument) => (
                    "lineage.derivation_supplied_document_only",
                    LintSeverity::Notice,
                    format!(
                        "the operator supplied the document behind the '{operation}' edge to \
                         {uri}, and nobody else stands behind it"
                    ),
                ),
                Err(SubstantiationDefect::NoEvidence) if !held => (
                    "lineage.derivation_unverifiable",
                    LintSeverity::Notice,
                    format!(
                        "this node cannot check the '{operation}' edge to {uri}: it does not \
                         hold that passport with the signature the edge pins, and no document \
                         is attached"
                    ),
                ),
                // A basis or a defect a later core adds is reported, not dropped.
                Ok(basis) => (
                    "lineage.derivation_unbacked",
                    LintSeverity::Warning,
                    format!("the '{operation}' edge to {uri} rests on {basis:?}"),
                ),
                Err(defect) => (
                    "lineage.derivation_unbacked",
                    LintSeverity::Warning,
                    format!(
                        "nothing backs the '{operation}' edge to {uri}: {}",
                        why(&defect)
                    ),
                ),
            };
            Some(LintFinding {
                code: code.to_owned(),
                field: format!("derivedFrom[{index}]"),
                severity,
                message,
            })
        })
        .collect()
}

/// Whether the rule compares the incoming operator of `record` with this one. A waste
/// handover may be to anyone.
fn names_an_operator(record: &TransferRecord) -> bool {
    record.reason != TransferReason::WasteHandover
}

/// A recorded handover in the terms the rule judges.
fn handover_evidence(record: &TransferRecord) -> Evidence<'_> {
    let outgoing_authorised = record.from_signature.is_some();
    let accepted = record.is_complete();
    if !names_an_operator(record) {
        Evidence::WasteHandover(WasteHandoverEvidence {
            outgoing_authorised,
            accepted,
        })
    } else {
        Evidence::Transfer(TransferEvidence {
            reason: record.reason.wire_str(),
            incoming_operator_did: &record.to_operator.did,
            outgoing_authorised,
            accepted,
        })
    }
}

/// What the rule found, in words. No other party's identifier: the lint result
/// is stored on the passport.
fn why(defect: &SubstantiationDefect<'_>) -> String {
    match defect {
        SubstantiationDefect::NoEvidence => "no transfer of responsibility or waste handover is \
                                             recorded on the predecessor, and no document is \
                                             attached"
            .to_owned(),
        SubstantiationDefect::OutgoingAuthorisationMissing => {
            "the handover recorded on the predecessor carries no authorisation from the outgoing \
             operator"
                .to_owned()
        }
        SubstantiationDefect::NotAccepted => {
            "the handover recorded on the predecessor was not completed".to_owned()
        }
        SubstantiationDefect::IncomingOperatorMismatch { .. } => {
            "the transfer recorded on the predecessor hands it to another operator".to_owned()
        }
        SubstantiationDefect::OperationMismatch {
            transfer_reason, ..
        } => format!("the transfer recorded on the predecessor is for '{transfer_reason}'"),
        SubstantiationDefect::WasteHandoverContradictsOperation { .. } => {
            "the predecessor records a waste handover, and repurposing is defined over a battery \
             that is not waste"
                .to_owned()
        }
        other => format!("{other:?}"),
    }
}

impl PassportService {
    /// What this node holds for `passport`'s edges. `replaced` are the passports
    /// it replaced, whose attachments still count.
    ///
    /// Nothing is read for a passport with no edges.
    pub(super) async fn found_evidence(
        &self,
        passport: &Passport,
        replaced: &[PassportId],
    ) -> Result<FoundEvidence, DppError> {
        if passport.derived_from.is_empty() {
            return Ok(FoundEvidence::default());
        }
        let documents = match &self.derivation_evidence {
            Some(store) => {
                let mut holders = vec![passport.id];
                holders.extend_from_slice(replaced);
                store.list(&holders).await?
            }
            None => Vec::new(),
        };
        let mut edges = Vec::with_capacity(passport.derived_from.len());
        for edge in &passport.derived_from {
            let mut found = FoundForEdge {
                documents: documents
                    .iter()
                    .filter(|d| {
                        d.predecessor == edge.reference.uri && d.operation == edge.operation
                    })
                    .cloned()
                    .collect(),
                ..FoundForEdge::default()
            };
            if let Some(id) = local_component_id(&edge.reference.uri)
                && let Some(predecessor) = self.repo.find_by_id_any_status(id).await?
                && self
                    .has_signature(&predecessor, &edge.reference.public_jws_hash)
                    .await?
            {
                found.predecessor_held = true;
                found.handovers = self.handover_records(&predecessor).await?;
            }
            edges.push(found);
        }
        // Asked only where a transfer has to be compared with it. The lint is advice, so an
        // identity service that does not answer fails no write: the edge is reported as
        // not checked.
        let mut handovers = edges.iter().flat_map(|edge| &edge.handovers);
        let operator_did = if handovers.any(names_an_operator) {
            self.own_did()
                .await
                .inspect_err(|error| {
                    tracing::warn!(%error, passport_id = %passport.id, "a transfer was not compared with this operator");
                })
                .ok()
        } else {
            None
        };
        Ok(FoundEvidence {
            operator_did,
            edges,
        })
    }

    /// Whether `pin` is the hash of the public signature `passport` has, or had
    /// before it was published again.
    ///
    /// The id in a URI does not say whose passport it is: another operator's address
    /// can end in the id of one held here.
    async fn has_signature(&self, passport: &Passport, pin: &str) -> Result<bool, DppError> {
        let pinned = |jws: &str| public_jws_hash(jws) == pin;
        if passport.public_jws_signature.as_deref().is_some_and(pinned) {
            return Ok(true);
        }
        let Some(archive) = &self.versions else {
            return Ok(false);
        };
        let earlier = archive.versions(&passport.id.to_string()).await?;
        Ok(earlier
            .iter()
            .filter_map(|version| version.doc.get("publicJwsSignature")?.as_str())
            .any(pinned))
    }

    /// What is attached to `passport` and to the passports it replaced, oldest
    /// first.
    ///
    /// # Errors
    /// `DppError::NotFound` for an unknown passport.
    pub async fn list_derivation_evidence(
        &self,
        id: PassportId,
    ) -> Result<Vec<DerivationEvidence>, DppError> {
        let passport = self.find_by_id(id).await?;
        let Some(store) = &self.derivation_evidence else {
            return Ok(Vec::new());
        };
        let mut holders = vec![id];
        holders.extend(self.replaced_passports(&passport).await?);
        store.list(&holders).await
    }

    /// Cite the stored document `sha256` for the edge of passport `id` that
    /// `predecessor` and `operation` name, with its audit entry, then run the
    /// lint again. The caller has checked that the passport states the edge.
    ///
    /// # Errors
    /// [`already_attached`](dpp_types::derivation_evidence::already_attached)
    /// for an attachment the passport holds; otherwise what storage reports.
    pub async fn attach_derivation_evidence(
        &self,
        id: PassportId,
        predecessor: String,
        operation: SecondLifeOperation,
        document_type: String,
        sha256: String,
        auth: &AuthContext,
    ) -> Result<DerivationEvidence, DppError> {
        let log = self.changes.as_ref().ok_or_else(|| {
            DppError::Internal(
                "attaching evidence needs the state-change log, which this service does not have"
                    .into(),
            )
        })?;
        let attached = DerivationEvidence {
            passport_id: id,
            predecessor,
            operation,
            document_type,
            sha256,
            // To the microsecond, which is what the column keeps.
            attached_at: Utc::now().trunc_subsecs(6),
        };
        let entry = PassportAuditEntry::new(
            &id.to_string(),
            DERIVATION_EVIDENCE_ATTACHED,
            &auth.user_id,
            None,
            None,
        )
        .with_metadata(serde_json::json!({
            "predecessor": attached.predecessor,
            "operation": attached.operation,
            "documentType": attached.document_type,
            "sha256": attached.sha256,
        }))
        .with_request_id(dpp_common::request_id::current());
        log.commit(StateChange::new(entry).with_derivation_evidence(attached.clone()))
            .await?;

        // So that a draft is not published with a finding the document has
        // answered. The attachment stands either way.
        if let Err(error) = self.relint(id).await {
            tracing::warn!(%error, passport_id = %id, "the lint was not re-run after an attachment");
        }
        Ok(attached)
    }
}

#[cfg(test)]
mod tests {
    //! Which passport an edge pins, and that the last lint written counts every
    //! document.

    use std::sync::{Arc, Mutex};

    use async_trait::async_trait;
    use chrono::{DateTime, Utc};
    use dpp_domain::{
        DppError,
        credential::SignedCredential,
        passport::{DerivationRef, Passport, PassportId, PassportRef, SecondLifeOperation},
        ports::{identity::IdentityPort, passport_repo::PassportRepository as _},
        product_group::ProductGroup,
        transfer::TransferReason,
    };
    use dpp_types::{
        DerivationEvidenceStore,
        audit::{PassportVersion, PassportVersionStore, StoredAt},
        derivation_evidence::DerivationEvidence,
    };

    use crate::domain::service::test_support::{
        FixedTransferStore, ServiceHarness, auth, draft, handover, published, service,
    };
    use crate::domain::verify::public_jws_hash;

    const ELSEWHERE: &str = "https://id.other.example/dpp/opaque-slug";

    fn derived(uri: &str, public_jws_hash: String) -> Passport {
        let mut passport = draft();
        // A group with no schema, so that the passport can be published.
        passport.product_group = ProductGroup::Other("test-group".into());
        passport.derived_from = vec![DerivationRef {
            reference: PassportRef {
                uri: uri.to_owned(),
                public_jws_hash,
            },
            operation: SecondLifeOperation::Remanufacturing,
        }];
        passport
    }

    /// One archived version, of whichever passport is asked for.
    struct OneVersion(PassportVersion);

    #[async_trait]
    impl PassportVersionStore for OneVersion {
        async fn versions(&self, _: &str) -> Result<Vec<PassportVersion>, DppError> {
            Ok(vec![self.0.clone()])
        }

        async fn state_at(&self, _: &str, _: DateTime<Utc>) -> Result<StoredAt, DppError> {
            unreachable!("no edge is checked at a moment")
        }
    }

    async fn held(harness: &ServiceHarness, uri: &str, jws: &str) -> bool {
        let passport = derived(uri, public_jws_hash(jws));
        let found = harness.service.found_evidence(&passport, &[]).await;
        found.expect("read").edges[0].predecessor_held
    }

    /// The id at the end of an address is not enough: the edge has to pin a signature
    /// the passport held here has, or had before it was published again.
    #[tokio::test]
    async fn an_edge_names_a_local_passport_only_by_a_signature_it_has_or_had() {
        let mut harness = service();
        let mut predecessor = published();
        predecessor.public_jws_signature = Some("the.current.signature".into());
        let predecessor = harness.store(predecessor).await;
        let here = format!("https://id.example.test/dpp/{}", predecessor.id);
        let elsewhere = format!("https://id.other.example/dpp/{}", predecessor.id);

        assert!(held(&harness, &here, "the.current.signature").await);
        assert!(!held(&harness, &elsewhere, "their.own.signature").await);
        assert!(!held(&harness, &here, "the.earlier.signature").await);

        harness.service.versions = Some(Arc::new(OneVersion(PassportVersion {
            id: uuid::Uuid::now_v7(),
            passport_id: predecessor.id.to_string(),
            doc: serde_json::json!({"publicJwsSignature": "the.earlier.signature"}),
            superseded_at: Utc::now(),
        })));
        assert!(held(&harness, &here, "the.earlier.signature").await);
        assert!(!held(&harness, &elsewhere, "their.own.signature").await);
    }

    /// Answers what is attached, and only then has the next document attached: what
    /// another request does between this one's read and its write.
    #[derive(Default)]
    struct AttachedAfterTheRead {
        attached: Mutex<Vec<DerivationEvidence>>,
        next: Mutex<Option<DerivationEvidence>>,
    }

    #[async_trait]
    impl DerivationEvidenceStore for AttachedAfterTheRead {
        async fn list(&self, _: &[PassportId]) -> Result<Vec<DerivationEvidence>, DppError> {
            let mut attached = self.attached.lock().unwrap();
            let read = attached.clone();
            attached.extend(self.next.lock().unwrap().take());
            Ok(read)
        }
    }

    async fn draft_with_a_document_about_to_be_attached() -> (ServiceHarness, PassportId) {
        let mut harness = service();
        let passport = harness.store(derived(ELSEWHERE, "a".repeat(64))).await;
        harness.service.derivation_evidence = Some(Arc::new(AttachedAfterTheRead {
            next: Mutex::new(Some(DerivationEvidence {
                passport_id: passport.id,
                predecessor: ELSEWHERE.into(),
                operation: SecondLifeOperation::Remanufacturing,
                document_type: "deliveryNote".into(),
                sha256: "b".repeat(64),
                attached_at: Utc::now(),
            })),
            ..AttachedAfterTheRead::default()
        }));
        (harness, passport.id)
    }

    async fn stored_codes(harness: &ServiceHarness, id: PassportId) -> Vec<String> {
        let stored = harness.service.find_by_id(id).await.expect("stored");
        let findings = stored.lint_result.expect("a lint").findings;
        findings
            .into_iter()
            .map(|finding| finding.code)
            .filter(|code| code.starts_with("lineage.derivation_"))
            .collect()
    }

    #[tokio::test]
    async fn a_document_attached_while_the_lint_runs_is_counted() {
        let (harness, id) = draft_with_a_document_about_to_be_attached().await;
        harness.service.relint(id).await.expect("relint");
        assert_eq!(
            stored_codes(&harness, id).await,
            ["lineage.derivation_supplied_document_only"]
        );
    }

    #[tokio::test]
    async fn a_document_attached_while_the_draft_is_edited_is_counted() {
        let (harness, id) = draft_with_a_document_about_to_be_attached().await;
        let patch = serde_json::json!({"productName": "Edited"});
        let edited = harness.service.update(id, patch, &auth()).await;
        assert_eq!(edited.expect("edit").product_name, "Edited");
        assert_eq!(
            stored_codes(&harness, id).await,
            ["lineage.derivation_supplied_document_only"]
        );
    }

    /// A publish stores the lint it read before it signed, over one that an attachment
    /// wrote meanwhile.
    #[tokio::test]
    async fn a_document_attached_while_the_passport_is_signed_is_counted() {
        let (harness, id) = draft_with_a_document_about_to_be_attached().await;
        let documents = harness
            .service
            .derivation_evidence
            .clone()
            .expect("a store");
        let mut stale = harness.service.find_by_id(id).await.unwrap();
        let read = harness.service.found_evidence(&stale, &[]).await.unwrap();
        stale.lint_result = super::super::lint::compute_lint(&stale, &read);
        harness
            .repo
            .update(stale)
            .await
            .expect("the lint without the document");
        assert_eq!(
            stored_codes(&harness, id).await,
            ["lineage.derivation_unverifiable"]
        );
        assert_eq!(documents.list(&[id]).await.unwrap().len(), 1);

        let published = harness.service.publish(id, &auth()).await.expect("publish");
        assert!(published.public_jws_signature.is_some());
        assert_eq!(
            stored_codes(&harness, id).await,
            ["lineage.derivation_supplied_document_only"]
        );
    }

    /// What is attached to the passport a correction replaces counts for the correction,
    /// also when it is attached while the correction is being made.
    #[tokio::test]
    async fn a_document_attached_while_the_passport_is_corrected_is_counted() {
        let (harness, id) = draft_with_a_document_about_to_be_attached().await;
        let documents = harness.service.derivation_evidence.clone();
        let mut published = harness.service;
        published.derivation_evidence = None;
        published.publish(id, &auth()).await.expect("publish");
        published.derivation_evidence = documents;
        let harness = ServiceHarness {
            service: published,
            ..harness
        };

        let patch = serde_json::json!({"productName": "Corrected"});
        let successor = harness.service.amend(id, patch, None, &auth()).await;
        let successor = successor.expect("amend").id;
        assert_eq!(
            stored_codes(&harness, successor).await,
            ["lineage.derivation_supplied_document_only"]
        );
    }

    /// An identity service that does not answer.
    struct NoAnswer;

    #[async_trait]
    impl IdentityPort for NoAnswer {
        async fn sign_passport(
            &self,
            _: PassportId,
            _: &serde_json::Value,
        ) -> Result<SignedCredential, DppError> {
            Err(DppError::Signing("no answer".into()))
        }

        async fn verify_signature(&self, _: &str, _: &serde_json::Value) -> Result<bool, DppError> {
            Err(DppError::Signing("no answer".into()))
        }

        async fn own_did_document(&self) -> Result<serde_json::Value, DppError> {
            Err(DppError::Signing("no answer".into()))
        }
    }

    /// The lint is advice: a draft is edited while the identity service is down, and a
    /// transfer that could not be compared is reported as not checked, never as another
    /// operator's. A waste handover may be to anyone, so it needs no answer.
    #[tokio::test]
    async fn an_edit_does_not_wait_for_the_identity_service() {
        for (reason, down, expected) in [
            (
                TransferReason::Remanufacturing,
                false,
                vec!["lineage.derivation_unbacked"],
            ),
            (
                TransferReason::Remanufacturing,
                true,
                vec!["lineage.derivation_unverifiable"],
            ),
            (TransferReason::WasteHandover, false, vec![]),
            (TransferReason::WasteHandover, true, vec![]),
        ] {
            let mut harness = service();
            let mut predecessor = published();
            predecessor.public_jws_signature = Some("its.public.signature".into());
            let predecessor = harness.store(predecessor).await;
            let uri = format!("https://id.example.test/dpp/{}", predecessor.id);
            let id = harness
                .store(derived(&uri, public_jws_hash("its.public.signature")))
                .await
                .id;
            harness.service.transfer_store = Some(Arc::new(FixedTransferStore(handover(
                predecessor.id,
                reason.clone(),
                true,
            ))));
            if down {
                harness.service.identity = Arc::new(NoAnswer);
            }

            let patch = serde_json::json!({"productName": "Edited"});
            let edited = harness.service.update(id, patch, &auth()).await;
            assert_eq!(edited.expect("edit").product_name, "Edited");
            assert_eq!(
                stored_codes(&harness, id).await,
                expected,
                "{reason:?}, identity service down: {down}"
            );
        }
    }
}
