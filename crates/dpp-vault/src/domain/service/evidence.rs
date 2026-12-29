//! Evidence dossiers: assemble, generate + persist, list, fetch, and verify
//! a passport's self-contained signed proof snapshot. See `dpp_types::evidence`
//! for the wire format. The audit trail's own wire type
//! (`dpp_types::audit::PassportAuditEntry`) is already the exact type the dossier
//! wants — no mapping step needed.

use std::collections::BTreeMap;

use dpp_domain::{
    error::DppError,
    graph::DEFAULT_DEPTH_CAP,
    passport::{ComponentRef, PassportId},
    status::PassportStatus,
};
use dpp_types::audit::PassportAuditEntry;
use dpp_types::evidence::{
    DossierManifest, DossierV1, EvidenceDossierRecord, EvidenceDossierSummary, SignedLayer,
    VerificationReport, compute_content_hashes, content_hash,
};
use dpp_types::transfer::{ChainError, RefusedChain};
use uuid::Uuid;

use super::PassportService;
use crate::domain::verify::{
    DEFAULT_NODE_CAP, DossierParseError, IssuerDocument, TreeReport, UploadedDossier,
    fetch_public_json, verify_tree,
};

impl PassportService {
    /// Generate an evidence dossier for a passport and persist it. Returns
    /// the stored record (id, actor, doc hash, and the dossier itself).
    #[tracing::instrument(skip(self, auth), fields(passport_id = %id))]
    pub async fn generate_evidence(
        &self,
        id: PassportId,
        auth: &dpp_types::auth::AuthContext,
    ) -> Result<EvidenceDossierRecord, ChainError> {
        let dossier = self.assemble_dossier(id).await?;
        let store = self.evidence_store.as_ref().ok_or_else(|| {
            DppError::Internal("evidence store not configured on this service".into())
        })?;
        let doc_hash = content_hash(
            &serde_json::to_value(&dossier).map_err(|e| DppError::Serialisation(e.to_string()))?,
        )
        .map_err(|e| DppError::Serialisation(e.to_string()))?;
        let record = EvidenceDossierRecord {
            id: Uuid::now_v7(),
            passport_id: id,
            actor: auth.user_id.clone(),
            created_at: dossier.manifest.created_at,
            doc_hash,
            dossier,
        };
        store.insert(&record).await?;
        Ok(record)
    }

    /// List stored dossier summaries for a passport, newest first.
    /// 404s if the passport itself doesn't exist.
    pub async fn list_evidence(
        &self,
        id: PassportId,
    ) -> Result<Vec<EvidenceDossierSummary>, DppError> {
        self.find_by_id(id).await?;
        let store = self.evidence_store.as_ref().ok_or_else(|| {
            DppError::Internal("evidence store not configured on this service".into())
        })?;
        store.list_by_passport(id).await
    }

    /// Fetch one stored dossier by id.
    pub async fn get_evidence(
        &self,
        dossier_id: Uuid,
    ) -> Result<EvidenceDossierRecord, ChainError> {
        let store = self.evidence_store.as_ref().ok_or_else(|| {
            DppError::Internal("evidence store not configured on this service".into())
        })?;
        Ok(store
            .get(dossier_id)
            .await?
            .ok_or_else(|| DppError::NotFound(dossier_id.to_string()))?)
    }

    /// Verify a stored dossier's signatures and hash chains.
    ///
    /// A stored dossier whose transfer chain dpp-core refuses to read is
    /// verified from the document as stored, which reports the transfer-chain
    /// check failed and every other check as usual. If the rest of that document
    /// cannot be read either, the answer is the refusal itself
    /// ([`ChainError::Refused`]), never an internal error.
    pub async fn verify_evidence(
        &self,
        dossier_id: Uuid,
    ) -> Result<VerificationReport, ChainError> {
        let record = match self.get_evidence(dossier_id).await {
            Ok(record) => record,
            Err(ChainError::Refused(refused)) => {
                return self.verify_stored_document(dossier_id, refused).await;
            }
            Err(e) => return Err(e),
        };
        // The record already carries a typed `DossierV1` — verify it directly
        // rather than serialising to bytes and re-parsing through
        // `verify_dossier_json`, which exists for the *uploaded-document* path
        // where the input genuinely starts as untyped bytes.
        let issuer = self
            .issuer_document(&record.dossier.manifest.issuer_did)
            .await;
        Ok(crate::domain::verify::verify_dossier(
            &record.dossier,
            issuer.as_ref().into(),
            self.seal_inspector.as_deref(),
        ))
    }

    /// Verify a dossier document from outside this node.
    ///
    /// The document names the issuer that is looked up, so it is read first: one
    /// that is not a dossier starts no request.
    ///
    /// # Errors
    /// [`DossierParseError`] when the document is not a dossier.
    pub async fn verify_uploaded_evidence(
        &self,
        document: &[u8],
    ) -> Result<VerificationReport, DossierParseError> {
        let dossier = UploadedDossier::read(document)?;
        let issuer = self.issuer_document(dossier.issuer_did()).await;
        Ok(dossier.verify(issuer.as_ref().into(), self.seal_inspector.as_deref()))
    }

    /// The DID document `did` publishes, and where it was read: this node's own
    /// from its key store, any other from the address the DID names.
    ///
    /// When the node cannot read its own, it cannot tell whether `did` is its own
    /// either, so nobody else is asked: a cached copy of the published document may
    /// still hold a key that this node has revoked.
    ///
    /// The reason when there is none. It goes into the report, where it says why
    /// the signer could not be confirmed.
    async fn issuer_document(&self, did: &str) -> Result<PublishedDocument, String> {
        let document = self.identity.own_did_document().await.map_err(|e| {
            tracing::warn!(error = %e, "could not read this node's DID document to check a dossier");
            "this node could not read its own DID document".to_owned()
        })?;
        if document.get("id").and_then(serde_json::Value::as_str) == Some(did) {
            return Ok(PublishedDocument {
                document,
                source: "this node's own DID document".into(),
            });
        }
        match fetch_remote_did_document(did).await {
            Ok(document) => Ok(PublishedDocument {
                document,
                source: format!("the DID document {did} publishes"),
            }),
            Err(e) => {
                // The error names the address asked, which an operator needs to find
                // the cause. It comes from the dossier, and `did_web_url` bounds it.
                tracing::warn!(error = %e, "could not read a dossier issuer's DID document");
                Err("its published DID document could not be read".into())
            }
        }
    }

    /// Verify one stored dossier from its document as stored, reading it the
    /// way an uploaded one is read, because it has no typed `DossierV1` to verify.
    ///
    /// That path also runs `input_fidelity`, which compares the document with
    /// what was read from it. The typed path of [`Self::verify_evidence`] has no
    /// document to compare, so this report carries one check that one lacks.
    /// A document whose remainder cannot be read either is answered with
    /// `refused`, the refusal that sent it here.
    async fn verify_stored_document(
        &self,
        dossier_id: Uuid,
        refused: RefusedChain,
    ) -> Result<VerificationReport, ChainError> {
        let store = self.evidence_store.as_ref().ok_or_else(|| {
            DppError::Internal("evidence store not configured on this service".into())
        })?;
        let document = store
            .get_document(dossier_id)
            .await?
            .ok_or_else(|| DppError::NotFound(dossier_id.to_string()))?;
        let bytes =
            serde_json::to_vec(&document).map_err(|e| DppError::Serialisation(e.to_string()))?;
        self.verify_uploaded_evidence(&bytes)
            .await
            .map_err(|_| ChainError::Refused(refused))
    }

    /// Walk the component tree below `component_refs`: each node's pin, and the
    /// signature of each node whose pin matched. Components are fetched over the
    /// guarded outbound path, and issuer documents through the issuer directory.
    pub(crate) async fn verify_component_tree(
        &self,
        component_refs: &[ComponentRef],
    ) -> TreeReport {
        let issuer_document = |did: String, now: bool| async move {
            let directory = self.issuer_directory.as_ref()?;
            if now {
                directory.did_document_now(&did).await
            } else {
                directory.did_document(&did).await
            }
        };
        verify_tree(
            component_refs,
            fetch_public_json,
            issuer_document,
            DEFAULT_DEPTH_CAP,
            DEFAULT_NODE_CAP,
        )
        .await
    }

    /// Assemble the evidence dossier for a passport. Requires the passport to
    /// have been published at least once (a `Draft` has no signature to
    /// export yet).
    #[tracing::instrument(skip(self), fields(passport_id = %id))]
    async fn assemble_dossier(&self, id: PassportId) -> Result<DossierV1, ChainError> {
        let passport = self.find_by_id(id).await?;
        if matches!(passport.status, PassportStatus::Draft) {
            return Err(DppError::Validation(
                "cannot export evidence for a draft passport — publish it first".into(),
            )
            .into());
        }

        let audit_raw = self.audit.list_by_passport(&id.to_string()).await?;

        let (full_view_payload, public_view_payload) = published_views(&audit_raw)
            .ok_or_else(|| {
                DppError::Internal(format!(
                    "passport {id} is {:?} but has no \"published\" audit entry with a signed-payload snapshot",
                    passport.status
                ))
            })?;

        let jws_signature = passport.jws_signature.clone().ok_or_else(|| {
            DppError::Internal(format!(
                "passport {id} has no jws_signature despite non-draft status"
            ))
        })?;
        let public_jws_signature = passport.public_jws_signature.clone().ok_or_else(|| {
            DppError::Internal(format!(
                "passport {id} has no public_jws_signature despite non-draft status"
            ))
        })?;

        let eol_event = declared_eol(&audit_raw);

        let mut earlier_transfer_chains = Vec::new();
        let mut transfer_chain = None;
        if let Some(store) = &self.transfer_store {
            transfer_chain = store.get_chain(id).await?.map(|stored| stored.chain);
            for earlier in self.replaced_passports(&passport).await? {
                if let Some(stored) = store.get_chain(earlier).await? {
                    earlier_transfer_chains.push(stored.chain);
                }
            }
            // Oldest first, as the handovers took place.
            earlier_transfer_chains.reverse();
        }

        let own_doc = self.identity.own_did_document().await?;
        let issuer_did = own_doc
            .get("id")
            .and_then(|v| v.as_str())
            .ok_or_else(|| {
                DppError::Internal("identity service's DID document has no \"id\"".into())
            })?
            .to_string();

        let mut did_documents = BTreeMap::new();
        did_documents.insert(issuer_did.clone(), own_doc);

        // Best-effort: fetch each transfer counterparty's DID document over
        // HTTPS, for a reader who wants to know who the parties are. An
        // unresolvable remote DID is simply left out of the map: no check needs
        // it, because both signatures on a transfer record are this node's.
        for chain in earlier_transfer_chains.iter().chain(&transfer_chain) {
            for record in chain.records() {
                for did in [&record.from_operator.did, &record.to_operator.did] {
                    if did_documents.contains_key(did) {
                        continue;
                    }
                    match fetch_remote_did_document(did).await {
                        Ok(doc) => {
                            did_documents.insert(did.clone(), doc);
                        }
                        Err(e) => {
                            tracing::warn!(
                                passport_id = %id,
                                did = %did,
                                error = %e,
                                "evidence export: could not fetch counterparty DID document (non-fatal, no check reads it)"
                            );
                        }
                    }
                }
            }
        }

        let ruleset_version = passport
            .compliance_result
            .as_ref()
            .and_then(|r| r.ruleset_version.clone());

        // Attest the component tree (BOM) when this passport declares one: verify
        // it now and embed the report, bound into the dossier via content_hashes.
        let component_graph = if passport.component_refs.is_empty() {
            None
        } else {
            let report = self.verify_component_tree(&passport.component_refs).await;
            Some(serde_json::to_value(report).map_err(|e| DppError::Serialisation(e.to_string()))?)
        };

        // The qualified seal, with the preimage it was taken over. Included
        // because a dossier is what an authority is handed and the seal is the
        // one member carrying an eIDAS Art. 35(2) presumption — and because it
        // is unreachable from the dossier otherwise: the seal is stripped from
        // both views above, since it covers the full-payload signature rather
        // than any redaction of it. `None` when the seal is still queued.
        let qualified_seal = passport.seal.as_ref().and_then(|seal| {
            let jws = passport.jws_signature.as_ref()?;
            let payload_hash = crate::domain::service::seal::seal_digest(&passport)?;
            // Read once: `binding` and `validation` below must agree, and two
            // separate calls could in principle answer differently — which would
            // put a dossier on the record contradicting itself.
            let binding = self
                .seal_inspector
                .as_ref()
                .map_or(dpp_types::SealBinding::Unknown, |i| {
                    i.binding(seal, &payload_hash)
                });
            // Stamped at generation like every other finding here: judged
            // against an attested sealing time where the seal carries one, and
            // against this clock otherwise — which is why the moment used
            // travels inside the answer.
            let certificate = self
                .seal_inspector
                .as_ref()
                .and_then(|i| i.certificate_standing(seal, chrono::Utc::now()));
            Some(serde_json::json!({
                "seal": seal,
                // Served so a verifier holding only this file has both the CAdES
                // and what it should be checked against, with no reconstruction.
                "signedOverJws": jws,
                "payloadHash": payload_hash,
                // Whether the seal actually covers the signature served beside
                // it — and this is not decoration.
                //
                // The JWS above is the passport's *current* one. A passport
                // re-published after sealing carries a seal over the previous
                // signature until the drain catches up, and if the drain is
                // exhausted that window has no end. A dossier pairing the two
                // silently would hand an authority a seal that does not verify
                // against the document beside it — which reads as tampering,
                // rather than as the stale seal it is.
                //
                // Reported rather than allowed to block generation: a dossier
                // must be producible in whatever state the passport is actually
                // in, and saying so plainly beats refusing to say anything.
                "binding": binding,
                // The same reading in ETSI EN 319 102-1's words — the vocabulary
                // an auditor's own validation tooling reports in, and the one
                // CIR (EU) 2025/1945 points at for qualified seals. Derived, not
                // a second check.
                //
                // It never says `totalPassed`: that requires the signer's
                // certificate to have been validated, which this node does not
                // do. A dossier reader seeing `coversThisSignature` and no such
                // caveat could reasonably conclude otherwise.
                "validation": dpp_types::SealValidationStatus::of(&binding, certificate.as_ref()),
                // Whether the certificate was valid when the seal was made —
                // Art. 32(1)(b)'s second limb, and the question an authority
                // holding this file would otherwise have to answer by finding a
                // CRL from years ago. A `B-LT` seal carries one; this reads it.
                "certificate": certificate,
                // Who issued the certificate behind the seal.
                //
                // The dossier already named *which* certificate, as a thumbprint
                // — enough to ask an auditor's question about, and not enough to
                // answer the first one anybody actually has. A self-signed
                // development seal and a QTSP's are the same field otherwise, and
                // telling them apart meant parsing the CAdES by hand.
                //
                // The one fact that decides whether anything else in this section
                // carries weight, so it travels with it rather than being
                // recoverable from it.
                "origin": self.seal_inspector.as_ref().and_then(|i| i.origin(seal)),
                // What the bytes carry, beside what was asked for — a seal
                // weaker than ordered is otherwise visible only in a drain log
                // that no dossier reader has.
                "evidencedLevel": self
                    .seal_inspector
                    .as_ref()
                    .and_then(|i| i.evidenced_level(seal)),
                // A third party's statement of when this was sealed, as opposed
                // to `seal.sealedAt`, which is the sealing node's own clock. An
                // authority reading a dossier has no other way to reach it — the
                // token is inside the CAdES.
                "attestedSealedAt": self
                    .seal_inspector
                    .as_ref()
                    .and_then(|i| i.attested_sealing_time(seal)),
                // Stamped at generation, like every other finding here. A reader
                // opening this file in 2035 needs to know the archival
                // protection had not already lapsed when it was made — and
                // cannot recompute it against the clock of the day it is read,
                // because that answer would be about a different moment.
                "archival": self.seal_inspector.as_ref().map_or(
                    dpp_types::ArchivalFreshness::Unknown,
                    |i| i.archival_freshness(seal, chrono::Utc::now()),
                ),
            }))
        });

        let mut dossier = DossierV1 {
            manifest: DossierManifest {
                format_version: DossierManifest::format_version_of(&earlier_transfer_chains)
                    .to_owned(),
                passport_id: id.to_string(),
                issuer_did,
                created_at: chrono::Utc::now(),
                node_version: env!("CARGO_PKG_VERSION").to_string(),
                core_version: dpp_domain::VERSION.to_string(),
                ruleset_version,
                content_hashes: BTreeMap::new(),
            },
            manifest_jws: String::new(),
            full_view: SignedLayer {
                payload: full_view_payload,
                jws: jws_signature,
            },
            public_view: SignedLayer {
                payload: public_view_payload,
                jws: public_jws_signature,
            },
            did_documents,
            audit_entries: audit_raw,
            transfer_chain,
            earlier_transfer_chains,
            eol_event,
            checkpoint: None,
            calc_receipts: Vec::new(),
            component_graph,
            qualified_seal,
        };

        dossier.manifest.content_hashes =
            compute_content_hashes(&dossier).map_err(|e| DppError::Serialisation(e.to_string()))?;
        let manifest_value = serde_json::to_value(&dossier.manifest)
            .map_err(|e| DppError::Serialisation(e.to_string()))?;
        let signed = self.identity.sign_passport(id, &manifest_value).await?;
        dossier.manifest_jws = signed.jws;

        Ok(dossier)
    }
}

/// The two payloads a passport's signatures cover, `(full view, public view)`,
/// as the most recent `"published"` audit entry recorded them.
///
/// The exact bytes that were signed, never reconstructed from the current
/// passport row, which may have since mutated (suspend/retire/eol change
/// `status` without re-signing). See `publish.rs` for why this metadata is
/// stamped there. `None` when no publish has stamped a snapshot.
///
/// Public so a dossier built outside the node — the demo corpus in
/// `ops/demo/dossiers/` — can be held to the same rule the assembler applies.
#[must_use]
pub fn published_views(
    audit: &[PassportAuditEntry],
) -> Option<(serde_json::Value, serde_json::Value)> {
    let metadata = audit
        .iter()
        .rev()
        .find(|e| e.action == "published")?
        .metadata
        .as_ref()?;
    Some((
        metadata.get("fullViewPayload")?.clone(),
        metadata.get("publicViewPayload")?.clone(),
    ))
}

/// The end-of-life record: the metadata of the `"deactivated"` audit entry
/// `declare_eol` appends (`eol.rs`). There is no separate EOL repository, so a
/// dossier's `eolEvent` is exactly this. `None` for a passport never declared
/// end-of-life.
///
/// Public for the same reason as [`published_views`].
#[must_use]
pub fn declared_eol(audit: &[PassportAuditEntry]) -> Option<serde_json::Value> {
    audit
        .iter()
        .rev()
        .find(|e| e.action == "deactivated")
        .and_then(|e| e.metadata.clone())
}

/// A DID document read where its owner publishes it.
struct PublishedDocument {
    document: serde_json::Value,
    source: String,
}

impl<'a> From<Result<&'a PublishedDocument, &'a String>> for IssuerDocument<'a> {
    fn from(read: Result<&'a PublishedDocument, &'a String>) -> Self {
        match read {
            Ok(published) => Self::Known {
                document: &published.document,
                source: &published.source,
            },
            Err(reason) => Self::Unknown(reason),
        }
    }
}

/// Fetch the `did:web` document of a transfer's other party, or of the issuer an
/// uploaded dossier names.
///
/// Both DIDs come from a caller, on `POST /dpp/{id}/transfer/initiate` or in the
/// uploaded file — so the fetch target is chosen by an API
/// client, not by this operator, and a transfer party's document is embedded in the
/// dossier the call returns. That combination is a read primitive, not a blind fetch,
/// which is why it goes through the shared guarded path
/// ([`dpp_common::outbound`]) rather than a bare client: the guard refuses
/// internal targets, redirects are not followed so a public host cannot bounce
/// into the internal network, the body is capped, and the request times out.
async fn fetch_remote_did_document(did: &str) -> Result<serde_json::Value, DppError> {
    let url = crate::domain::verify::did_web_url(did).map_err(DppError::Internal)?;
    dpp_common::outbound::fetch_json(
        &dpp_common::outbound::guarded_client(),
        &url,
        dpp_common::outbound::DEFAULT_MAX_BODY,
    )
    .await
    .map_err(|e| DppError::Internal(format!("{url}: {e}")))
}

#[cfg(test)]
mod tests {
    use dpp_domain::DppError;

    use super::fetch_remote_did_document;

    #[tokio::test]
    async fn a_non_web_did_is_refused_before_any_document_fetch() {
        assert!(matches!(
            fetch_remote_did_document("did:key:z6Mk").await,
            Err(DppError::Internal(_))
        ));
    }
}
