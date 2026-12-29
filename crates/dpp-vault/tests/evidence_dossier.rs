//! Round-trip: publish -> transfer -> declare EOL -> generate + persist the
//! evidence dossier -> verify it via `PassportService::verify_evidence`.
//!
//! Uses real Ed25519 signing (`dpp_vc::LocalIdentityService`, backed by a
//! throwaway on-disk keystore) and small in-memory port implementations —
//! no Docker, no Postgres. This is deliberately a lighter, faster tier than
//! the `integration-tests` feature's testcontainer-backed suite, chosen
//! because it needs genuinely valid cryptographic signatures (the
//! `integration-tests` tier's `MockIdentity` produces a non-cryptographic
//! fake JWS that would never round-trip through the verifier).

use std::collections::HashMap;
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicUsize, Ordering},
};

use async_trait::async_trait;
use chrono::Utc;
use uuid::Uuid;

use dpp_dal::in_memory_repo::InMemoryPassportRepo;
use dpp_dal::test_harness::temp_keystore_passphrase;
use dpp_domain::{
    DppError, GhostBackup, GhostRegistrySync, PassthroughRegistry,
    credential::SignedCredential,
    eol::{DeactivationReason, EolEvent},
    operator::{OperatorRole, ResponsibleOperator},
    passport::{FacilitySnapshot, ManufacturerInfo, Passport, PassportId},
    ports::{identity::IdentityPort, passport_repo::MAX_SUCCESSION_HOPS},
    product_group::ProductGroup,
    status::PassportStatus,
    transfer::{TransferChain, TransferReason},
};
use dpp_types::{
    api_key::ApiKeyScope,
    audit::{AuditRepository, GENESIS_PREV_HASH, PassportAuditEntry},
    auth::AuthContext,
    evidence::{
        CheckStatus, DossierV1, EvidenceDossierRecord, EvidenceDossierRepository,
        EvidenceDossierSummary, content_hash,
    },
    transfer::{ChainError, TransferStore, VersionedChain},
};
use dpp_vault::domain::service::{OperatorIdentity, PassportService};

// ---------------------------------------------------------------------------
// In-memory ports (no Docker/Postgres — see module doc comment)
// ---------------------------------------------------------------------------

/// Chains entries exactly as `dpp-dal::pg::repo_audit::PgAuditRepo` does —
/// read the current head's `entry_hash` (or genesis), fold it into the new
/// entry's hash, store both. Without this, `verify_audit_chain` would fail
/// on a perfectly legitimate dossier.
#[derive(Default)]
struct InMemoryAuditRepo {
    entries: Mutex<Vec<PassportAuditEntry>>,
}

#[async_trait]
impl AuditRepository for InMemoryAuditRepo {
    async fn append(&self, entry: PassportAuditEntry) -> Result<(), DppError> {
        let mut entries = self.entries.lock().unwrap();
        let prev_hash = entries
            .iter()
            .rev()
            .find(|e| e.passport_id == entry.passport_id)
            .and_then(|e| e.entry_hash.clone())
            .unwrap_or_else(|| GENESIS_PREV_HASH.to_owned());
        let mut entry = entry;
        entry.entry_hash = Some(entry.chain_hash(&prev_hash).expect("test entry hashes"));
        entry.prev_hash = Some(prev_hash);
        entries.push(entry);
        Ok(())
    }
    async fn list_by_passport(
        &self,
        passport_id: &str,
    ) -> Result<Vec<PassportAuditEntry>, DppError> {
        Ok(self
            .entries
            .lock()
            .unwrap()
            .iter()
            .filter(|e| e.passport_id == passport_id)
            .cloned()
            .collect())
    }
}

#[derive(Default)]
struct InMemoryTransferStore {
    chains: Mutex<HashMap<PassportId, TransferChain>>,
}

#[async_trait]
impl TransferStore for InMemoryTransferStore {
    async fn get_chain(
        &self,
        passport_id: PassportId,
    ) -> Result<Option<VersionedChain>, ChainError> {
        // This double never advances a revision: nothing here writes a chain
        // through the state-change log, which is the only reader of one.
        Ok(self
            .chains
            .lock()
            .unwrap()
            .get(&passport_id)
            .cloned()
            .map(|chain| VersionedChain {
                chain,
                revision: Some(0),
            }))
    }
    async fn save_chain(&self, chain: &TransferChain) -> Result<(), DppError> {
        self.chains
            .lock()
            .unwrap()
            .insert(chain.passport_id(), chain.clone());
        Ok(())
    }
}

/// In-memory `EvidenceDossierRepository` — append-only in spirit (nothing
/// here exposes an update path), mirroring `PgEvidenceDossierRepo`'s shape.
#[derive(Default)]
struct InMemoryEvidenceRepo {
    records: Mutex<Vec<EvidenceDossierRecord>>,
}

impl InMemoryEvidenceRepo {
    /// Test-only hook: overwrite a stored record in place to simulate a
    /// tampered row (the DB has no such path — this stands in for "what if
    /// storage returned altered bytes").
    fn replace(&self, record: EvidenceDossierRecord) {
        let mut records = self.records.lock().unwrap();
        if let Some(slot) = records.iter_mut().find(|r| r.id == record.id) {
            *slot = record;
        }
    }
}

#[async_trait]
impl EvidenceDossierRepository for InMemoryEvidenceRepo {
    async fn insert(&self, record: &EvidenceDossierRecord) -> Result<(), DppError> {
        self.records.lock().unwrap().push(record.clone());
        Ok(())
    }
    async fn list_by_passport(
        &self,
        passport_id: PassportId,
    ) -> Result<Vec<EvidenceDossierSummary>, DppError> {
        let mut summaries: Vec<EvidenceDossierSummary> = self
            .records
            .lock()
            .unwrap()
            .iter()
            .filter(|r| r.passport_id == passport_id)
            .map(|r| EvidenceDossierSummary {
                id: r.id,
                passport_id: r.passport_id,
                actor: r.actor.clone(),
                created_at: r.created_at,
                doc_hash: r.doc_hash.clone(),
            })
            .collect();
        summaries.sort_by_key(|s| std::cmp::Reverse(s.created_at));
        Ok(summaries)
    }
    async fn get(&self, id: Uuid) -> Result<Option<EvidenceDossierRecord>, ChainError> {
        Ok(self
            .records
            .lock()
            .unwrap()
            .iter()
            .find(|r| r.id == id)
            .cloned())
    }
    async fn get_document(&self, id: Uuid) -> Result<Option<serde_json::Value>, DppError> {
        self.records
            .lock()
            .unwrap()
            .iter()
            .find(|r| r.id == id)
            .map(|r| {
                serde_json::to_value(&r.dossier).map_err(|e| DppError::Serialisation(e.to_string()))
            })
            .transpose()
    }
}

// ---------------------------------------------------------------------------
// Harness
// ---------------------------------------------------------------------------

fn auth() -> AuthContext {
    AuthContext {
        user_id: "evidence-test".into(),
        scope: ApiKeyScope::Admin,
        key_id: None,
    }
}

/// Builds a `PassportService` wired with real Ed25519 signing and in-memory
/// ports, plus the DID the identity's did:web document actually publishes as
/// (pathless form — see `dpp_vc::did_builder`).
async fn build_service() -> (
    PassportService,
    Arc<InMemoryEvidenceRepo>,
    String,
    tempfile::TempDir,
) {
    // `tempfile` creates the directory with restrictive permissions and removes
    // it on drop; `env::temp_dir()` did neither, leaving an Ed25519 private key
    // behind on every run.
    let (key_dir, passphrase) = temp_keystore_passphrase();
    let store =
        dpp_crypto::keystore::KeyStore::create(key_dir.path().join("keystore.json"), &passphrase)
            .expect("open keystore");
    store.generate_key("root").expect("generate key");
    let base_url = "evidence-test.example.com".to_owned();
    let issuer_did = format!("did:web:{}", base_url.replace(':', "%3A"));
    let identity = Arc::new(dpp_vc::LocalIdentityService::new(
        Arc::new(store),
        "root".to_owned(),
        base_url,
    ));

    let evidence_store = Arc::new(InMemoryEvidenceRepo::default());
    let service = service_over(identity, evidence_store.clone());

    (service, evidence_store, issuer_did, key_dir)
}

fn service_over(
    identity: Arc<dyn IdentityPort>,
    evidence_store: Arc<InMemoryEvidenceRepo>,
) -> PassportService {
    PassportService::new(
        Arc::new(InMemoryPassportRepo::default()),
        identity,
        Arc::new(PassthroughRegistry::new()),
        Arc::new(InMemoryAuditRepo::default()),
        Arc::new(dpp_common::event::NoOpEventBus),
        Arc::new(GhostRegistrySync),
        Arc::new(GhostBackup),
        OperatorIdentity {
            legal_name: "Test Operator GmbH".to_owned(),
            country: "DE".to_owned(),
        },
        "https://resolver.example.com".to_owned(),
    )
    .with_transfer_store(Arc::new(InMemoryTransferStore::default()))
    .with_evidence_store(evidence_store)
}

/// A node that cannot read its own keys, and counts how often it was asked.
#[derive(Default)]
struct UnreadableIdentity {
    asked: AtomicUsize,
}

#[async_trait]
impl IdentityPort for UnreadableIdentity {
    async fn sign_passport(
        &self,
        _passport_id: PassportId,
        _payload: &serde_json::Value,
    ) -> Result<SignedCredential, DppError> {
        Err(DppError::Signing("unreadable".into()))
    }

    async fn verify_signature(
        &self,
        _jws: &str,
        _payload: &serde_json::Value,
    ) -> Result<bool, DppError> {
        Err(DppError::Signing("unreadable".into()))
    }

    async fn own_did_document(&self) -> Result<serde_json::Value, DppError> {
        self.asked.fetch_add(1, Ordering::Relaxed);
        Err(DppError::Signing("unreadable".into()))
    }
}

fn draft_passport() -> Passport {
    Passport {
        id: PassportId::new(),
        batch_id: None,
        serial_number: None,
        product_name: "Evidence Dossier Test Widget".into(),
        product_group: ProductGroup::Textile,
        applicable_instruments: Vec::new(),
        granularity: None,
        manufacturer: ManufacturerInfo {
            name: "Evidence Test GmbH".into(),
            address: "Berlin, DE".into(),
            registered_trade_name: None,
            electronic_address: None,
            country: None,
            did_web_url: None,
            registered_trade_mark: None,
            website: None,
            email: None,
            telephone: None,
            identifier: None,
        },
        materials: vec![],
        co2e_per_unit: None,
        repairability_score: None,
        compliance_result: None,
        lint_result: None,
        product_group_data: None,
        status: PassportStatus::Draft,
        qr_code_url: None,
        jws_signature: None,
        public_jws_signature: None,
        disclosure_signatures: Default::default(),
        created_at: Utc::now(),
        updated_at: Utc::now(),
        published_at: None,
        placed_on_market_date: None,
        schema_version: "1.0.0".into(),
        retention_locked: false,
        version: 1,
        supersedes_id: None,
        derived_from: Vec::new(),
        component_refs: Vec::new(),
        life_status: None,
        personal_data: Default::default(),
        retention_until: None,
        product_id: None,
        commodity_code: None,
        // Set directly rather than via a registry reader (none configured in
        // this harness) — sidesteps the Annex III in-force completeness gate
        // regardless of whether "textile" happens to be in force.
        operator_identifier: Some("did:web:evidence-test.example.com".into()),
        responsible_operator: None,
        facility: Some(FacilitySnapshot {
            scheme: "gln".into(),
            value: "1234567890128".into(),
            name: "Test Facility".into(),
            country: "DE".into(),
            address: None,
            identifier: None,
            locality: None,
            region: None,
        }),
        seal: None,
        carrier_serial: None,
        content_specifications: Default::default(),
        left_out: Default::default(),
    }
}

// ---------------------------------------------------------------------------
// The tests
// ---------------------------------------------------------------------------

/// A complete handover through the service, as the two routes drive it.
async fn hand_over(
    service: &PassportService,
    id: PassportId,
    from: &str,
    to: &str,
    auth: &AuthContext,
) {
    let operator = |did: &str| ResponsibleOperator {
        did: did.into(),
        name: "An Operator".into(),
        role: OperatorRole::Distributor,
        eu_operator_id: None,
        eu_operator_id_scheme: None,
        registered_trade_name: None,
        postal_address: None,
        electronic_address: None,
        country: "DE".into(),
        identifier: None,
    };
    service
        .initiate_transfer(
            id,
            operator(from),
            operator(to),
            TransferReason::Sale,
            Some("evidence dossier test".into()),
            auth,
        )
        .await
        .expect("initiate transfer");
    service
        .accept_transfer(id, auth)
        .await
        .expect("accept transfer");
}

/// A correction gets a new id, and the handovers before it stay in the chain of the
/// passport it replaced. The dossier of the correction carries that chain too.
#[tokio::test]
async fn the_dossier_of_a_correction_carries_the_handovers_before_it() {
    let (service, _evidence, issuer_did, _key_dir) = build_service().await;
    let auth = auth();
    let created = service
        .create(draft_passport(), &auth)
        .await
        .expect("create");
    let first = service.publish(created.id, &auth).await.expect("publish");
    let buyer = "did:web:buyer.invalid";
    hand_over(&service, first.id, &issuer_did, buyer, &auth).await;

    let correct = |id: PassportId, name: &'static str| {
        let (service, auth) = (&service, &auth);
        async move {
            service
                .amend(id, serde_json::json!({ "productName": name }), None, auth)
                .await
                .expect("amend")
        }
    };
    // Corrected twice, with a handover only before the first correction, then one
    // more on the passport that is current.
    let second = correct(first.id, "Corrected").await;
    let third = correct(second.id, "Corrected again").await;
    hand_over(&service, third.id, buyer, "did:web:recycler.invalid", &auth).await;

    let record = service
        .generate_evidence(third.id, &auth)
        .await
        .expect("generate evidence");
    let of = |chain: &TransferChain| (chain.passport_id(), chain.records().len());
    assert_eq!(
        record
            .dossier
            .earlier_transfer_chains
            .iter()
            .map(of)
            .collect::<Vec<_>>(),
        [(first.id, 1)],
        "the second passport was never handed over, so it has no chain"
    );
    assert_eq!(
        record.dossier.transfer_chain.as_ref().map(of),
        Some((third.id, 1))
    );
    // A verifier that does not know the member learns it from the version. A dossier
    // without one stays at the version every verifier reads.
    assert_eq!(record.dossier.manifest.format_version, "2");
    let plain = service
        .generate_evidence(first.id, &auth)
        .await
        .expect("generate evidence");
    assert_eq!(plain.dossier.manifest.format_version, "1");

    // As stored, and as an uploaded document, which is read and compared whole.
    let report = service.verify_evidence(record.id).await.expect("verify");
    assert!(report.all_verified(), "{report:#?}");
    let document = serde_json::to_vec(&record.dossier).expect("serialises");
    let report = service
        .verify_uploaded_evidence(&document)
        .await
        .expect("reads");
    assert!(report.all_verified(), "{report:#?}");

    // Left out, it is missed: the manifest commits to it.
    let mut shortened = record.dossier.clone();
    shortened.earlier_transfer_chains.clear();
    let shortened = serde_json::to_vec(&shortened).expect("serialises");
    let report = service
        .verify_uploaded_evidence(&shortened)
        .await
        .expect("reads");
    assert!(report.any_failed(), "{report:#?}");
}

/// The verdict of `service` on who signed `dossier`, uploaded as a file.
async fn issuer_key(service: &PassportService, dossier: &DossierV1) -> CheckStatus {
    let document = serde_json::to_vec(dossier).expect("serialises");
    let report = service
        .verify_uploaded_evidence(&document)
        .await
        .expect("reads");
    let check = report.checks.into_iter().find(|c| c.name == "issuer_key");
    check.expect("the report says who signed").status
}

/// Two services under one DID, each with a key of its own: the second one is
/// somebody who signs in the first one's name. Its dossier is sound in itself,
/// and only the first one's own document tells.
#[tokio::test]
async fn a_dossier_somebody_else_signed_in_this_nodes_name_is_refused() {
    let (node, _evidence, _issuer_did, _key_dir) = build_service().await;
    let (somebody, _evidence, _issuer_did, _key_dir) = build_service().await;
    let auth = auth();
    let mut dossiers = Vec::new();
    for service in [&node, &somebody] {
        let draft = service
            .create(draft_passport(), &auth)
            .await
            .expect("create");
        service.publish(draft.id, &auth).await.expect("publish");
        let record = service.generate_evidence(draft.id, &auth).await;
        dossiers.push(record.expect("generate evidence").dossier);
    }
    let [own, forged] = dossiers.try_into().expect("two dossiers");

    assert_eq!(issuer_key(&node, &own).await, CheckStatus::Pass);
    assert!(issuer_key(&node, &forged).await.is_failure());

    // An issuer nobody can ask is not a forgery, and not confirmed either.
    let mut unreachable = own;
    unreachable.manifest.issuer_did = "did:web:nobody.invalid".into();
    assert!(issuer_key(&node, &unreachable).await.is_unconfirmed());
}

/// A node that cannot read its own document cannot tell its own dossier from anybody
/// else's. It says so, and does not take the published copy instead: a cache may still
/// serve one with a key that was revoked here.
#[tokio::test]
async fn a_node_that_cannot_read_its_own_document_asks_nobody_else() {
    let (node, _evidence, _issuer_did, _key_dir) = build_service().await;
    let auth = auth();
    let draft = node.create(draft_passport(), &auth).await.expect("create");
    node.publish(draft.id, &auth).await.expect("publish");
    let record = node.generate_evidence(draft.id, &auth).await;
    let own = record.expect("generate evidence").dossier;

    let identity = Arc::new(UnreadableIdentity::default());
    let node = service_over(identity.clone(), Arc::default());
    let CheckStatus::Unconfirmed(reason) = issuer_key(&node, &own).await else {
        panic!("the signer cannot be confirmed");
    };

    assert!(
        reason.contains("this node could not read its own DID document"),
        "{reason}"
    );
    assert_eq!(identity.asked.load(Ordering::Relaxed), 1);
}

/// A document names the issuer whose address is asked, so one that is not a dossier is
/// refused before that.
#[tokio::test]
async fn a_document_that_is_not_a_dossier_starts_no_lookup() {
    let identity = Arc::new(UnreadableIdentity::default());
    let node = service_over(identity.clone(), Arc::default());

    let document = br#"{"manifest":{"issuerDid":"did:web:issuer.example"}}"#;
    let read = node.verify_uploaded_evidence(document).await;

    assert!(read.is_err(), "{read:?}");
    assert_eq!(identity.asked.load(Ordering::Relaxed), 0);
}

/// Nothing limits how often a passport is corrected, so nothing may be lost when it was
/// corrected often. The walk along a printed label has a limit; this one has none.
#[tokio::test]
async fn a_passport_corrected_very_often_still_has_its_dossier() {
    let (service, _evidence, issuer_did, _key_dir) = build_service().await;
    let auth = auth();
    let created = service
        .create(draft_passport(), &auth)
        .await
        .expect("create");
    let first = service.publish(created.id, &auth).await.expect("publish");
    hand_over(
        &service,
        first.id,
        &issuer_did,
        "did:web:buyer.invalid",
        &auth,
    )
    .await;
    let mut current = first.id;
    for n in 0..=MAX_SUCCESSION_HOPS {
        let patch = serde_json::json!({ "productName": format!("Correction {n}") });
        let corrected = service.amend(current, patch, None, &auth).await;
        current = corrected.expect("amend").id;
    }

    let record = service
        .generate_evidence(current, &auth)
        .await
        .expect("generate evidence");
    let earlier = &record.dossier.earlier_transfer_chains;
    assert_eq!(earlier.len(), 1);
    assert_eq!(earlier[0].passport_id(), first.id);
}

#[tokio::test]
async fn generate_evidence_fails_for_a_draft_passport() {
    let (service, _evidence, _issuer_did, _key_dir) = build_service().await;
    let auth = auth();
    let created = service
        .create(draft_passport(), &auth)
        .await
        .expect("create");

    let err = service
        .generate_evidence(created.id, &auth)
        .await
        .expect_err("draft passport has no signature to export");
    assert!(matches!(err, ChainError::Other(DppError::Validation(_))));
}

#[tokio::test]
async fn publish_transfer_eol_then_generate_verifies_and_persists() {
    let (service, evidence, issuer_did, _key_dir) = build_service().await;
    let auth = auth();

    let created = service
        .create(draft_passport(), &auth)
        .await
        .expect("create");
    let published = service.publish(created.id, &auth).await.expect("publish");
    assert_eq!(published.status, PassportStatus::Published);
    assert!(published.jws_signature.is_some());
    assert!(published.public_jws_signature.is_some());

    // Two handovers: from this operator to a buyer, and from the buyer on. This
    // node signs both, and the buyer's DID names no document it could sign for.
    let buyer = "did:web:buyer.invalid";
    for (from, to) in [
        (issuer_did.as_str(), buyer),
        (buyer, "did:web:recycler.invalid"),
    ] {
        hand_over(&service, published.id, from, to, &auth).await;
    }

    // End of life.
    let eol = EolEvent::new(
        published.id,
        DeactivationReason::Destroyed { derogation: None },
        issuer_did.clone(),
    );
    service
        .declare_eol(published.id, eol, false, None, &auth)
        .await
        .expect("declare eol");

    // Generate the dossier and persist it.
    let record = service
        .generate_evidence(published.id, &auth)
        .await
        .expect("generate evidence");

    assert_eq!(record.actor, "evidence-test");
    assert_eq!(record.passport_id, published.id);
    let recomputed = content_hash(&serde_json::to_value(&record.dossier).unwrap())
        .expect("stored dossier canonicalises");
    assert_eq!(
        record.doc_hash, recomputed,
        "stored doc_hash must match a fresh recomputation over the stored dossier"
    );

    let dossier = &record.dossier;
    assert_eq!(
        dossier.transfer_chain.as_ref().map(|c| c.records().len()),
        Some(2)
    );
    assert!(dossier.eol_event.is_some(), "EOL event should be present");
    assert!(
        dossier.calc_receipts.is_empty(),
        "calc receipts are always empty in v1"
    );
    assert!(
        dossier.checkpoint.is_none(),
        "checkpoint is always absent in v1"
    );

    // Verify the stored dossier — must come back clean.
    let report = service
        .verify_evidence(record.id)
        .await
        .expect("verify freshly generated dossier");
    assert!(
        report.all_verified(),
        "clean dossier must verify: {report:#?}"
    );
    assert_eq!(report.exit_code(), 0);

    // Tamper: flip one byte in the stored record (standing in for storage
    // returning altered bytes) and confirm verification names the break
    // rather than reporting false-green.
    let mut tampered = record.clone();
    tampered.dossier.audit_entries[0].action = "tampered".into();
    evidence.replace(tampered);

    let tampered_report = service
        .verify_evidence(record.id)
        .await
        .expect("a tampered-but-structurally-valid dossier must still parse");
    assert!(
        tampered_report.any_failed(),
        "tampered audit row must be detected"
    );
    let audit_check = tampered_report
        .checks
        .iter()
        .find(|c| c.name == "audit_chain")
        .unwrap();
    assert!(matches!(
        audit_check.status,
        dpp_types::evidence::CheckStatus::Fail(_)
    ));

    // Generating a second dossier and listing must return both, newest first.
    // A short sleep avoids a `created_at` tie with `record` under fast clocks.
    tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    let record2 = service
        .generate_evidence(published.id, &auth)
        .await
        .expect("generate a second dossier");
    let summaries = service
        .list_evidence(published.id)
        .await
        .expect("list evidence");
    assert_eq!(summaries.len(), 2);
    assert_eq!(summaries[0].id, record2.id, "newest dossier must be first");
    assert_eq!(summaries[1].id, record.id);
}
