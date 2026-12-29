//! Continuity-tier hooks: every change to a passport's public state queues a
//! reconcile. Drives the real `PassportService` lifecycle with in-memory ports
//! and real Ed25519 signing — no Docker.
//!
//! Scope note: the service's whole continuity responsibility is *enqueue*. It
//! deliberately never touches object storage — deciding put-vs-remove and
//! driving the store belongs to the node's drain, which converges on the
//! passport's current status (see `dpp-node/tests/snapshot_outbox.rs`). So these
//! tests assert only that each lifecycle transition records a reconcile for the
//! right passport. The byte-identical render + JWS-travels contract is
//! unit-tested in `service::mod`.

use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use chrono::Utc;
use dpp_common::event::{self, DppEvent, EventBus, EventBusError};

use dpp_dal::in_memory_repo::InMemoryPassportRepo;
use dpp_dal::test_harness::temp_keystore_passphrase;
use dpp_domain::{
    DppError, GhostBackup, GhostRegistrySync, PassthroughRegistry,
    eol::{DeactivationReason, EolEvent},
    passport::{FacilitySnapshot, ManufacturerInfo, Passport, PassportId},
    product_group::ProductGroup,
    status::PassportStatus,
};
use dpp_types::{
    api_key::ApiKeyScope,
    audit::{AuditRepository, GENESIS_PREV_HASH, PassportAuditEntry},
    auth::AuthContext,
    snapshot::{SnapshotOutbox, SnapshotOutboxCounts, SnapshotReconcileRow},
};
use dpp_vault::domain::service::{OperatorIdentity, PassportService};

// ---------------------------------------------------------------------------
// In-memory ports (no Docker/Postgres) — the two the lifecycle actually needs.
// ---------------------------------------------------------------------------

/// Chains entries exactly as `PgAuditRepo` does, so the lifecycle's audit
/// appends succeed.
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

/// In-memory reconcile outbox — records every enqueue in order so a test can
/// assert which passports the lifecycle queued. Models the Postgres upsert: one
/// row per passport, re-armed rather than duplicated. Cloneable; clones share state.
#[derive(Default, Clone)]
struct InMemorySnapshotOutbox {
    /// Every enqueue call, in order (including repeats — the point of the
    /// idempotence assertion is that the *queue* dedupes, not the call log).
    calls: Arc<Mutex<Vec<PassportId>>>,
}

#[async_trait]
impl SnapshotOutbox for InMemorySnapshotOutbox {
    async fn enqueue(&self, passport_id: PassportId) -> Result<(), DppError> {
        self.calls.lock().unwrap().push(passport_id);
        Ok(())
    }
    async fn due(&self, _limit: i64) -> Result<Vec<SnapshotReconcileRow>, DppError> {
        // The upsert collapses repeats to one pending row per passport.
        let calls = self.calls.lock().unwrap();
        let mut seen = Vec::new();
        for id in calls.iter() {
            if !seen.contains(id) {
                seen.push(*id);
            }
        }
        Ok(seen
            .into_iter()
            .map(|passport_id| SnapshotReconcileRow {
                id: uuid::Uuid::now_v7(),
                passport_id,
                attempts: 0,
                written_at: chrono::Utc::now(),
                read_at: chrono::Utc::now(),
            })
            .collect())
    }
    async fn enqueue_divergent(&self, _limit: i64) -> Result<u64, DppError> {
        // The repair sweep is a database-level query with no service-side
        // behaviour to exercise here; its semantics are pinned against real
        // Postgres in `dpp-dal`'s pg_integration suite.
        Ok(0)
    }
    async fn enqueue_stale(
        &self,
        _older_than: chrono::Duration,
        _limit: i64,
    ) -> Result<u64, DppError> {
        // Same as the sweep above: the refresh pass is a query, pinned against
        // real Postgres rather than modelled here.
        Ok(0)
    }
    async fn mark_reconciled(&self, _row: &SnapshotReconcileRow) -> Result<bool, DppError> {
        Ok(true)
    }
    async fn mark_attempt_failed(
        &self,
        _row: &SnapshotReconcileRow,
        _m: String,
    ) -> Result<bool, DppError> {
        Ok(true)
    }
    async fn mark_exhausted(
        &self,
        _row: &SnapshotReconcileRow,
        _m: String,
    ) -> Result<bool, DppError> {
        Ok(true)
    }
    async fn status_counts(&self) -> Result<SnapshotOutboxCounts, DppError> {
        Ok(SnapshotOutboxCounts::default())
    }
}

impl InMemorySnapshotOutbox {
    /// How many times `passport_id` was queued for reconcile.
    fn enqueue_count(&self, passport_id: PassportId) -> usize {
        self.calls
            .lock()
            .unwrap()
            .iter()
            .filter(|id| **id == passport_id)
            .count()
    }
}

// ---------------------------------------------------------------------------
// Harness
// ---------------------------------------------------------------------------

fn auth() -> AuthContext {
    AuthContext {
        user_id: "snapshot-test".into(),
        scope: ApiKeyScope::Admin,
        key_id: None,
    }
}

/// A `PassportService` with real signing + in-memory ports + the reconcile
/// outbox, plus the identity it signs with and the base64 public key that
/// checks those signatures.
///
/// The identity and key are handed back because the snapshot-bound contract
/// test needs to verify what this service produced, and re-deriving a key from
/// a second keystore would verify nothing.
///
/// 🚨 The `TempDir` is returned, not dropped here. `dpp-crypto 0.20.0` holds the
/// key records in memory, so letting the directory go still signs today — the
/// harness worked by accident. `CLAUDE.md`'s test-keystore rule says to return
/// it alongside the store, and the day the keystore reads back from disk is not
/// the day to discover why.
async fn build_service() -> (
    PassportService,
    InMemorySnapshotOutbox,
    Arc<dpp_vc::LocalIdentityService>,
    dpp_crypto::jws::PublicKey,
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
    let did_document = dpp_vc::build_did_document(&store, "snapshot-test.example.com", "root")
        .expect("build did document");
    let identity = Arc::new(dpp_vc::LocalIdentityService::new(
        Arc::new(store),
        "root".to_owned(),
        "snapshot-test.example.com".to_owned(),
    ));
    // The key, as a verifier gets it: resolved from the document by the `kid` a
    // token this identity signed names.
    let probe = dpp_domain::ports::identity::IdentityPort::sign_passport(
        identity.as_ref(),
        PassportId::new(),
        &serde_json::json!({}),
    )
    .await
    .expect("sign probe")
    .jws;
    let public_key = dpp_crypto::jws::resolve_verification_key(&did_document, &probe)
        .expect("did document carries the signing key");

    let snapshots = InMemorySnapshotOutbox::default();
    let service = PassportService::new(
        Arc::new(InMemoryPassportRepo::default()),
        Arc::clone(&identity) as Arc<dyn dpp_domain::ports::identity::IdentityPort>,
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
    .with_snapshot_outbox(Arc::new(snapshots.clone()));
    (service, snapshots, identity, public_key, key_dir)
}

fn draft_passport() -> Passport {
    Passport {
        id: PassportId::new(),
        batch_id: None,
        serial_number: None,
        product_name: "Continuity Snapshot Widget".into(),
        product_group: ProductGroup::Textile,
        applicable_instruments: Vec::new(),
        granularity: None,
        manufacturer: ManufacturerInfo {
            name: "Snapshot Test GmbH".into(),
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
        // Set directly (no registry reader in this harness) so the Annex III /
        // Art. 13 completeness gate at publish is satisfied.
        operator_identifier: Some("did:web:snapshot-test.example.com".into()),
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
// Tests
// ---------------------------------------------------------------------------

#[tokio::test]
async fn publish_enqueues_a_reconcile() {
    let (service, outbox, _identity, _key, _key_dir) = build_service().await;
    let auth = auth();

    let created = service
        .create(draft_passport(), &auth)
        .await
        .expect("create");
    // A draft is not public — nothing to reconcile yet.
    assert_eq!(
        outbox.enqueue_count(created.id),
        0,
        "creating a draft must not queue a reconcile"
    );

    let published = service.publish(created.id, &auth).await.expect("publish");
    assert_eq!(
        outbox.enqueue_count(published.id),
        1,
        "publish must queue exactly one reconcile"
    );
}

#[tokio::test]
async fn suspend_enqueues_a_reconcile() {
    let (service, outbox, _identity, _key, _key_dir) = build_service().await;
    let auth = auth();

    let created = service
        .create(draft_passport(), &auth)
        .await
        .expect("create");
    let published = service.publish(created.id, &auth).await.expect("publish");

    service
        .suspend(published.id, &auth, None)
        .await
        .expect("suspend");

    // Publish queued one, suspend queues the second: the static tier must be
    // told the passport left the public tier, or it keeps serving `active`.
    assert_eq!(
        outbox.enqueue_count(published.id),
        2,
        "suspend must queue a reconcile"
    );
}

#[tokio::test]
async fn declaring_end_of_life_enqueues_a_reconcile() {
    let (service, outbox, _identity, _key, _key_dir) = build_service().await;
    let auth = auth();

    let created = service
        .create(draft_passport(), &auth)
        .await
        .expect("create");
    let published = service.publish(created.id, &auth).await.expect("publish");

    let eol = EolEvent::new(
        published.id,
        DeactivationReason::Destroyed { derogation: None },
        "did:web:snapshot-test.example.com",
    );
    service
        .declare_eol(published.id, eol, false, None, &auth)
        .await
        .expect("declare eol");

    // The live public read serves only `Published`, so a deactivated passport
    // must not keep answering `published` from the static tier under a still
    // valid signature.
    assert_eq!(
        outbox.enqueue_count(published.id),
        2,
        "end-of-life must queue a reconcile"
    );
}

#[tokio::test]
async fn repeated_state_changes_collapse_to_one_pending_reconcile() {
    let (service, outbox, _identity, _key, _key_dir) = build_service().await;
    let auth = auth();

    let created = service
        .create(draft_passport(), &auth)
        .await
        .expect("create");
    let published = service.publish(created.id, &auth).await.expect("publish");
    service
        .suspend(published.id, &auth, None)
        .await
        .expect("suspend");

    // Two lifecycle transitions, two enqueue calls...
    assert_eq!(outbox.enqueue_count(published.id), 2);

    // ...but one pending row: a reconcile names a passport, not an action, so a
    // second change while one is still queued is subsumed by it rather than
    // stacking a duplicate. This is what the `passport_id UNIQUE` upsert buys.
    let due = outbox.due(50).await.expect("due");
    assert_eq!(
        due.len(),
        1,
        "repeat changes to one passport must collapse to a single pending reconcile"
    );
    assert_eq!(due[0].passport_id, published.id);
}

// ---------------------------------------------------------------------------
// The bound this side writes is the bound core's verifier reads
// ---------------------------------------------------------------------------
//
// `render_public_snapshot` and `dpp_vc::verify_snapshot_bound` are two crates
// agreeing on three key names (`asOf`, `validUntil`, `snapshotJwsSignature`)
// and on what the proof covers — the document *without* the proof. Nothing
// mechanical holds them together: renaming a key on either side leaves both
// compiling and every existing test here green, and the first sign would be a
// holder being told a perfectly good snapshot is unproven.
//
// These two pin the agreement from the producing side. `odal snapshot verify`
// reads the same pair from the consuming side.

/// A snapshot the node actually rendered verifies as `Current`.
#[tokio::test]
async fn a_rendered_snapshot_verifies_under_the_operators_key() {
    use chrono::SubsecRound as _;

    let (service, _outbox, identity, public_key, _key_dir) = build_service().await;
    let auth = auth();
    let created = service
        .create(draft_passport(), &auth)
        .await
        .expect("create");
    let published = service.publish(created.id, &auth).await.expect("publish");

    // The drain truncates to whole seconds so the signed claim and the object
    // metadata cannot disagree about the same instant; match it here.
    let as_of = Utc::now().trunc_subsecs(0);
    let valid_until = as_of + chrono::Duration::days(7);
    let bytes = dpp_vault::public_view::render_public_snapshot(
        identity.as_ref(),
        &published,
        as_of,
        valid_until,
    )
    .await
    .expect("render the snapshot");
    let document: serde_json::Value = serde_json::from_slice(&bytes).expect("the snapshot is JSON");

    let bound =
        dpp_vc::verify_snapshot_bound(&document, &public_key, as_of + chrono::Duration::days(1));

    assert!(
        matches!(bound, dpp_vc::SnapshotBound::Current { .. }),
        "a freshly rendered snapshot must verify as Current, got {bound:?}"
    );
}

/// 🚨 Removing the proof from a rendered snapshot yields `Absent`, not
/// `Expired` — the dates survive the edit and mean nothing without it.
///
/// This is the distinction `odal snapshot verify` reports as unverifiable. It is
/// pinned here, against a real rendered document, because a hand-built fixture
/// could agree with the verifier while disagreeing with what the node writes.
#[tokio::test]
async fn a_rendered_snapshot_with_its_proof_removed_is_absent_not_expired() {
    use chrono::SubsecRound as _;

    let (service, _outbox, identity, public_key, _key_dir) = build_service().await;
    let auth = auth();
    let created = service
        .create(draft_passport(), &auth)
        .await
        .expect("create");
    let published = service.publish(created.id, &auth).await.expect("publish");

    let as_of = Utc::now().trunc_subsecs(0);
    let bytes = dpp_vault::public_view::render_public_snapshot(
        identity.as_ref(),
        &published,
        as_of,
        as_of + chrono::Duration::days(7),
    )
    .await
    .expect("render the snapshot");
    let mut document: serde_json::Value =
        serde_json::from_slice(&bytes).expect("the snapshot is JSON");

    let removed = document
        .as_object_mut()
        .expect("the snapshot is an object")
        .remove("snapshotJwsSignature");
    assert!(
        removed.is_some(),
        "the rendered snapshot must carry a proof under this exact key — if this \
         fails, the producer and `verify_snapshot_bound` have drifted apart"
    );

    let bound = dpp_vc::verify_snapshot_bound(&document, &public_key, as_of);

    assert_eq!(
        bound,
        dpp_vc::SnapshotBound::Absent,
        "a stripped proof is Absent, never Expired: the dates are still there and \
         nothing vouches for them"
    );
}

// ---------------------------------------------------------------------------
// Events
// ---------------------------------------------------------------------------

/// Keeps every event the service publishes, so a test can read them back.
#[derive(Clone, Default)]
struct RecordingEventBus(Arc<Mutex<Vec<DppEvent>>>);

#[async_trait]
impl EventBus for RecordingEventBus {
    async fn publish(&self, event: &DppEvent) -> Result<(), EventBusError> {
        self.0.lock().unwrap().push(event.clone());
        Ok(())
    }
}

impl RecordingEventBus {
    fn of_type(&self, event_type: &str) -> Vec<DppEvent> {
        self.0
            .lock()
            .unwrap()
            .iter()
            .filter(|e| e.event_type == event_type)
            .cloned()
            .collect()
    }
}

/// `supersede` publishes `dpp.passport.superseded`, the same event `amend`
/// does, and refreshes the superseded passport's snapshot.
///
/// Both routes end in `supersede_predecessor`, which publishes the event, so
/// linking an existing successor notifies a subscriber exactly as issuing a
/// corrected one does. Nothing pinned that, and documentation came to say the
/// opposite.
#[tokio::test]
async fn supersede_publishes_the_superseded_event() {
    let (mut service, outbox, _identity, _key, _key_dir) = build_service().await;
    let events = RecordingEventBus::default();
    service.events = Arc::new(events.clone());
    let auth = auth();

    let predecessor = service
        .create(draft_passport(), &auth)
        .await
        .expect("create");
    let predecessor = service
        .publish(predecessor.id, &auth)
        .await
        .expect("publish");

    let mut successor = draft_passport();
    successor.supersedes_id = Some(predecessor.id);
    let successor = service
        .create(successor, &auth)
        .await
        .expect("create the successor");
    let successor = service
        .publish(successor.id, &auth)
        .await
        .expect("publish the successor");

    service
        .supersede(predecessor.id, successor.id, None, &auth)
        .await
        .expect("supersede");

    let superseded = events.of_type(event::subjects::PASSPORT_SUPERSEDED);
    assert_eq!(
        superseded.len(),
        1,
        "supersede must publish exactly one superseded event"
    );
    assert_eq!(superseded[0].data["passportId"], predecessor.id.to_string());
    assert_eq!(superseded[0].data["successorId"], successor.id.to_string());
    assert_eq!(superseded[0].data["status"], "superseded");

    // One reconcile at publish, one when it was superseded.
    assert_eq!(outbox.enqueue_count(predecessor.id), 2);
}
