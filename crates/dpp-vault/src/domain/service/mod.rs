//! Core domain service for the passport lifecycle (create → publish → suspend → retire).
//!
//! Split by lifecycle stage — each sibling file is one or more `impl
//! PassportService` blocks for the same type. Every method that changes state
//! commits it through `commit_change`: the write, its audit entry and its
//! webhook deliveries commit together, and the event bus publish follows the
//! commit, best effort — a failure is logged, never propagated, since the DB
//! write is the source of truth.
//!
//! - `query` — read paths: `find_*`, `list`, `count`, `history`
//! - `create` — `create`, `update`, and their helpers `apply_patch`/`apply_compliance`/`apply_lint`
//! - `publish` — `publish` and its private helpers `validate_schema_for_publish`/`build_carrier_url`
//! - `amend` — `amend`: issue a corrected successor and supersede its predecessor
//! - `lint` — `relint` (advisory lint re-check; never blocks publish)
//! - `derivation` — what backs a passport's `derivedFrom` edges, and attaching a document to one
//! - `responsible_operator` — the statement ESPR Annex III point (k) asks of a passport
//! - `lifecycle` — `suspend`, `retire`
//! - `eol` — `declare_eol`
//! - `transfer` — `initiate_transfer`, `accept_transfer`
//! - `evidence` — `generate_evidence`/`list_evidence`/`get_evidence`/`verify_evidence`
//! - `seal` — reserved seat for the eIDAS seal step in `publish` (not wired yet)
//!

mod amend;
pub use amend::AmendError;
mod claim;
mod create;
mod derivation;
/// What create asks of an assembled draft that needs no store, shared with the
/// dry-run route so a preview cannot pass what a create refuses.
pub(crate) use create::check_new_draft;
/// The component-reference rule, shared with the create handler so the two
/// entry points cannot drift apart on what a valid BOM entry is.
pub(crate) use create::validate_component_ref;
mod eol;
mod evidence;
/// Public: the demo dossier corpus is generated and tested outside the node,
/// and must derive its views and EOL record the way the assembler does.
pub use evidence::{declared_eol, published_views};
mod label_lock;
mod lifecycle;
mod lint;
mod publish;
mod responsible_operator;
/// Public: the demo dossier generator stamps its passport's retention horizon
/// and carrier URL with the function publish uses, rather than a copy of it.
pub use publish::stamp_publish_obligations;
mod query;
pub mod registry_abandon;
pub mod registry_handle;
/// Public: the versions route has to tell apart the two ways of having no
/// archived version, because only one of them is answered by the live record.
pub use query::{LabelResolution, StateAt, VersionAt, archived_passport};
/// Public: the seal route and the evidence dossier both need `seal_digest` to
/// state which digest a seal covers.
pub mod seal;
#[cfg(test)]
pub(super) mod test_support;
mod transfer;

use std::sync::Arc;

use crate::middleware::credential::CredentialDirectory;

use dpp_common::event::{DppEvent, EventBus};
use dpp_domain::passport::{Passport, PassportId};
use dpp_domain::{
    DppError, ports::backup::BackupCopyPort, ports::compliance::ComplianceRegistry,
    ports::identity::IdentityPort, ports::passport_repo::PassportRepository,
    ports::registry_sync::RegistrySyncPort,
};
use dpp_types::{
    STANDALONE_OPERATOR_ID,
    audit::AuditRepository,
    evidence::EvidenceDossierRepository,
    node_signal::NodeSignals,
    operator::OperatorConfigRepository,
    registry_sync::{RegistryStatusIntent, RegistrySyncOutbox},
    registry_transfer::RegistryTransferOutbox,
    seal::SealOutbox,
    snapshot::SnapshotOutbox,
    state_change::{PassportWrite, StateChange, StateChangeLog, WebhookEvent},
    transfer::{TransferStore, VersionedChain},
    webhook::WebhookOutbox,
};

/// This node's operator, as the EU registry needs to see it.
///
/// The two fields travel together because they are read from the same
/// `OperatorConfig` row and both land on the registration payload's operator
/// identifier. Grouping them also keeps two same-typed strings from being
/// passed positionally, where a swap would file registrations under a legal
/// name of `"DE"` without the compiler objecting.
#[derive(Debug, Clone, Default)]
pub struct OperatorIdentity {
    /// Legal name of the economic operator (`OperatorConfig.legal_name`).
    /// The registry rejects a registration whose operator carries no name.
    pub legal_name: String,
    /// ISO 3166-1 alpha-2 country of registration (`OperatorConfig.country`).
    pub country: String,
}

/// Core domain service for the passport lifecycle.
///
/// Orchestrates create / update / publish / suspend / retire and history
/// with audit logging, event emission, compliance enrichment, and EU registry sync.
/// Single-tenant: the service has no tenant/operator scope — one service per node.
pub struct PassportService {
    pub repo: Arc<dyn PassportRepository>,
    pub identity: Arc<dyn IdentityPort>,
    pub compliance: Arc<dyn ComplianceRegistry>,
    pub audit: Arc<dyn AuditRepository>,
    pub events: Arc<dyn EventBus>,
    pub registry_sync: Arc<dyn RegistrySyncPort>,
    pub backup: Arc<dyn BackupCopyPort>,
    /// Transactional outbox for EU registry registration. When present (the
    /// Postgres node), publish persists the passport and enqueues its
    /// registration atomically, and a background drain task calls
    /// `registry_sync` — so a killed node never loses a registration. When
    /// `None` (test doubles / in-memory repo), publish falls back to the legacy
    /// inline path.
    pub registry_outbox: Option<Arc<dyn RegistrySyncOutbox>>,
    /// Outcomes of the node's own work that leave no other trace: how signing
    /// went at publish, and how an operator's ruleset reload went. Read by the
    /// node-health route, so they survive a restart. `None` (test doubles) leaves
    /// failures on the Prometheus counters alone, and the route omits the signals.
    pub signals: Option<Arc<dyn NodeSignals>>,
    /// Archived versions of passports — EN 18221:2026 clause 4.2.
    ///
    /// This is now the only thing in this struct called an archive, and it is
    /// the standard's sense of the word: the history of a passport that is
    /// still live. Two others wore it and no longer do — the terminal lifecycle
    /// status is `Retired`, and `backup` above is the ESPR Art. 10(4) back-up
    /// copy.
    ///
    /// 🚨 `backup` is not a weaker version of this field and does not stand in
    /// for it. Clause 4.2 expects archived versions to be held by the back-up
    /// provider as well as by this node, so the provider is not exempt — but
    /// `BackupCopyPort` has no method that carries a series, so whatever a
    /// provider does about clause 4.2 happens outside this struct. Inside it,
    /// this field is the whole of our clause 4.2 read path.
    ///
    /// `None` disables the versions route. It does **not** disable archiving —
    /// the passport store archives every change it writes, whatever is wired
    /// here.
    pub versions: Option<Arc<dyn dpp_types::audit::PassportVersionStore>>,
    /// Finds the passport that replaced a superseded one, so a printed carrier
    /// keeps landing on the current record.
    ///
    /// `None` leaves a superseded passport serving its own frozen view, which is
    /// what every deployment did before this existed. That view is signed and
    /// verifiable; its `status` is the publish-time one, which is the residue
    /// this does not reach for a passport with no successor.
    pub successors: Option<Arc<dyn dpp_types::successor::SuccessorLookup>>,
    /// Persistence for transfer-of-responsibility chains. `None` disables
    /// the transfer endpoints (test doubles without a transfer store).
    pub transfer_store: Option<Arc<dyn TransferStore>>,
    /// Transactional outbox for EU registry transfer notifications. When present
    /// (the Postgres node), accepting a transfer persists the chain and enqueues
    /// the notification atomically, and the node's drain task notifies the
    /// registry with backoff — so a killed node never loses a handover the
    /// registry is owed. `None` (test doubles / in-memory stores) falls back to
    /// a plain chain write.
    pub transfer_outbox: Option<Arc<dyn RegistryTransferOutbox>>,
    /// Persistence for generated evidence dossiers. `None` disables the
    /// evidence-generation endpoint (test doubles without an evidence store).
    pub evidence_store: Option<Arc<dyn EvidenceDossierRepository>>,
    /// Where the component-tree walk reads the DID documents of the issuers its
    /// components name. `None` (test doubles) asks nobody.
    pub issuer_directory: Option<Arc<dyn CredentialDirectory>>,
    /// The documents attached to passports' `derivedFrom` edges, read by the
    /// lineage lint. `None` (test doubles) means no document is found. Written
    /// through [`Self::changes`].
    pub derivation_evidence: Option<Arc<dyn dpp_types::DerivationEvidenceStore>>,
    /// This operator's own legal identity, sourced from `OperatorConfig` at
    /// startup and stamped onto every EU registry registration payload.
    pub operator: OperatorIdentity,
    /// Reader for the operator's registry identity (default facility per ESPR
    /// Annex III, primary operator identifier per Art. 13). Read **live** on
    /// create so changes made via the API/CLI take effect without a node restart.
    /// `None` disables stamping (e.g. in tests that don't exercise it).
    pub registry_reader: Option<Arc<dyn OperatorConfigRepository>>,
    /// Delivery outbox for signed outbound webhooks. When present, each emitted
    /// event is fanned out (after-commit, best-effort) to matching subscriptions;
    /// the node's drain task performs the signed HTTP POST. `None` (test doubles
    /// / deployments without webhooks) simply skips enqueue.
    pub webhooks: Option<Arc<dyn WebhookOutbox>>,
    /// Commits a state change in one transaction: the passport write and the
    /// version it archives, the transfer chain, the registry rows, the audit
    /// entry and the webhook deliveries. When present (the Postgres node), no
    /// part of a change is written without the rest. `None` (test doubles over
    /// in-memory ports) writes the parts one after another through the separate
    /// ports above, with webhook deliveries enqueued after the passport write.
    pub changes: Option<Arc<dyn StateChangeLog>>,
    /// Durable reconcile queue for the static continuity tier. When present,
    /// every change to a passport's public state (publish, suspend, retire,
    /// end-of-life) enqueues a reconcile row after commit; the node's drain task
    /// re-derives and mirrors — or retires — the public view, so a published
    /// passport stays reachable under a stable path when the live node is down.
    /// `None` disables the tier (test doubles / deployments without object
    /// storage).
    pub snapshot_outbox: Option<Arc<dyn SnapshotOutbox>>,
    /// Durable queue for eIDAS qualified sealing. When present, publish enqueues
    /// the digest of the freshly-signed passport after commit and the node's
    /// drain task applies the QTSP seal with backoff. `None` (test doubles, or a
    /// node with no QTSP configured) means published passports carry no seal —
    /// visibly absent rather than faked, which is what the trust report reports.
    pub seal_outbox: Option<Arc<dyn SealOutbox>>,
    /// Reads a stored seal's certificate, for the seal read route.
    ///
    /// Independent of [`Self::seal_outbox`] on purpose: a node that no longer
    /// seals — the provider was dropped, or this is a standalone vault serving
    /// retired passports — still serves seals it holds, and *those* are the ones
    /// whose origin a reader most needs. Tying the two would make the answer
    /// disappear exactly when the seal is oldest and least self-explanatory.
    ///
    /// `None` means the route reports the origin as unread rather than as any
    /// particular finding.
    pub seal_inspector: Option<Arc<dyn dpp_types::SealInspector>>,
    /// Public base URL under which this deployment serves its continuity
    /// snapshots, if it serves them at all.
    ///
    /// Declared to the EU registry as the passport's independently-hosted
    /// back-up. `None` — the default — means no back-up is declared: writing
    /// snapshots to object storage is not the same as publishing them, and a
    /// URL the registry cannot fetch is worse than none.
    pub snapshot_public_base_url: Option<String>,
    /// Who hosts that back-up — ESPR Annex III point (l), declared to the EU
    /// registry beside the back-up URL.
    ///
    /// The registry refuses a declared back-up link with no provider named
    /// (Art. 10(4): the copy is made available *through* one), so a node that
    /// sets [`snapshot_public_base_url`](Self::snapshot_public_base_url) must set
    /// this too. The binary enforces that at boot; this type does not, so a
    /// service built without it queues registrations the adapter will refuse.
    pub service_provider: Option<dpp_domain::ports::registry_sync::ServiceProviderRef>,
    /// Base URL the resolver serves on, used to build each passport's carrier
    /// (QR) URL at publish. A constructor argument with no default: it is
    /// signed into every carrier, so a fallback here would be a guess about
    /// where the resolver lives — the same guess `RESOLVER_BASE_URL` stopped
    /// making in the binaries. A binary reads it through
    /// `dpp_common::config::resolver_base_url`.
    pub resolver_base_url: String,
}

impl PassportService {
    /// Construct the service with all required port adapters.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        repo: Arc<dyn PassportRepository>,
        identity: Arc<dyn IdentityPort>,
        compliance: Arc<dyn ComplianceRegistry>,
        audit: Arc<dyn AuditRepository>,
        events: Arc<dyn EventBus>,
        registry_sync: Arc<dyn RegistrySyncPort>,
        backup: Arc<dyn BackupCopyPort>,
        operator: OperatorIdentity,
        resolver_base_url: String,
    ) -> Self {
        Self {
            repo,
            identity,
            compliance,
            audit,
            events,
            registry_sync,
            backup,
            registry_outbox: None,
            signals: None,
            versions: None,
            successors: None,
            transfer_store: None,
            transfer_outbox: None,
            evidence_store: None,
            issuer_directory: None,
            derivation_evidence: None,
            operator,
            registry_reader: None,
            webhooks: None,
            changes: None,
            snapshot_outbox: None,
            seal_outbox: None,
            seal_inspector: None,
            snapshot_public_base_url: None,
            service_provider: None,
            resolver_base_url,
        }
    }

    /// Provide the archived-version store, enabling the versions route.
    ///
    /// Read-side only. Versions are *written* by the passport store, in the
    /// transaction of each change, so a node that leaves this out still archives
    /// and has an archive nothing reads.
    #[must_use]
    pub fn with_versions(mut self, store: Arc<dyn dpp_types::audit::PassportVersionStore>) -> Self {
        self.versions = Some(store);
        self
    }

    /// Provide the successor lookup, so a retired passport's carrier resolves on
    /// to the record that replaced it.
    #[must_use]
    pub fn with_successors(
        mut self,
        lookup: Arc<dyn dpp_types::successor::SuccessorLookup>,
    ) -> Self {
        self.successors = Some(lookup);
        self
    }

    /// Provide the transfer-chain store, enabling the transfer-of-responsibility
    /// endpoints.
    #[must_use]
    pub fn with_transfer_store(mut self, store: Arc<dyn TransferStore>) -> Self {
        self.transfer_store = Some(store);
        self
    }

    /// Provide the lookup of issuer DID documents that the component-tree walk
    /// checks signatures against. Without it they are reported `unconfirmed`.
    #[must_use]
    pub fn with_issuer_directory(mut self, directory: Arc<dyn CredentialDirectory>) -> Self {
        self.issuer_directory = Some(directory);
        self
    }

    /// Provide the evidence-dossier store, enabling dossier generation.
    #[must_use]
    pub fn with_evidence_store(mut self, store: Arc<dyn EvidenceDossierRepository>) -> Self {
        self.evidence_store = Some(store);
        self
    }

    /// Provide the store of documents attached to `derivedFrom` edges.
    #[must_use]
    pub fn with_derivation_evidence(
        mut self,
        store: Arc<dyn dpp_types::DerivationEvidenceStore>,
    ) -> Self {
        self.derivation_evidence = Some(store);
        self
    }

    /// Provide the transactional registry-sync outbox. When set, publish routes
    /// the passport write + registration enqueue through a single transaction
    /// (`commit_publish`) and the inline fire-after-commit register call is
    /// skipped — the node's drain task performs registration instead.
    #[must_use]
    pub fn with_registry_outbox(mut self, outbox: Arc<dyn RegistrySyncOutbox>) -> Self {
        self.registry_outbox = Some(outbox);
        self
    }

    /// Record the outcomes this service sees in the database, so the node-health
    /// route reports them across restarts.
    #[must_use]
    pub fn with_signals(mut self, signals: Arc<dyn NodeSignals>) -> Self {
        self.signals = Some(signals);
        self
    }

    /// Declare the public base URL of this deployment's continuity snapshots,
    /// so registrations can carry the passport's back-up link.
    #[must_use]
    pub fn with_snapshot_public_base_url(mut self, base_url: String) -> Self {
        self.snapshot_public_base_url = Some(base_url.trim_end_matches('/').to_owned());
        self
    }

    /// Name the service provider hosting this deployment's back-up copy, so
    /// registrations declare it beside the back-up link.
    #[must_use]
    pub fn with_service_provider(
        mut self,
        provider: dpp_domain::ports::registry_sync::ServiceProviderRef,
    ) -> Self {
        self.service_provider = Some(provider);
        self
    }

    /// Provide the transactional outbox for EU registry transfer notifications.
    /// With it, accepting a transfer commits the chain and enqueues the
    /// notification in one transaction.
    #[must_use]
    pub fn with_transfer_outbox(mut self, outbox: Arc<dyn RegistryTransferOutbox>) -> Self {
        self.transfer_outbox = Some(outbox);
        self
    }

    /// Provide the reader used to stamp the default facility (ESPR Annex III) and
    /// primary operator identifier (ESPR Art. 13) onto new passports. Read live on
    /// each create, so `odal facility`/`operator-id` changes apply immediately.
    #[must_use]
    pub fn with_registry_reader(mut self, reader: Arc<dyn OperatorConfigRepository>) -> Self {
        self.registry_reader = Some(reader);
        self
    }

    /// Provide the webhook delivery outbox, enabling signed outbound webhooks.
    /// Each subsequent `emit` fans the event out to matching subscriptions.
    #[must_use]
    pub fn with_webhooks(mut self, outbox: Arc<dyn WebhookOutbox>) -> Self {
        self.webhooks = Some(outbox);
        self
    }

    /// Provide the state-change log, so every change commits in one transaction
    /// with its audit entry, registry rows and webhook deliveries.
    #[must_use]
    pub fn with_state_changes(mut self, log: Arc<dyn StateChangeLog>) -> Self {
        self.changes = Some(log);
        self
    }

    /// Provide the continuity-snapshot reconcile outbox, enabling the static
    /// public tier: every change to a passport's public state queues a reconcile
    /// that the node's drain task converges against object storage.
    #[must_use]
    pub fn with_snapshot_outbox(mut self, outbox: Arc<dyn SnapshotOutbox>) -> Self {
        self.snapshot_outbox = Some(outbox);
        self
    }

    /// Provide the qualified-seal outbox, enabling eIDAS sealing: every publish
    /// queues the digest of the freshly-signed passport for the node's drain task
    /// to seal at the QTSP.
    #[must_use]
    pub fn with_seal_outbox(mut self, outbox: Arc<dyn SealOutbox>) -> Self {
        self.seal_outbox = Some(outbox);
        self
    }

    /// Provide the seal inspector, so the seal read route can report whether a
    /// provider issued the certificate behind a stored seal or the node signed
    /// it itself.
    #[must_use]
    pub fn with_seal_inspector(mut self, inspector: Arc<dyn dpp_types::SealInspector>) -> Self {
        self.seal_inspector = Some(inspector);
        self
    }

    /// The event a state change publishes, in the envelope every consumer reads.
    fn event(event_type: &str, data: serde_json::Value) -> DppEvent {
        DppEvent::v1(event_type, STANDALONE_OPERATOR_ID, data)
    }

    /// Commit `change`, then publish `event` on the event bus.
    ///
    /// Webhook subscribers are sent `event` too, as the same envelope with the
    /// same id. With a state-change log their deliveries are queued in the
    /// change's own transaction, so a change that commits cannot lose them.
    /// Without one (test doubles), the parts are written one after another and
    /// the deliveries enqueued after them, best effort.
    ///
    /// The bus publish always follows the commit: it leaves the database, so it
    /// cannot join the transaction. A failure is logged and never propagated,
    /// since the database is the source of truth.
    ///
    /// Returns the passport as written, when the change wrote one.
    async fn commit_change(
        &self,
        change: StateChange,
        event: DppEvent,
    ) -> Result<Option<Passport>, DppError> {
        let written = match &self.changes {
            Some(log) => {
                let body = serde_json::to_string(&event)
                    .map_err(|e| DppError::Serialisation(e.to_string()))?;
                let mut change = change.with_webhook(WebhookEvent {
                    event_type: event.event_type.clone(),
                    body,
                    request_id: dpp_common::request_id::current(),
                });
                // What `RequestStampedAudit` does for the separate path.
                change.audit = change
                    .audit
                    .with_request_id(dpp_common::request_id::current());
                log.commit(change).await?
            }
            None => {
                let written = self.commit_separately(change).await?;
                self.enqueue_webhooks(&event).await;
                written
            }
        };
        self.publish_event(&event).await;
        Ok(written)
    }

    /// `change`, recording the status the EU registry is owed when this node
    /// registers passports at all. A node with no registry outbox owes the
    /// registry nothing, so nothing is recorded.
    fn owing_registry_status(
        &self,
        change: StateChange,
        intent: RegistryStatusIntent,
    ) -> StateChange {
        if self.registry_outbox.is_some() {
            change.with_registry_intent(intent)
        } else {
            change
        }
    }

    /// [`Self::commit_change`] for a change that writes the passport, returning
    /// it as written.
    async fn commit_passport_change(
        &self,
        change: StateChange,
        event: DppEvent,
    ) -> Result<Passport, DppError> {
        self.commit_change(change, event)
            .await?
            .ok_or_else(|| DppError::Internal("a passport change wrote no passport".into()))
    }

    /// The parts of `change` written one after another through the separate
    /// ports, for a service with no state-change log.
    ///
    /// **It can leave part of a change written.** Each write commits by itself, in
    /// this order: the passport, with its registration where the registry outbox
    /// takes both; the status the registry is owed; the transfer chain; the audit
    /// entry. The first failure is returned and ends it, and what was written before
    /// it stays. A suspension whose registry status cannot be queued is a suspended
    /// passport with no audit entry, answered as an error.
    ///
    /// No shipped program takes this path: `dpp-node` and `dpp-vault` both wire the
    /// log, which writes a change whole or not at all. It is for a service built on
    /// in-memory ports.
    async fn commit_separately(&self, change: StateChange) -> Result<Option<Passport>, DppError> {
        let StateChange {
            passport,
            transfer_chain,
            registration,
            transfer_notice,
            registry_intent,
            discard_record_link,
            derivation_evidence,
            audit,
            webhook: _,
        } = change;
        // A discard join is atomic only in the state-change log's transaction. Refuse
        // before anything is written, rather than write the destruction without it.
        if discard_record_link.is_some() {
            return Err(DppError::Internal(
                "a destruction that cites a discard record needs the state-change log, which \
                 this service does not have"
                    .into(),
            ));
        }

        // And an attachment commits with its audit entry or not at all.
        if derivation_evidence.is_some() {
            return Err(DppError::Internal(
                "attaching evidence needs the state-change log, which this service does not have"
                    .into(),
            ));
        }

        let written = match passport {
            None => None,
            Some(PassportWrite::Insert(p)) => Some(self.repo.create(p).await?),
            // What the passport was read as is not compared here: only the
            // state-change log holds the row while it writes.
            Some(PassportWrite::Replace { passport: p, .. }) => {
                Some(match (registration, &self.registry_outbox) {
                    (Some(payload), Some(outbox)) => {
                        outbox.commit_publish(&p, payload).await?;
                        p
                    }
                    _ => self.repo.update(p).await?,
                })
            }
            Some(PassportWrite::Status(id, status)) => {
                Some(self.repo.update_status(id, status).await?)
            }
            Some(PassportWrite::Patch {
                id,
                delta,
                determination,
            }) => {
                let mut patched = self.repo.patch_fields(id, delta).await?;
                // The port refuses `complianceResult` in a delta, so the
                // determination goes through `update`, which stores a passport as
                // it stands and removes a determination it no longer carries. Two
                // writes where the log makes one, like every part of this path:
                // both binaries wire the log, so this is the path of a service
                // built on in-memory ports.
                let as_json =
                    |d: &Option<dpp_domain::ComplianceResult>| serde_json::to_value(d).ok();
                if as_json(&patched.compliance_result) != as_json(&determination) {
                    patched.compliance_result = determination;
                    patched = self.repo.update(patched).await?;
                }
                Some(patched)
            }
        };
        if let (Some(intent), Some(outbox), Some(p)) =
            (registry_intent, &self.registry_outbox, &written)
        {
            outbox.enqueue_status(p.id, intent).await?;
        }
        // The revision the chain was read at is not checked here: this path
        // writes through ports that take the chain alone, and only the
        // state-change log refuses a chain written since it was read.
        if let Some(VersionedChain { chain, .. }) = transfer_chain {
            match (transfer_notice, &self.transfer_outbox) {
                (Some((transfer_id, payload)), Some(outbox)) => {
                    outbox.commit_accept(&chain, transfer_id, payload).await?;
                }
                _ => {
                    self.transfer_store
                        .as_ref()
                        .ok_or_else(|| DppError::Internal("transfer store not configured".into()))?
                        .save_chain(&chain)
                        .await?;
                }
            }
        }
        self.audit.append(audit).await?;
        Ok(written)
    }

    /// Publish `event` on the event bus. A failure is logged, never propagated.
    async fn publish_event(&self, event: &DppEvent) {
        if let Err(e) = self.events.publish(event).await {
            tracing::warn!(
                event_type = %event.event_type,
                event_id = %event.event_id,
                error = %e,
                "failed to publish event (non-fatal)"
            );
        }
    }

    /// Fan `event` out to signed outbound webhooks, for a service with no
    /// state-change log: after the passport write and best effort, so a failure
    /// is logged, never propagated. Once a delivery row exists the node's drain
    /// task owns retry and backoff.
    async fn enqueue_webhooks(&self, event: &DppEvent) {
        if let Some(webhooks) = &self.webhooks {
            match serde_json::to_string(&event) {
                Ok(body) => {
                    let request_id = dpp_common::request_id::current();
                    if let Err(e) = webhooks
                        .enqueue(&event.event_type, &body, request_id.as_deref())
                        .await
                    {
                        tracing::warn!(
                            event_type = %event.event_type,
                            event_id = %event.event_id,
                            error = %e,
                            "failed to enqueue webhook deliveries (non-fatal)"
                        );
                    }
                }
                Err(e) => tracing::warn!(
                    event_type = %event.event_type,
                    error = %e,
                    "failed to serialise event for webhook enqueue (non-fatal)"
                ),
            }
        }
    }

    /// Queue a continuity-tier reconcile for a passport whose public state just
    /// changed — publish, suspend, retire, or end-of-life alike.
    ///
    /// Deliberately says only *which* passport changed, never *what to do*: the
    /// drain re-reads the passport and derives put-or-remove from its current
    /// status, so a retried or out-of-order reconcile converges instead of
    /// racing (an explicit `put` could otherwise land after a `remove` and
    /// resurrect a suspended passport's snapshot). Enqueue is after-commit and
    /// best-effort — the same posture as the event bus publish — but once the row
    /// exists the node's drain task owns retry/backoff, so the object-storage
    /// write no longer sits on the response path. A no-op when no outbox is
    /// wired.
    async fn enqueue_snapshot_reconcile(&self, passport_id: PassportId) {
        let Some(outbox) = &self.snapshot_outbox else {
            return;
        };
        if let Err(e) = outbox.enqueue(passport_id).await {
            tracing::warn!(
                passport_id = %passport_id,
                error = %e,
                "failed to enqueue continuity-snapshot reconcile (non-fatal)"
            );
        }
    }
}

/// Process-wide product group catalog (manifests parsed once). Shared across the
/// split lifecycle files — `super::catalog()` from any of them.
fn catalog() -> &'static dpp_domain::ProductGroupCatalog {
    static CATALOG: std::sync::OnceLock<dpp_domain::ProductGroupCatalog> =
        std::sync::OnceLock::new();
    CATALOG.get_or_init(dpp_domain::ProductGroupCatalog::new)
}

/// Process-wide instrument catalog (manifests parsed once). The product group
/// catalog no longer carries any law — status, dates and retention are properties
/// of an act reaching a group, and a group may be reached by several.
pub(crate) fn instruments() -> &'static dpp_domain::InstrumentCatalog {
    static CATALOG: std::sync::OnceLock<dpp_domain::InstrumentCatalog> = std::sync::OnceLock::new();
    CATALOG.get_or_init(dpp_domain::InstrumentCatalog::new)
}

/// Whether a **binding passport obligation** is live for `product_group_key` —
/// some act reaching it is in force *and* requires a passport.
///
/// Both halves are needed and neither implies the other, which is the whole
/// reason this is a function rather than a flag on the product group:
///
/// - ESPR Arts. 24-25 bind today and impose no passport at all; and
/// - the ecodesign and energy-labelling pair for mobile devices binds today
///   while its information duty is discharged through EPREL instead of a
///   passport, under ESPR Art. 9(4)(b).
///
/// Asking only "is it in force" answers *yes* for both, which is how passport
/// obligations that do not exist came to be enforced at publish.
///
/// The test itself is `dpp_domain`'s — `InstrumentCatalog::passport_obligation_live`
/// — and this is only the local `instruments()` lookup in front of it. What
/// changes it is a change to the law, so core owns it and the conjunction is not
/// restated here.
pub(crate) fn passport_obligation_live(product_group_key: &str) -> bool {
    instruments().passport_obligation_live(product_group_key)
}

/// The retention floor applied when the catalog has no entry for a product group.
///
/// Not an invented number: every product group the catalog does describe declares ten
/// years, and `docs/legal/DPP-RETENTION.md` records ">= 10 years" as the floor
/// across all of them, pending delegated acts included.
///
/// A product group with no catalog entry is reachable — a passport carrying no product group
/// data at all resolves to `ProductGroup::Other`, and the open product group axis means a
/// passport can name a product group this build has never seen. Refusing to
/// publish those would be a larger behaviour change than sourcing retention
/// warrants, so the floor applies and the data is kept at least as long as any
/// known obligation requires.
pub(crate) const RETENTION_FLOOR_YEARS: u32 = 10;

/// Years of retention for a product group: the longest any applicable act
/// imposes, else the floor.
///
/// The **maximum** across acts, not a single figure, because retention periods
/// are floors: a record kept long enough for the longest satisfies all of them,
/// and a product group reached by two acts owes both. The fold and its
/// provenance marker live in the instrument catalog; only the number is needed
/// here, since a passport is either kept long enough or it is not.
pub(crate) fn retention_years_for(product_group: &dpp_domain::ProductGroup) -> u32 {
    instruments()
        .retention_for(product_group.catalog_key())
        .map_or(RETENTION_FLOOR_YEARS, |(years, _basis)| years)
}

/// When a retention period of `years`, starting at `published_at`, ends: the
/// same date and time `years` calendar years later.
///
/// Publish seals this as `retention_until` and `retire` enforces it, so both
/// call this one function rather than each writing the arithmetic.
///
/// Calendar years, not 365-day ones. `published_at + 365 * years` days ends a
/// day early for every 29 February in the period, so a ten-year period ended
/// two or three days before its anniversary and `retire` let a passport go
/// inside it. A period that starts on 29 February ends on 28 February when the
/// final year has no leap day, since `checked_add_months` clamps to the last
/// day of the month. A deadline past the end of `DateTime`'s range saturates to
/// its maximum: never.
pub(crate) fn retention_deadline(
    published_at: chrono::DateTime<chrono::Utc>,
    years: u32,
) -> chrono::DateTime<chrono::Utc> {
    published_at
        .checked_add_months(chrono::Months::new(years.saturating_mul(12)))
        .unwrap_or(chrono::DateTime::<chrono::Utc>::MAX_UTC)
}

#[cfg(test)]
mod retention_deadline_tests {
    use chrono::{DateTime, TimeZone, Utc};

    use super::retention_deadline;

    fn at(y: i32, m: u32, d: u32) -> DateTime<Utc> {
        Utc.with_ymd_and_hms(y, m, d, 9, 30, 0).unwrap()
    }

    #[test]
    fn ten_years_end_on_the_anniversary_not_three_days_before_it() {
        // 2028, 2032 and 2036 each have a 29 February inside this period, so
        // 3650 days ended on 27 February 2036.
        assert_eq!(retention_deadline(at(2026, 3, 1), 10), at(2036, 3, 1));
    }

    #[test]
    fn a_29_february_publish_ends_on_28_february_in_a_common_year() {
        assert_eq!(retention_deadline(at(2028, 2, 29), 1), at(2029, 2, 28));
        assert_eq!(retention_deadline(at(2028, 2, 29), 4), at(2032, 2, 29));
        assert_eq!(retention_deadline(at(2028, 2, 29), 10), at(2038, 2, 28));
    }

    #[test]
    fn the_time_of_day_is_kept() {
        let published = Utc.with_ymd_and_hms(2026, 10, 27, 23, 59, 59).unwrap();
        assert_eq!(
            retention_deadline(published, 10),
            Utc.with_ymd_and_hms(2036, 10, 27, 23, 59, 59).unwrap()
        );
    }

    #[test]
    fn a_deadline_past_the_representable_range_is_never() {
        assert_eq!(
            retention_deadline(at(2026, 1, 1), u32::MAX),
            DateTime::<Utc>::MAX_UTC
        );
    }
}

/// Process-wide versioned JSON Schema registry (parsed once).
fn schema_registry() -> &'static dpp_domain::schemas::VersionedSchemaRegistry {
    static REGISTRY: std::sync::OnceLock<dpp_domain::schemas::VersionedSchemaRegistry> =
        std::sync::OnceLock::new();
    REGISTRY.get_or_init(dpp_domain::schemas::VersionedSchemaRegistry::new)
}

#[cfg(test)]
mod instrument_catalog_tests {
    use dpp_domain::ProductGroup;

    use super::{RETENTION_FLOOR_YEARS, instruments, retention_years_for};

    #[test]
    fn retention_uses_the_longest_known_act_and_the_floor_for_unknown_groups() {
        assert!(instruments().retention_for("battery").is_some());
        assert_eq!(retention_years_for(&ProductGroup::Battery), 10);
        assert_eq!(
            retention_years_for(&ProductGroup::Other("unknown-group".into())),
            RETENTION_FLOOR_YEARS
        );
    }
}

#[cfg(test)]
mod separate_commit_tests {
    use std::sync::{Arc, Mutex};

    use async_trait::async_trait;
    use dpp_domain::{DppError, passport::PassportId, transfer::TransferChain};
    use dpp_types::{
        RegistryStatusIntent, RegistrySyncCounts, RegistrySyncOutbox, RegistrySyncRow,
        RegistryTransferCounts, RegistryTransferOutbox, RegistryTransferRow, WebhookClosed,
        WebhookCounts, WebhookDeliveryRow, WebhookOutbox, audit::PassportAuditEntry,
        transfer::VersionedChain,
    };

    use super::*;

    #[derive(Default)]
    struct CaptureRegistryOutbox {
        published: Mutex<Vec<(PassportId, serde_json::Value)>>,
    }

    #[async_trait]
    impl RegistrySyncOutbox for CaptureRegistryOutbox {
        async fn commit_publish(
            &self,
            passport: &Passport,
            payload: serde_json::Value,
        ) -> Result<(), DppError> {
            self.published.lock().unwrap().push((passport.id, payload));
            Ok(())
        }

        async fn enqueue_status(
            &self,
            _: PassportId,
            _: RegistryStatusIntent,
        ) -> Result<(), DppError> {
            Ok(())
        }

        async fn due(&self, _: i64) -> Result<Vec<RegistrySyncRow>, DppError> {
            Ok(Vec::new())
        }

        async fn mark_submitted(&self, _: PassportId, _: String) -> Result<(), DppError> {
            Ok(())
        }

        async fn mark_submitted_noting(&self, _: PassportId, _: String) -> Result<(), DppError> {
            Ok(())
        }

        async fn record_handle(&self, _: PassportId, _: &str) -> Result<bool, DppError> {
            Ok(false)
        }

        async fn abandon(&self, _: PassportId, _: String) -> Result<bool, DppError> {
            Ok(false)
        }

        async fn mark_deactivated(&self, _: PassportId, _: String) -> Result<(), DppError> {
            Ok(())
        }

        async fn mark_registered(&self, _: PassportId, _: String) -> Result<(), DppError> {
            Ok(())
        }

        async fn mark_rejected(&self, _: PassportId, _: String) -> Result<(), DppError> {
            Ok(())
        }

        async fn mark_attempt_failed(&self, _: PassportId, _: String) -> Result<(), DppError> {
            Ok(())
        }

        async fn pending_for(&self, _: PassportId) -> Result<Option<RegistrySyncRow>, DppError> {
            Ok(None)
        }

        async fn status_counts(&self, _: i32) -> Result<RegistrySyncCounts, DppError> {
            Ok(RegistrySyncCounts::default())
        }

        async fn unregistered_published_count(&self) -> Result<i64, DppError> {
            Ok(0)
        }
    }

    #[derive(Default)]
    struct CaptureWebhookOutbox(Mutex<Vec<(String, String)>>);

    #[async_trait]
    impl WebhookOutbox for CaptureWebhookOutbox {
        async fn enqueue(
            &self,
            event_type: &str,
            body: &str,
            _: Option<&str>,
        ) -> Result<u64, DppError> {
            self.0
                .lock()
                .unwrap()
                .push((event_type.to_owned(), body.to_owned()));
            Ok(1)
        }

        async fn enqueue_for(
            &self,
            _: uuid::Uuid,
            _: &str,
            _: &str,
            _: Option<&str>,
        ) -> Result<u64, DppError> {
            Ok(0)
        }

        async fn receivers_due(&self) -> Result<Vec<uuid::Uuid>, DppError> {
            Ok(Vec::new())
        }

        async fn next_due(&self, _: uuid::Uuid) -> Result<Option<WebhookDeliveryRow>, DppError> {
            Ok(None)
        }

        async fn mark_delivered(&self, _: uuid::Uuid) -> Result<(), DppError> {
            Ok(())
        }

        async fn mark_attempt_failed(
            &self,
            _: uuid::Uuid,
            _: String,
            _: bool,
        ) -> Result<(), DppError> {
            Ok(())
        }

        async fn close_overdue(
            &self,
            _: std::time::Duration,
            _: i32,
        ) -> Result<WebhookClosed, DppError> {
            Ok(WebhookClosed::default())
        }

        async fn status_counts(&self) -> Result<WebhookCounts, DppError> {
            Ok(WebhookCounts::default())
        }
    }

    #[derive(Default)]
    struct CaptureTransferOutbox(Mutex<Vec<(uuid::Uuid, serde_json::Value)>>);

    #[async_trait]
    impl RegistryTransferOutbox for CaptureTransferOutbox {
        async fn commit_accept(
            &self,
            _: &TransferChain,
            transfer_id: uuid::Uuid,
            payload: serde_json::Value,
        ) -> Result<(), DppError> {
            self.0.lock().unwrap().push((transfer_id, payload));
            Ok(())
        }

        async fn due(&self, _: i64) -> Result<Vec<RegistryTransferRow>, DppError> {
            Ok(Vec::new())
        }

        async fn mark_notified(&self, _: uuid::Uuid, _: String) -> Result<(), DppError> {
            Ok(())
        }

        async fn mark_rejected(&self, _: uuid::Uuid, _: String) -> Result<(), DppError> {
            Ok(())
        }

        async fn mark_deferred(&self, _: uuid::Uuid, _: String) -> Result<(), DppError> {
            Ok(())
        }

        async fn mark_attempt_failed(&self, _: uuid::Uuid, _: String) -> Result<(), DppError> {
            Ok(())
        }

        async fn rows_for(&self, _: PassportId) -> Result<Vec<RegistryTransferRow>, DppError> {
            Ok(Vec::new())
        }

        async fn status_counts(&self, _: i32) -> Result<RegistryTransferCounts, DppError> {
            Ok(RegistryTransferCounts::default())
        }
    }

    #[tokio::test]
    async fn separate_commit_uses_the_atomic_registration_outbox_for_publish() {
        let mut harness = test_support::service();
        let outbox = Arc::new(CaptureRegistryOutbox::default());
        harness.service.registry_outbox = Some(Arc::clone(&outbox) as Arc<dyn RegistrySyncOutbox>);
        let passport = test_support::draft();
        let payload = serde_json::json!({ "registration": "frozen" });
        let audit = PassportAuditEntry::new(
            &passport.id.to_string(),
            "published",
            "operator",
            None,
            Some("published"),
        );
        let change = StateChange::new(audit)
            .with_passport(PassportWrite::Replace {
                passport: passport.clone(),
                read: Box::new(passport.clone()),
            })
            .with_registration(payload.clone());

        let written = harness
            .service
            .commit_separately(change)
            .await
            .expect("the outbox commits the publish")
            .expect("the publish writes a passport");

        assert_eq!(written.id, passport.id);
        assert_eq!(
            outbox.published.lock().unwrap().as_slice(),
            &[(passport.id, payload)]
        );
    }

    #[tokio::test]
    async fn separate_commit_serializes_and_enqueues_the_webhook_envelope() {
        let mut harness = test_support::service();
        let outbox = Arc::new(CaptureWebhookOutbox::default());
        harness.service.webhooks = Some(Arc::clone(&outbox) as Arc<dyn WebhookOutbox>);
        let event = DppEvent::v1(
            dpp_common::event::subjects::PASSPORT_CREATED,
            "operator",
            serde_json::json!({ "passportId": "passport-1" }),
        );

        harness.service.enqueue_webhooks(&event).await;

        let queued = outbox.0.lock().unwrap();
        assert_eq!(queued.len(), 1);
        assert_eq!(queued[0].0, event.event_type);
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&queued[0].1).unwrap(),
            serde_json::to_value(event).unwrap()
        );
    }

    #[tokio::test]
    async fn separate_commit_uses_the_transfer_outbox_for_acceptance() {
        let mut harness = test_support::service();
        let outbox = Arc::new(CaptureTransferOutbox::default());
        harness.service.transfer_outbox =
            Some(Arc::clone(&outbox) as Arc<dyn RegistryTransferOutbox>);
        let passport_id = PassportId::new();
        let original: dpp_domain::ResponsibleOperator = serde_json::from_value(serde_json::json!({
            "did": "did:web:from.example",
            "name": "From",
            "role": "distributor",
            "country": "DE",
        }))
        .unwrap();
        let chain = TransferChain::new(passport_id, original);
        let transfer_id = uuid::Uuid::now_v7();
        let payload = serde_json::json!({ "transferId": transfer_id });
        let audit = PassportAuditEntry::new(
            &passport_id.to_string(),
            "transferred",
            "operator",
            None,
            None,
        );
        let change = StateChange::new(audit)
            .with_transfer_chain(VersionedChain::unstored(chain))
            .with_transfer_notice(transfer_id, payload.clone());

        harness
            .service
            .commit_separately(change)
            .await
            .expect("the outbox atomically accepts the transfer");

        assert_eq!(
            outbox.0.lock().unwrap().as_slice(),
            &[(transfer_id, payload)]
        );
    }
}

#[cfg(test)]
mod snapshot_render_tests {
    use base64::Engine;
    use chrono::Utc;
    use dpp_domain::{
        passport::{ManufacturerInfo, Passport, PassportId},
        product_group::ProductGroup,
        status::PassportStatus,
    };

    use crate::public_view::{render_public_snapshot, signed_public_view};

    /// A compact JWS whose payload segment decodes to `payload` — mirrors the
    /// helper in `public_view`'s own tests, since `signed_public_view` decodes
    /// rather than verifies.
    fn jws_over(payload: &serde_json::Value) -> String {
        let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(serde_json::to_vec(payload).unwrap());
        format!("aGVhZGVy.{b64}.c2ln")
    }

    fn published_stub(public_jws_signature: Option<String>) -> Passport {
        Passport {
            id: PassportId::new(),
            batch_id: None,
            serial_number: None,
            product_name: "Snapshot Test".into(),
            product_group: ProductGroup::Battery,
            applicable_instruments: Vec::new(),
            granularity: None,
            manufacturer: ManufacturerInfo {
                name: "ACME".into(),
                address: "1 Street".into(),
                registered_trade_name: None,
                electronic_address: None,
                country: None,
                did_web_url: None,
            },
            materials: vec![],
            co2e_per_unit: None,
            repairability_score: None,
            compliance_result: None,
            lint_result: None,
            product_group_data: None,
            personal_data: Default::default(),
            status: PassportStatus::Published,
            qr_code_url: Some("https://id.example/01/09506000134352".into()),
            jws_signature: Some("full.jws.signature".into()),
            public_jws_signature,
            disclosure_signatures: Default::default(),
            created_at: Utc::now(),
            updated_at: Utc::now(),
            published_at: Some(Utc::now()),
            placed_on_market_date: None,
            schema_version: "1.0.0".into(),
            retention_locked: true,
            version: 1,
            supersedes_id: None,
            derived_from: Vec::new(),
            component_refs: Vec::new(),
            life_status: None,
            retention_until: None,
            product_id: None,
            commodity_code: None,
            operator_identifier: None,
            responsible_operator: None,
            facility: None,
            seal: None,
            carrier_serial: None,
        }
    }

    /// The snapshot adds a bound and changes nothing else.
    ///
    /// A second renderer for the static tier is how it would silently drift
    /// from what the node serves, so the passport half of the document has to
    /// stay exactly the live view — same fields, same values, same publish-time
    /// proof. Only `asOf`, `validUntil` and the snapshot's own proof are new,
    /// and this pins that list: a field added to one and not the other is the
    /// drift, and it would be invisible without an exact comparison.
    #[tokio::test]
    async fn the_snapshot_is_the_live_public_view_plus_a_bound_and_nothing_else() {
        // id must match the stub's, since signed_public_view binds the proof
        // to the row it claims to belong to.
        let id = PassportId::new();
        let mut p = published_stub(None);
        p.id = id;
        let signed_at_publish = serde_json::json!({
            "id": id.to_string(),
            "productName": "Snapshot Test",
        });
        let jws = jws_over(&signed_at_publish);
        p.public_jws_signature = Some(jws.clone());

        let as_of = Utc::now();
        let bytes = render_public_snapshot(
            &crate::public_view::tests::StubSigner::new(),
            &p,
            as_of,
            as_of + chrono::Duration::days(7),
        )
        .await
        .expect("render");

        let mut v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        let obj = v.as_object_mut().expect("object");
        for added in ["asOf", "validUntil", "snapshotJwsSignature"] {
            assert!(
                obj.remove(added).is_some(),
                "the snapshot must carry {added}"
            );
        }
        assert_eq!(
            v,
            signed_public_view(&p).unwrap(),
            "the snapshot's passport half must be the live public view"
        );

        // The public JWS travels with the snapshot, so a stale copy is still
        // verifiably authentic — and the confidential full-view JWS never leaks.
        assert_eq!(v["publicJwsSignature"], jws);
        assert!(
            v.get("jwsSignature").is_none(),
            "the full-view JWS must not appear in the public snapshot: {v}"
        );
    }
}
