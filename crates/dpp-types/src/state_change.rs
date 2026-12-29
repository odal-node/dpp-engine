//! One state change, and everything that must not be lost with it.
//!
//! # Why one transaction
//!
//! A change to a passport used to be several writes in a row: the passport,
//! then its audit entry, then a webhook delivery per subscriber, each committed
//! on its own. The deliveries were enqueued after the commit, best effort, and
//! nothing swept for them, so a node killed between the passport write and the
//! enqueue had changed the passport and told no subscriber. The registry and
//! transfer outboxes had already closed the same gap for their own rows by
//! writing them in the passport's transaction; webhooks had not, and neither
//! had the registry status a suspension, retirement or end of life owes, which
//! was recorded after the commit as "non-fatal".
//!
//! [`StateChangeLog::commit`] writes the lot in one transaction: the archived
//! pre-change version, the passport, the transfer chain, the registry rows and
//! status intent, the audit entry and the webhook deliveries. Either all of them are there
//! afterwards or none is. Only the event bus publish stays after the commit: it
//! leaves the database, so it cannot be part of the transaction, and a bus
//! subscriber is not owed delivery the way a webhook subscriber is.
//!
//! # Archiving is inside the transaction
//!
//! A [`PassportWrite`] that changes a stored passport archives the record it
//! replaces in the same transaction, as stored, so the version and the change
//! commit together or not at all. EN 18221 clause 4.2 asks that every change be
//! archived; the store's passport writes do it, here as for every other change.

use async_trait::async_trait;
use uuid::Uuid;

use dpp_domain::{
    ComplianceResult, DppError,
    passport::{Passport, PassportId},
    status::PassportStatus,
};

use crate::audit::PassportAuditEntry;
use crate::derivation_evidence::DerivationEvidence;
use crate::registry_sync::RegistryStatusIntent;
use crate::transfer::VersionedChain;

/// The write a state change makes to the passport itself.
///
/// # The compliance determination is stored exactly as it is carried
///
/// A stored `complianceResult` is the determination of the content stored beside
/// it. The two writes that change content therefore state the determination
/// outright, `None` included, rather than leave a stored one to survive an
/// omission: [`Replace`](Self::Replace) stores the one its passport carries, and
/// [`Patch`](Self::Patch) takes it beside the delta. Both land in the statement
/// that writes the rest of the change, under the same row lock.
#[derive(Debug, Clone)]
pub enum PassportWrite {
    /// A new passport. Nothing is archived: archiving starts at the first change.
    Insert(Passport),
    /// The stored passport replaced by `passport`, as publish does. Its
    /// `compliance_result` is stored as it stands: `None` removes a stored
    /// determination and clears the two columns projected from it.
    Replace {
        /// The passport to store.
        passport: Passport,
        /// The stored passport as it was read, before anything was changed.
        ///
        /// Publish signs between its read and this write, which takes time. A
        /// retirement or an edit committed in between would be overwritten by
        /// content that never saw it, so the log compares the two under the row
        /// lock and refuses the write when the stored passport has moved.
        read: Box<Passport>,
    },
    /// The stored passport's status set, and nothing else.
    Status(PassportId, PassportStatus),
    /// A draft edited by its caller.
    ///
    /// `delta` is merged into the stored passport. A `null` removes the key.
    /// Protected fields are refused, as `PassportRepository::patch_fields`
    /// refuses them, and `complianceResult` is among them: the determination is
    /// the host's to write, never a caller's, so it travels in its own field
    /// and does not pass through that refusal.
    ///
    /// `determination` is that of the edited content, stored beside the delta in
    /// the same statement. `None` removes a stored one, for an edit that leaves
    /// nothing to assess. It cannot be a write of its own after the delta: the
    /// first statement archives the stored record, and a second would archive a
    /// version that never existed.
    Patch {
        /// The passport edited.
        id: PassportId,
        /// The caller's fields.
        delta: serde_json::Value,
        /// The determination of the content as edited, or `None` for none.
        determination: Option<ComplianceResult>,
    },
}

/// An event every matching webhook subscription is sent.
#[derive(Debug, Clone)]
pub struct WebhookEvent {
    /// The subject, matched against each subscription's filter.
    pub event_type: String,
    /// The exact bytes to POST and sign: the serialised event envelope.
    pub body: String,
    /// The id of the request that caused the event, sent with each delivery.
    /// `None` for an event no request caused.
    pub request_id: Option<String>,
}

/// One state change: everything written for it commits together.
#[derive(Debug, Clone)]
pub struct StateChange {
    /// The passport write, if the change touches the passport row.
    pub passport: Option<PassportWrite>,
    /// The passport's transfer chain, written whole over the revision it was
    /// read at, if the change touches it.
    pub transfer_chain: Option<VersionedChain>,
    /// The EU registry registration a publish owes: the serialised
    /// `RegistrationRequest`. Queued as `registry_sync` rows are by publish.
    pub registration: Option<serde_json::Value>,
    /// The EU registry notification an accepted transfer owes: the transfer id
    /// and the serialised record.
    pub transfer_notice: Option<(Uuid, serde_json::Value)>,
    /// The status the EU registry is owed for the written passport: suspended,
    /// or deactivated. Recorded on its existing `registry_sync` row; a passport
    /// that never registered has none, and nothing is recorded for it.
    pub registry_intent: Option<RegistryStatusIntent>,
    /// The discard record a destruction cites, and the passport it documents.
    /// Joined in the same transaction as the status it records, so the join
    /// exists exactly when the destruction does.
    pub discard_record_link: Option<(Uuid, PassportId)>,
    /// A document attached to one of a passport's `derivedFrom` edges, written
    /// with the audit entry that records it.
    pub derivation_evidence: Option<DerivationEvidence>,
    /// The audit entry recording the change, chained onto the passport's trail.
    pub audit: PassportAuditEntry,
    /// The event webhook subscribers are sent.
    pub webhook: Option<WebhookEvent>,
}

impl StateChange {
    /// A change recorded by `audit`, writing nothing else until the builder
    /// methods add it.
    #[must_use]
    pub fn new(audit: PassportAuditEntry) -> Self {
        Self {
            passport: None,
            transfer_chain: None,
            registration: None,
            transfer_notice: None,
            registry_intent: None,
            discard_record_link: None,
            derivation_evidence: None,
            audit,
            webhook: None,
        }
    }

    /// Join `passport` to the discard record `record_id` that documents its
    /// destruction, in this change's transaction.
    #[must_use]
    pub fn with_discard_record_link(mut self, record_id: Uuid, passport: PassportId) -> Self {
        self.discard_record_link = Some((record_id, passport));
        self
    }

    /// Attach `evidence` to its edge in this change's transaction.
    #[must_use]
    pub fn with_derivation_evidence(mut self, evidence: DerivationEvidence) -> Self {
        self.derivation_evidence = Some(evidence);
        self
    }

    /// Write the passport as `write` says.
    #[must_use]
    pub fn with_passport(mut self, write: PassportWrite) -> Self {
        self.passport = Some(write);
        self
    }

    /// Write the passport's transfer chain over the revision it was read at.
    #[must_use]
    pub fn with_transfer_chain(mut self, chain: VersionedChain) -> Self {
        self.transfer_chain = Some(chain);
        self
    }

    /// Queue the registry registration a publish owes.
    #[must_use]
    pub fn with_registration(mut self, payload: serde_json::Value) -> Self {
        self.registration = Some(payload);
        self
    }

    /// Queue the registry notification an accepted transfer owes.
    #[must_use]
    pub fn with_transfer_notice(mut self, transfer_id: Uuid, payload: serde_json::Value) -> Self {
        self.transfer_notice = Some((transfer_id, payload));
        self
    }

    /// Record the status the EU registry is owed for the written passport.
    #[must_use]
    pub fn with_registry_intent(mut self, intent: RegistryStatusIntent) -> Self {
        self.registry_intent = Some(intent);
        self
    }

    /// Send `event` to every matching webhook subscription.
    #[must_use]
    pub fn with_webhook(mut self, event: WebhookEvent) -> Self {
        self.webhook = Some(event);
        self
    }
}

/// Commits a [`StateChange`] in one transaction.
#[async_trait]
pub trait StateChangeLog: Send + Sync {
    /// Write every part of `change` in one transaction, or none of it.
    ///
    /// Returns the passport as written when the change wrote one.
    ///
    /// # Errors
    /// [`DppError::NotFound`] when a write that replaces, patches or sets the
    /// status of a passport finds none; [`stale_chain`] when the transfer chain
    /// has been written since the revision this change read; otherwise whatever
    /// the storage reports. Nothing is written in any case.
    ///
    /// [`stale_chain`]: crate::transfer::stale_chain
    async fn commit(&self, change: StateChange) -> Result<Option<Passport>, DppError>;
}
