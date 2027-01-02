//! `dpp-types` — platform-wide shared types: operator config, API keys, audit trail, and auth.
//!
//! These are the data-only types shared across the dpp-engine crates. They carry
//! no infrastructure logic — all persistence and network behaviour lives in the
//! crates that implement the `*Repository` / `AuthProvider` traits declared here.
//!
//! # What lives here (three species — read this before adding a new module)
//!
//! 1. **Engine-operational types** — `operator`, `api_key`, `auth`, `trust`,
//!    `registry_identity`: these describe how this node is deployed and run.
//!    They belong here permanently; they are not part of the DPP standard.
//! 2. **Persistence ports** — `registry_sync::RegistrySyncOutbox`,
//!    `state_change::StateChangeLog`,
//!    `transfer::TransferStore`: these persist operational records (an outbox,
//!    a chain-per-passport store). They live engine-side deliberately: the
//!    standard defines the *records*, not how a given deployment queues or
//!    stores them. See the doc comment on each port for the specific reasoning.
//! 3. **Provenance wire types** — `audit` and `evidence`: the audit-trail
//!    entry with its hash chain, and the evidence-dossier format with its
//!    verification report. These are defined here — they are the engine's
//!    own proof surface — alongside their persistence ports
//!    (`AuditRepository`, `EvidenceDossierRepository`); storage is an
//!    engine deployment choice.
//!
//! New types should fit one of these three; if a fit isn't obvious, that's a
//! sign the taxonomy needs revisiting rather than a place to force it.

pub mod api_key;
pub mod audit;
pub mod auth;
pub mod derivation_evidence;
pub mod evidence;
pub mod node_signal;
pub mod obligation_notice;
pub mod operator;
pub mod passport_request;
pub mod passport_scope;
pub mod qualification;
pub mod registry_identity;
pub mod registry_sync;
pub mod registry_transfer;
pub mod scan;
pub mod seal;
pub mod snapshot;
pub mod state_change;
pub mod successor;
pub mod text;
pub mod transfer;
pub mod trust;
pub mod unsold_goods;
pub mod webhook;

pub use api_key::{
    ApiKey, ApiKeyRecord, ApiKeyRepository, CreateApiKeyRequest, CreatedApiKeyResponse,
};
pub use audit::{
    AuditChainBreak, AuditRepository, GENESIS_PREV_HASH, PassportAuditEntry, verify_audit_chain,
};
pub use auth::{AuthContext, AuthError, AuthProvider};
pub use derivation_evidence::{DerivationEvidence, DerivationEvidenceStore};
pub use evidence::{
    CheckResult, CheckStatus, DossierManifest, DossierV1, EvidenceDossierRecord,
    EvidenceDossierRepository, EvidenceDossierSummary, SignedLayer, VerificationReport,
    compute_content_hashes, content_hash,
};
pub use obligation_notice::{AnnouncedNotice, NoticeRecord, ObligationNoticeStore};
pub use operator::{
    OperatorConfig, OperatorConfigRepository, OperatorResponsibility, STANDALONE_OPERATOR_ID,
    UpdateOperatorConfig,
};
pub use passport_request::{
    CreatePassportRequest, battery_status_waste_problem, carrier_serial_problem,
};
pub use qualification::{
    IssuerStanding, SealQualification, TimestampStanding, TrustedListAnchor,
    TrustedListAnchorFreshness, TrustedListCoverage, TrustedListCoverageState, UncheckedTerritory,
};
pub use registry_identity::{
    CreateFacilityRequest, CreateOperatorIdentifierRequest, Facility, OperatorIdentifierRecord,
    RegistryIdentityRepository,
};
pub use registry_sync::{
    RegistryStatusIntent, RegistrySyncCounts, RegistrySyncOutbox, RegistrySyncRow,
    RegistrySyncStatus,
};
pub use registry_transfer::{
    RegistryTransferCounts, RegistryTransferOutbox, RegistryTransferRow, RegistryTransferStatus,
};
pub use scan::{
    DailyScanCount, OperatorScanStats, PassportScanStats, QrRenderIncrement, ScanIncrement,
    ScanPruneCounts, ScanTelemetryRepository,
};
pub use seal::{
    ArchivalFreshness, CertificateStanding, CreationDevice, JudgedTime, RevocationStanding,
    SealAuditLog, SealAuditProgress, SealAuditReport, SealAuditStore, SealBinding, SealInspector,
    SealOrigin, SealOutbox, SealOutboxCounts, SealRow, SealValidationStatus, SealedPassport,
    UnsealedCounts, ValidationIndication, ValidationSubIndication, ValidityWindow, WindowStanding,
    digest_for_jws,
};
pub use snapshot::{
    SnapshotOutbox, SnapshotOutboxCounts, SnapshotReconcileRow, SnapshotReconcileStatus,
    SnapshotStore,
};
pub use state_change::{PassportWrite, StateChange, StateChangeLog, WebhookEvent};
pub use successor::SuccessorLookup;
pub use text::has_unsafe_text;
pub use transfer::{TransferStore, VersionedChain};
pub use trust::{NodeProfile, NodeTrustReport, TrustMode, TrustPort};
pub use unsold_goods::{
    AttachOutcome, DiscardRecordStore, EVIDENCE_FILE_MAX_BYTES, ErasableFile, EvidenceCitation,
    EvidenceContent, EvidenceErasureBasis, EvidenceFileCitation, EvidenceFileErasure,
    EvidenceFileRecord, EvidenceStore, NewUnsoldGoodsDisclosure, StoredDiscardRecord,
    StoredUnsoldGoodsDisclosure, UnsoldGoodsDisclosureForm, UnsoldGoodsDisclosurePublishError,
    UnsoldGoodsDisclosureStore,
};
pub use webhook::{
    CreateWebhookRequest, WebhookClosed, WebhookCounts, WebhookDeliveryRow, WebhookDeliveryStatus,
    WebhookOutbox, WebhookSubscription, WebhookSubscriptionStore,
};
