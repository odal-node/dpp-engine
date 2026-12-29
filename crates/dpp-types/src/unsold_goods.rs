//! Discard records and the documents behind them: the storage ports for ESPR
//! Art. 24 and Art. 25.
//!
//! # What the law says is core's
//!
//! The record, the evidence kinds each derogation needs, how long a document is
//! kept and the yearly aggregation are `dpp_domain::unsold_goods`. This module
//! holds only what the node stores: a record exactly as core models it, the
//! passports it names, and documents attached under a kind, addressed by SHA-256.
//!
//! # Why this is not a passport
//!
//! Art. 24's subject is an operator over a financial year, not a product placed
//! on the market, so a discard is never a passport and carries no product group.
//! Its routes sit beside the other operator-scoped ones.

use async_trait::async_trait;
use chrono::{DateTime, NaiveDate, Utc};
use dpp_domain::{
    DppError,
    unsold_goods::{DeliveryFigure, DiscardRecord, EvidenceKind, FinancialYear},
};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// The largest document one evidence file may be: 25 MiB.
pub const EVIDENCE_FILE_MAX_BYTES: usize = 25 * 1024 * 1024;

/// A record's citation of one content-addressed evidence file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvidenceCitation {
    /// Lower-case hex SHA-256 of the cited file.
    pub sha256: String,
    /// The core evidence kind under which the record cites the file.
    pub kind: EvidenceKind,
    /// When this record was linked to the file.
    pub attached_at: DateTime<Utc>,
}

/// A content-addressed file's immutable metadata and current byte state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvidenceFileRecord {
    /// Lower-case hex SHA-256 of the file.
    pub sha256: String,
    /// When the hash was first stored.
    pub created_at: DateTime<Utc>,
    /// When the bytes were erased, if they have been.
    pub erased_at: Option<DateTime<Utc>>,
}

/// One citation from the database's complete evidence citation view.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvidenceFileCitation {
    /// Citation source, such as `discardRecord`.
    pub source: String,
    /// Record or other source identifier that cites the file.
    pub cited_by: Uuid,
}

/// The basis recorded when evidence bytes are erased.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EvidenceErasureBasis {
    /// Every discard record citing the file has passed core's keep-until date.
    KeepUntilPassed,
    /// No source cites the file, and it has been stored for more than seven days.
    Uncited,
}

impl EvidenceErasureBasis {
    /// The stable database spelling for this erasure basis.
    pub const fn as_db_value(self) -> &'static str {
        match self {
            Self::KeepUntilPassed => "keepUntilPassed",
            Self::Uncited => "uncited",
        }
    }
}

/// The immutable ledger entry for erased evidence bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvidenceFileErasure {
    /// When the content row was removed.
    pub erased_at: DateTime<Utc>,
    /// Why the bytes were eligible to be removed.
    pub basis: EvidenceErasureBasis,
}

/// What the store has for a content hash.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EvidenceContent {
    /// The bytes.
    Held(Vec<u8>),
    /// The record of their erasure.
    Erased(EvidenceFileErasure),
}

/// A file whose bytes may be erased, and what that was judged from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ErasableFile {
    /// Content-addressed hash whose bytes may be removed.
    pub sha256: String,
    /// Why the file is eligible for erasure.
    pub basis: EvidenceErasureBasis,
    /// Its citations at that time.
    pub citations: Vec<EvidenceFileCitation>,
    /// How many disclosures were published at that time. None is ever changed or
    /// removed, so the same number means the same disclosures.
    pub publications: usize,
}

/// What became of a request to attach a document to a discard record.
#[derive(Debug, Clone, PartialEq)]
pub enum AttachOutcome {
    /// The record cites the document, which holds this figure, if any.
    Attached(Option<DeliveryFigure>),
    /// The record cited the document under this kind before, and the request
    /// stated no figure the document did not hold. Nothing was stored.
    AlreadyAttached,
    /// The document holds this other figure. Nothing was stored.
    FigureDiffers(DeliveryFigure),
}

/// A stored discard record, with the passports it names.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct StoredDiscardRecord {
    /// Minted by the store and never reused.
    pub id: Uuid,
    /// The version of core's discard-record schema the record was checked against.
    pub schema_version: String,
    /// The record, as core models it.
    pub record: DiscardRecord,
    /// The passports of the units this discard names. Sorted.
    pub passport_ids: Vec<Uuid>,
    /// When the record was stored.
    pub created_at: DateTime<Utc>,
}

/// How an operator published one financial year's disclosure.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum UnsoldGoodsDisclosureForm {
    /// The node computed and signed the core report.
    Report,
    /// The operator linked to its sustainability report instead.
    SustainabilityReport,
}

/// A disclosure version to append to storage.
#[derive(Debug, Clone)]
pub struct NewUnsoldGoodsDisclosure {
    /// UUID v7 also used as the non-empty identity signing id for reports.
    pub id: Uuid,
    /// The year this version covers.
    pub financial_year: FinancialYear,
    /// The latest prior version this one corrects, if any.
    pub supersedes: Option<Uuid>,
    /// The publication date of the report or sustainability report.
    pub published_on: NaiveDate,
    /// Which of the two publication forms this row represents.
    pub form: UnsoldGoodsDisclosureForm,
    /// Core schema version for a signed report; absent for a sustainability link.
    pub schema_version: Option<String>,
    /// Compact JWS whose payload is the report; absent for a sustainability link.
    pub jws: Option<String>,
    /// External sustainability report URL; absent for a signed report.
    pub report_url: Option<String>,
    /// Every discard record in the year when this version was published.
    pub record_ids: Vec<Uuid>,
}

/// A disclosure version read from append-only storage.
#[derive(Debug, Clone)]
pub struct StoredUnsoldGoodsDisclosure {
    /// Immutable UUID v7 of this publication.
    pub id: Uuid,
    /// The financial year this version covers.
    pub financial_year: FinancialYear,
    /// Its one-based version within the year.
    pub version: i32,
    /// The prior version corrected by this one, if any.
    pub supersedes: Option<Uuid>,
    /// The publication date of the report or sustainability report.
    pub published_on: NaiveDate,
    /// When this version was appended to the node's store.
    pub published_at: DateTime<Utc>,
    /// The form used to publish the year.
    pub form: UnsoldGoodsDisclosureForm,
    /// Core schema version for a signed report; absent for a sustainability link.
    pub schema_version: Option<String>,
    /// Compact JWS whose payload is the report; absent for a sustainability link.
    pub jws: Option<String>,
    /// External sustainability report URL; absent for a signed report.
    pub report_url: Option<String>,
    /// Every discard record in the year when this version was published.
    pub record_ids: Vec<Uuid>,
}

/// A refused attempt to append a disclosure version.
#[derive(Debug)]
pub enum UnsoldGoodsDisclosurePublishError {
    /// Invalid version relationship or an invalid first-publication supersedes.
    Validation(String),
    /// The requested supersedes does not name the latest version.
    Conflict(String),
    /// The append failed for another domain or persistence reason.
    Store(DppError),
}

impl From<DppError> for UnsoldGoodsDisclosurePublishError {
    fn from(error: DppError) -> Self {
        Self::Store(error)
    }
}

/// Persistence for append-only yearly unsold-goods disclosures.
#[async_trait]
pub trait UnsoldGoodsDisclosureStore: Send + Sync {
    /// Append the next version, atomically checking the year's latest version.
    ///
    /// # Errors
    /// Validation for a supersedes value on a first publication; conflict when
    /// a later version does not supersede the latest; store failures otherwise.
    async fn publish(
        &self,
        disclosure: NewUnsoldGoodsDisclosure,
    ) -> Result<StoredUnsoldGoodsDisclosure, UnsoldGoodsDisclosurePublishError>;

    /// Every version, newest year first and newest version first within a year.
    ///
    /// # Errors
    /// Database failures or an unreadable stored publication form.
    async fn list(&self) -> Result<Vec<StoredUnsoldGoodsDisclosure>, DppError>;
}

/// Persistence for discard records and the evidence they cite.
#[async_trait]
pub trait DiscardRecordStore: Send + Sync {
    /// Store a record and the passports it names, in one transaction.
    ///
    /// # Errors
    /// `Validation` when a named passport is not held by this node; database
    /// failures otherwise.
    async fn create(
        &self,
        record: &DiscardRecord,
        schema_version: &str,
        passport_ids: &[Uuid],
    ) -> Result<StoredDiscardRecord, DppError>;

    /// The record with `id`, or `None` when this node holds none.
    ///
    /// # Errors
    /// Database failures.
    async fn get(&self, id: Uuid) -> Result<Option<StoredDiscardRecord>, DppError>;

    /// Every record discarded within `year`, by day of discard, earliest first.
    ///
    /// # Errors
    /// Database failures.
    async fn list_for_year(
        &self,
        year: FinancialYear,
    ) -> Result<Vec<StoredDiscardRecord>, DppError>;

    /// Every record discarded between `from` and `to`, inclusive, earliest first.
    ///
    /// # Errors
    /// Database failures.
    async fn list_between(
        &self,
        from: NaiveDate,
        to: NaiveDate,
    ) -> Result<Vec<StoredDiscardRecord>, DppError>;

    /// Attach a stored document to a record under `kind`, with the delivery figure
    /// it states, if any.
    ///
    /// The document keeps the first figure stated for it. The citation and the
    /// figure are stored together or not at all.
    ///
    /// # Errors
    /// Database failures or a figure that cannot be represented in the store.
    async fn attach(
        &self,
        record_id: Uuid,
        kind: EvidenceKind,
        sha256: &str,
        figure: Option<DeliveryFigure>,
    ) -> Result<AttachOutcome, DppError>;

    /// The kinds of the documents attached to a record.
    ///
    /// # Errors
    /// Database failures.
    async fn held_kinds(&self, record_id: Uuid) -> Result<Vec<EvidenceKind>, DppError>;

    /// The content-addressed files and kinds attached to a record.
    ///
    /// # Errors
    /// Database failures or a stored evidence kind that core cannot read.
    async fn evidence_citations(&self, record_id: Uuid) -> Result<Vec<EvidenceCitation>, DppError>;
}

/// Content-addressed storage for evidence documents.
#[async_trait]
pub trait EvidenceStore: Send + Sync {
    /// Store `bytes` under `sha256`, the lower-case hex SHA-256 of the bytes.
    /// `true` when the file was new, `false` when it was already held.
    ///
    /// # Errors
    /// Database failures, or an erasure record for this hash.
    async fn put(&self, sha256: &str, bytes: &[u8]) -> Result<bool, DppError>;

    /// The bytes of a hash or the record of their erasure, read at one moment.
    /// `None` when the hash is unknown.
    ///
    /// # Errors
    /// Database failures or an unknown stored erasure basis.
    async fn get(&self, sha256: &str) -> Result<Option<EvidenceContent>, DppError>;

    /// Every file hash, creation time, and whether its bytes were erased.
    ///
    /// # Errors
    /// Database failures.
    async fn list_files(&self) -> Result<Vec<EvidenceFileRecord>, DppError>;

    /// The citations to a hash from every source in the evidence citation view.
    ///
    /// # Errors
    /// Database failures.
    async fn citations(&self, sha256: &str) -> Result<Vec<EvidenceFileCitation>, DppError>;

    /// The append-only erasure record for a hash, if present.
    ///
    /// # Errors
    /// Database failures or an unknown stored erasure basis.
    async fn erasure(&self, sha256: &str) -> Result<Option<EvidenceFileErasure>, DppError>;

    /// Remove the bytes and append the erasure record, if what `file` was judged from
    /// still holds. `None` when it does not, or the bytes are gone, and then nothing
    /// is changed.
    ///
    /// A document attached to another record in the meantime has a citation more. A year
    /// published or corrected in the meantime keeps its documents for longer.
    ///
    /// # Errors
    /// Database failures or an unknown stored erasure basis.
    async fn erase(&self, file: &ErasableFile) -> Result<Option<EvidenceFileErasure>, DppError>;

    /// The delivery figure stated for this content hash, if any.
    ///
    /// # Errors
    /// Database failures or a stored figure that cannot be read as core models it.
    async fn figure(&self, sha256: &str) -> Result<Option<DeliveryFigure>, DppError>;
}
