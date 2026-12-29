//! A document attached to one `derivedFrom` edge of a passport.
//!
//! An edge is named by its predecessor and its operation, so two edges with the
//! same two share what is attached to them. The document itself is in the
//! evidence store ([`EvidenceStore`](crate::unsold_goods::EvidenceStore)), once
//! by SHA-256, and this is the citation of it.
//!
//! It is no field of the passport: it is input to the lineage lint, so it can be
//! attached after publish without touching a signature.

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use dpp_domain::{
    DppError,
    passport::{PassportId, SecondLifeOperation},
};

/// One attachment, as it is stored, answered and listed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DerivationEvidence {
    /// The passport the document was attached to.
    pub passport_id: PassportId,
    /// The edge's predecessor: its reference URI.
    pub predecessor: String,
    /// The edge's operation.
    pub operation: SecondLifeOperation,
    /// What the document is, as the caller named it.
    pub document_type: String,
    /// Lower-case hex SHA-256 of the stored bytes.
    pub sha256: String,
    /// When it was attached.
    pub attached_at: DateTime<Utc>,
}

/// The refusal for an attachment the passport already holds: the same document,
/// under the same type, for the same edge.
#[must_use]
pub fn already_attached() -> DppError {
    DppError::InvalidTransition {
        current: "this document is already attached to this edge under this type".into(),
        required: "an attachment the passport does not hold yet".into(),
    }
}

/// Reading what was attached. Writing goes through
/// [`StateChangeLog`](crate::state_change::StateChangeLog), with the audit entry.
#[async_trait]
pub trait DerivationEvidenceStore: Send + Sync {
    /// Everything attached to any of `passports`, oldest first.
    ///
    /// # Errors
    /// Database failures, or a stored operation core does not name.
    async fn list(&self, passports: &[PassportId]) -> Result<Vec<DerivationEvidence>, DppError>;
}
