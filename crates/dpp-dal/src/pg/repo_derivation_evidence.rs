//! `DerivationEvidenceStore` on PostgreSQL (`ops/pg/0060`).

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use sqlx::Row;

use dpp_domain::{DppError, passport::PassportId};
use dpp_types::derivation_evidence::{
    DerivationEvidence, DerivationEvidenceStore, already_attached,
};

use super::{PgDal, db_err};

/// PostgreSQL implementation of [`DerivationEvidenceStore`].
pub struct PgDerivationEvidenceRepo {
    dal: PgDal,
}

impl PgDerivationEvidenceRepo {
    /// Construct a repo sharing the given pool handle.
    pub fn new(dal: PgDal) -> Self {
        Self { dal }
    }
}

/// Write one attachment inside a state change's transaction.
///
/// The document is locked and looked at again, as for a discard record: it may
/// have been erased since it was stored.
pub(super) async fn attach_in_tx(
    tx: &mut sqlx::PgConnection,
    row: &DerivationEvidence,
) -> Result<(), DppError> {
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))")
        .bind(&row.sha256)
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;
    let erased_at: Option<DateTime<Utc>> =
        sqlx::query_scalar("SELECT erased_at FROM odal.evidence_file_erasure WHERE sha256 = $1")
            .bind(&row.sha256)
            .fetch_optional(&mut *tx)
            .await
            .map_err(db_err)?;
    if let Some(erased_at) = erased_at {
        return Err(DppError::Internal(format!(
            "evidence file was erased on {erased_at}"
        )));
    }
    let operation =
        serde_json::to_value(row.operation).map_err(|e| DppError::Serialisation(e.to_string()))?;
    let inserted = sqlx::query(
        "INSERT INTO odal.derivation_evidence
           (passport_id, predecessor, operation, evidence_sha256, document_type, attached_at)
         VALUES ($1, $2, $3, $4, $5, $6)
         ON CONFLICT DO NOTHING",
    )
    .bind(row.passport_id.0)
    .bind(&row.predecessor)
    .bind(operation.as_str())
    .bind(&row.sha256)
    .bind(&row.document_type)
    .bind(row.attached_at)
    .execute(&mut *tx)
    .await
    .map_err(db_err)?;
    if inserted.rows_affected() != 1 {
        return Err(already_attached());
    }
    Ok(())
}

#[async_trait]
impl DerivationEvidenceStore for PgDerivationEvidenceRepo {
    async fn list(&self, passports: &[PassportId]) -> Result<Vec<DerivationEvidence>, DppError> {
        let ids: Vec<uuid::Uuid> = passports.iter().map(|id| id.0).collect();
        let rows = sqlx::query(
            "SELECT passport_id, predecessor, operation, evidence_sha256, document_type,
                    attached_at
               FROM odal.derivation_evidence
              WHERE passport_id = ANY($1)
              ORDER BY attached_at, predecessor, operation, evidence_sha256, document_type",
        )
        .bind(ids)
        .fetch_all(self.dal.pool())
        .await
        .map_err(db_err)?;
        rows.iter()
            .map(|row| {
                let operation: String = row.get("operation");
                Ok(DerivationEvidence {
                    passport_id: PassportId(row.get("passport_id")),
                    predecessor: row.get("predecessor"),
                    operation: serde_json::from_value(serde_json::Value::String(operation))
                        .map_err(|e| DppError::Serialisation(e.to_string()))?,
                    document_type: row.get("document_type"),
                    sha256: row.get("evidence_sha256"),
                    attached_at: row.get("attached_at"),
                })
            })
            .collect()
    }
}
