//! `EvidenceStore` on PostgreSQL (`ops/pg/0052`).
//!
//! A file is keyed by the SHA-256 of its bytes, so storing a document a second
//! time, for a second record, writes nothing: the row is already there.

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use sqlx::Row;

use dpp_domain::{DppError, unsold_goods::DeliveryFigure};
use dpp_types::{
    EvidenceErasureBasis, EvidenceFileCitation, EvidenceFileErasure, EvidenceFileRecord,
    EvidenceStore, FigureStated,
};

use super::{PgDal, db_err};

/// PostgreSQL implementation of the content-addressed evidence store.
pub struct PgEvidenceFileRepo {
    dal: PgDal,
}

impl PgEvidenceFileRepo {
    /// Construct a repo sharing the given pool handle.
    pub fn new(dal: PgDal) -> Self {
        Self { dal }
    }
}

/// A count of core's figure as its `BIGINT` column holds it: one past `i64::MAX` is
/// refused rather than wrapped.
fn to_column(field: &str, count: Option<u64>) -> Result<Option<i64>, DppError> {
    count
        .map(|count| {
            i64::try_from(count).map_err(|_| {
                DppError::Internal(format!("delivery figure `{field}` exceeds BIGINT"))
            })
        })
        .transpose()
}

/// A count read back from its column, which a `CHECK` keeps non-negative.
fn from_column(field: &str, column: Option<i64>) -> Result<Option<u64>, DppError> {
    column
        .map(|value| {
            u64::try_from(value).map_err(|_| {
                DppError::Internal(format!("stored delivery figure `{field}` is negative"))
            })
        })
        .transpose()
}

#[async_trait]
impl EvidenceStore for PgEvidenceFileRepo {
    async fn put(&self, sha256: &str, bytes: &[u8]) -> Result<bool, DppError> {
        let mut tx = self.dal.pool().begin().await.map_err(db_err)?;
        sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))")
            .bind(sha256)
            .fetch_one(&mut *tx)
            .await
            .map_err(db_err)?;
        sqlx::query(
            "INSERT INTO odal.evidence_file (sha256)
             VALUES ($1)
             ON CONFLICT (sha256) DO NOTHING",
        )
        .bind(sha256)
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;
        let held: Option<String> =
            sqlx::query_scalar("SELECT sha256 FROM odal.evidence_file WHERE sha256 = $1")
                .bind(sha256)
                .fetch_optional(&mut *tx)
                .await
                .map_err(db_err)?;
        if held.is_none() {
            return Err(DppError::Internal(
                "evidence file metadata disappeared during insert".into(),
            ));
        }
        let erased_at: Option<DateTime<Utc>> = sqlx::query_scalar(
            "SELECT erased_at FROM odal.evidence_file_erasure WHERE sha256 = $1",
        )
        .bind(sha256)
        .fetch_optional(&mut *tx)
        .await
        .map_err(db_err)?;
        if let Some(erased_at) = erased_at {
            return Err(DppError::Internal(format!(
                "evidence file was erased on {erased_at}"
            )));
        }
        let result = sqlx::query(
            "INSERT INTO odal.evidence_file_content (sha256, content)
             VALUES ($1, $2)
             ON CONFLICT (sha256) DO NOTHING",
        )
        .bind(sha256)
        .bind(bytes)
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;
        tx.commit().await.map_err(db_err)?;
        Ok(result.rows_affected() == 1)
    }

    async fn get(&self, sha256: &str) -> Result<Option<Vec<u8>>, DppError> {
        let row = sqlx::query("SELECT content FROM odal.evidence_file_content WHERE sha256 = $1")
            .bind(sha256)
            .fetch_optional(self.dal.pool())
            .await
            .map_err(db_err)?;
        Ok(row.map(|row| row.get("content")))
    }

    async fn list_files(&self) -> Result<Vec<EvidenceFileRecord>, DppError> {
        let rows = sqlx::query(
            "SELECT file.sha256, file.created_at, erasure.erased_at
               FROM odal.evidence_file AS file
               LEFT JOIN odal.evidence_file_erasure AS erasure USING (sha256)
              ORDER BY file.sha256",
        )
        .fetch_all(self.dal.pool())
        .await
        .map_err(db_err)?;
        Ok(rows
            .iter()
            .map(|row| EvidenceFileRecord {
                sha256: row.get("sha256"),
                created_at: row.get("created_at"),
                erased_at: row.get("erased_at"),
            })
            .collect())
    }

    async fn citations(&self, sha256: &str) -> Result<Vec<EvidenceFileCitation>, DppError> {
        let rows = sqlx::query(
            "SELECT source, cited_by
               FROM odal.evidence_file_citation
              WHERE sha256 = $1
              ORDER BY source, cited_by",
        )
        .bind(sha256)
        .fetch_all(self.dal.pool())
        .await
        .map_err(db_err)?;
        Ok(rows
            .iter()
            .map(|row| EvidenceFileCitation {
                source: row.get("source"),
                cited_by: row.get("cited_by"),
            })
            .collect())
    }

    async fn erasure(&self, sha256: &str) -> Result<Option<EvidenceFileErasure>, DppError> {
        let row = sqlx::query(
            "SELECT erased_at, basis
               FROM odal.evidence_file_erasure
              WHERE sha256 = $1",
        )
        .bind(sha256)
        .fetch_optional(self.dal.pool())
        .await
        .map_err(db_err)?;
        row.map(|row| {
            let basis: String = row.get("basis");
            let basis = match basis.as_str() {
                "keepUntilPassed" => EvidenceErasureBasis::KeepUntilPassed,
                "uncited" => EvidenceErasureBasis::Uncited,
                other => {
                    return Err(DppError::Internal(format!(
                        "unknown evidence erasure basis `{other}`"
                    )));
                }
            };
            Ok(EvidenceFileErasure {
                erased_at: row.get("erased_at"),
                basis,
            })
        })
        .transpose()
    }

    async fn erase(
        &self,
        sha256: &str,
        basis: EvidenceErasureBasis,
        expected_citations: &[EvidenceFileCitation],
    ) -> Result<Option<EvidenceFileErasure>, DppError> {
        let mut tx = self.dal.pool().begin().await.map_err(db_err)?;
        sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))")
            .bind(sha256)
            .fetch_one(&mut *tx)
            .await
            .map_err(db_err)?;
        let held: Option<String> =
            sqlx::query_scalar("SELECT sha256 FROM odal.evidence_file WHERE sha256 = $1")
                .bind(sha256)
                .fetch_optional(&mut *tx)
                .await
                .map_err(db_err)?;
        if held.is_none() {
            tx.rollback().await.map_err(db_err)?;
            return Ok(None);
        }

        let rows = sqlx::query(
            "SELECT source, cited_by
               FROM odal.evidence_file_citation
              WHERE sha256 = $1
              ORDER BY source, cited_by",
        )
        .bind(sha256)
        .fetch_all(&mut *tx)
        .await
        .map_err(db_err)?;
        let citations: Vec<_> = rows
            .iter()
            .map(|row| EvidenceFileCitation {
                source: row.get("source"),
                cited_by: row.get("cited_by"),
            })
            .collect();
        if citations != expected_citations {
            tx.rollback().await.map_err(db_err)?;
            return Ok(None);
        }

        let already_erased: Option<DateTime<Utc>> = sqlx::query_scalar(
            "SELECT erased_at FROM odal.evidence_file_erasure WHERE sha256 = $1",
        )
        .bind(sha256)
        .fetch_optional(&mut *tx)
        .await
        .map_err(db_err)?;
        if already_erased.is_some() {
            tx.rollback().await.map_err(db_err)?;
            return Ok(None);
        }

        let deleted = sqlx::query("DELETE FROM odal.evidence_file_content WHERE sha256 = $1")
            .bind(sha256)
            .execute(&mut *tx)
            .await
            .map_err(db_err)?;
        if deleted.rows_affected() == 0 {
            tx.rollback().await.map_err(db_err)?;
            return Ok(None);
        }
        let erased_at: DateTime<Utc> = sqlx::query_scalar(
            "INSERT INTO odal.evidence_file_erasure (sha256, basis)
             VALUES ($1, $2)
             RETURNING erased_at",
        )
        .bind(sha256)
        .bind(basis.as_db_value())
        .fetch_one(&mut *tx)
        .await
        .map_err(db_err)?;
        tx.commit().await.map_err(db_err)?;
        Ok(Some(EvidenceFileErasure { erased_at, basis }))
    }

    async fn figure(&self, sha256: &str) -> Result<Option<DeliveryFigure>, DppError> {
        let row: Option<(Option<i64>, Option<i64>)> = sqlx::query_as(
            "SELECT units, grams FROM odal.evidence_file_figure WHERE evidence_sha256 = $1",
        )
        .bind(sha256)
        .fetch_optional(self.dal.pool())
        .await
        .map_err(db_err)?;
        row.map(|(units, grams)| {
            Ok(DeliveryFigure {
                units: from_column("units", units)?,
                grams: from_column("grams", grams)?,
            })
        })
        .transpose()
    }

    async fn state_figure(
        &self,
        sha256: &str,
        figure: DeliveryFigure,
    ) -> Result<FigureStated, DppError> {
        if figure.states_nothing() {
            return Err(DppError::Internal(
                "cannot store an empty delivery figure".into(),
            ));
        }
        let units = to_column("units", figure.units)?;
        let grams = to_column("grams", figure.grams)?;
        let inserted = sqlx::query(
            "INSERT INTO odal.evidence_file_figure (evidence_sha256, units, grams)
             VALUES ($1, $2, $3)
             ON CONFLICT (evidence_sha256) DO NOTHING",
        )
        .bind(sha256)
        .bind(units)
        .bind(grams)
        .execute(self.dal.pool())
        .await
        .map_err(db_err)?;
        if inserted.rows_affected() == 1 {
            return Ok(FigureStated::Stored);
        }

        let held = self.figure(sha256).await?.ok_or_else(|| {
            DppError::Internal("delivery figure conflicted but no figure was found".into())
        })?;
        Ok(if held == figure {
            FigureStated::Same
        } else {
            FigureStated::Differs(held)
        })
    }
}
