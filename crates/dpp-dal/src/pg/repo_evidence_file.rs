//! `EvidenceStore` on PostgreSQL (`ops/pg/0052`, `0055`, `0058`).
//!
//! A file is keyed by the SHA-256 of its bytes, so storing a document a second
//! time, for a second record, writes nothing: the row is already there. The bytes have a
//! table of their own, the only one of these a row is ever deleted from.

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use sqlx::Row;

use dpp_domain::{DppError, unsold_goods::DeliveryFigure};
use dpp_types::{
    ErasableFile, EvidenceContent, EvidenceErasureBasis, EvidenceFileCitation, EvidenceFileErasure,
    EvidenceFileRecord, EvidenceStore,
};

use super::{PgDal, db_err, repo_unsold_goods_disclosure::hold_publications};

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

/// The delivery figure a document holds, if one was stated for it.
pub(super) async fn figure_of(
    db: impl sqlx::PgExecutor<'_>,
    sha256: &str,
) -> Result<Option<DeliveryFigure>, DppError> {
    let row: Option<(Option<i64>, Option<i64>)> = sqlx::query_as(
        "SELECT units, grams FROM odal.evidence_file_figure WHERE evidence_sha256 = $1",
    )
    .bind(sha256)
    .fetch_optional(db)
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

/// Store `figure` for a document that has none. `false` when it holds one already,
/// which stays as it is.
///
/// Two callers at once take turns here: the second waits for the first to commit and
/// then finds its figure held.
pub(super) async fn state_first_figure(
    tx: &mut sqlx::PgConnection,
    sha256: &str,
    figure: DeliveryFigure,
) -> Result<bool, DppError> {
    if figure.states_nothing() {
        return Err(DppError::Internal(
            "cannot store an empty delivery figure".into(),
        ));
    }
    let inserted = sqlx::query(
        "INSERT INTO odal.evidence_file_figure (evidence_sha256, units, grams)
         VALUES ($1, $2, $3)
         ON CONFLICT (evidence_sha256) DO NOTHING",
    )
    .bind(sha256)
    .bind(to_column("units", figure.units)?)
    .bind(to_column("grams", figure.grams)?)
    .execute(tx)
    .await
    .map_err(db_err)?;
    Ok(inserted.rows_affected() == 1)
}

/// Every citation of a document, from every source the citation view knows.
async fn citations_of(
    db: impl sqlx::PgExecutor<'_>,
    sha256: &str,
) -> Result<Vec<EvidenceFileCitation>, DppError> {
    let rows = sqlx::query(
        "SELECT source, cited_by
           FROM odal.evidence_file_citation
          WHERE sha256 = $1
          ORDER BY source, cited_by",
    )
    .bind(sha256)
    .fetch_all(db)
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

/// An erasure record out of its row.
fn erasure_from(row: &sqlx::postgres::PgRow) -> Result<EvidenceFileErasure, DppError> {
    let basis: String = row.get("basis");
    let basis = [
        EvidenceErasureBasis::KeepUntilPassed,
        EvidenceErasureBasis::Uncited,
    ]
    .into_iter()
    .find(|known| known.as_db_value() == basis)
    .ok_or_else(|| DppError::Internal(format!("unknown evidence erasure basis `{basis}`")))?;
    Ok(EvidenceFileErasure {
        erased_at: row.get("erased_at"),
        basis,
    })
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

    async fn get(&self, sha256: &str) -> Result<Option<EvidenceContent>, DppError> {
        // One statement, so a file erased meanwhile is either held or erased here, and
        // never neither.
        let row = sqlx::query(
            "SELECT held.content, erasure.erased_at, erasure.basis
               FROM odal.evidence_file AS file
               LEFT JOIN odal.evidence_file_content AS held USING (sha256)
               LEFT JOIN odal.evidence_file_erasure AS erasure USING (sha256)
              WHERE file.sha256 = $1",
        )
        .bind(sha256)
        .fetch_optional(self.dal.pool())
        .await
        .map_err(db_err)?;
        let Some(row) = row else { return Ok(None) };
        if let Some(content) = row.get("content") {
            return Ok(Some(EvidenceContent::Held(content)));
        }
        if row.get::<Option<DateTime<Utc>>, _>("erased_at").is_some() {
            return Ok(Some(EvidenceContent::Erased(erasure_from(&row)?)));
        }
        Err(DppError::Internal(format!(
            "evidence file {sha256} has neither bytes nor a record of their erasure"
        )))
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
        citations_of(self.dal.pool(), sha256).await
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
        row.as_ref().map(erasure_from).transpose()
    }

    async fn erase(&self, file: &ErasableFile) -> Result<Option<EvidenceFileErasure>, DppError> {
        // Dropped without a commit, which every `None` below does, it changes nothing.
        let mut tx = self.dal.pool().begin().await.map_err(db_err)?;
        sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))")
            .bind(&file.sha256)
            .execute(&mut *tx)
            .await
            .map_err(db_err)?;
        hold_publications(&mut tx).await.map_err(db_err)?;
        let publications: i64 =
            sqlx::query_scalar("SELECT count(*) FROM odal.unsold_goods_disclosure")
                .fetch_one(&mut *tx)
                .await
                .map_err(db_err)?;
        if usize::try_from(publications) != Ok(file.publications)
            || citations_of(&mut *tx, &file.sha256).await? != file.citations
        {
            return Ok(None);
        }

        let held: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM odal.evidence_file_content WHERE sha256 = $1)",
        )
        .bind(&file.sha256)
        .fetch_one(&mut *tx)
        .await
        .map_err(db_err)?;
        if !held {
            return Ok(None);
        }
        // The record first: without one the database keeps the bytes.
        let erased_at: DateTime<Utc> = sqlx::query_scalar(
            "INSERT INTO odal.evidence_file_erasure (sha256, basis)
             VALUES ($1, $2)
             RETURNING erased_at",
        )
        .bind(&file.sha256)
        .bind(file.basis.as_db_value())
        .fetch_one(&mut *tx)
        .await
        .map_err(db_err)?;
        sqlx::query("DELETE FROM odal.evidence_file_content WHERE sha256 = $1")
            .bind(&file.sha256)
            .execute(&mut *tx)
            .await
            .map_err(db_err)?;
        tx.commit().await.map_err(db_err)?;
        Ok(Some(EvidenceFileErasure {
            erased_at,
            basis: file.basis,
        }))
    }

    async fn figure(&self, sha256: &str) -> Result<Option<DeliveryFigure>, DppError> {
        figure_of(self.dal.pool(), sha256).await
    }
}
