//! `EvidenceStore` on PostgreSQL (`ops/pg/0052`).
//!
//! A file is keyed by the SHA-256 of its bytes, so storing a document a second
//! time, for a second record, writes nothing: the row is already there.

use async_trait::async_trait;
use sqlx::Row;

use dpp_domain::{DppError, unsold_goods::DeliveryFigure};
use dpp_types::{EvidenceStore, FigureStated};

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
        let result = sqlx::query(
            "INSERT INTO odal.evidence_file (sha256, content)
             VALUES ($1, $2)
             ON CONFLICT (sha256) DO NOTHING",
        )
        .bind(sha256)
        .bind(bytes)
        .execute(self.dal.pool())
        .await
        .map_err(db_err)?;
        Ok(result.rows_affected() == 1)
    }

    async fn get(&self, sha256: &str) -> Result<Option<Vec<u8>>, DppError> {
        let row = sqlx::query("SELECT content FROM odal.evidence_file WHERE sha256 = $1")
            .bind(sha256)
            .fetch_optional(self.dal.pool())
            .await
            .map_err(db_err)?;
        Ok(row.map(|row| row.get("content")))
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
