//! `EvidenceStore` on PostgreSQL (`ops/pg/0052`).
//!
//! A file is keyed by the SHA-256 of its bytes, so storing a document a second
//! time, for a second record, writes nothing: the row is already there.

use async_trait::async_trait;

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

fn figure_columns(figure: &DeliveryFigure) -> Result<(Option<i64>, Option<i64>), DppError> {
    if figure.states_nothing() {
        return Err(DppError::Internal(
            "cannot store an empty delivery figure".into(),
        ));
    }
    let value = serde_json::to_value(figure)
        .map_err(|e| DppError::Internal(format!("serialize delivery figure: {e}")))?;
    let count = |field: &str| -> Result<Option<i64>, DppError> {
        let Some(value) = value.get(field) else {
            return Ok(None);
        };
        if value.is_null() {
            return Ok(None);
        }
        let count = value.as_u64().ok_or_else(|| {
            DppError::Internal(format!(
                "delivery figure `{field}` is not a non-negative integer"
            ))
        })?;
        i64::try_from(count)
            .map(Some)
            .map_err(|_| DppError::Internal(format!("delivery figure `{field}` exceeds BIGINT")))
    };
    Ok((count("units")?, count("grams")?))
}

fn figure_from_value(value: serde_json::Value) -> Result<DeliveryFigure, DppError> {
    let figure: DeliveryFigure = serde_json::from_value(value)
        .map_err(|e| DppError::Internal(format!("stored delivery figure does not read: {e}")))?;
    if figure.states_nothing() {
        return Err(DppError::Internal(
            "stored delivery figure states nothing".into(),
        ));
    }
    Ok(figure)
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

    async fn figure(&self, sha256: &str) -> Result<Option<DeliveryFigure>, DppError> {
        let value: Option<serde_json::Value> = sqlx::query_scalar(
            "SELECT jsonb_build_object('units', units, 'grams', grams)
             FROM odal.evidence_file_figure WHERE evidence_sha256 = $1",
        )
        .bind(sha256)
        .fetch_optional(self.dal.pool())
        .await
        .map_err(db_err)?;
        value.map(figure_from_value).transpose()
    }

    async fn state_figure(
        &self,
        sha256: &str,
        figure: DeliveryFigure,
    ) -> Result<FigureStated, DppError> {
        let (units, grams) = figure_columns(&figure)?;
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
        let held_value = serde_json::to_value(held)
            .map_err(|e| DppError::Internal(format!("serialize stored delivery figure: {e}")))?;
        let requested_value = serde_json::to_value(figure)
            .map_err(|e| DppError::Internal(format!("serialize delivery figure: {e}")))?;
        if held_value == requested_value {
            Ok(FigureStated::Same)
        } else {
            Ok(FigureStated::Differs(held))
        }
    }
}
