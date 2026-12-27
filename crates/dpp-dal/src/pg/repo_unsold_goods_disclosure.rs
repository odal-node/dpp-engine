//! PostgreSQL storage for signed, append-only yearly unsold-goods disclosures.

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use sqlx::Row;
use uuid::Uuid;

use dpp_domain::{DppError, unsold_goods::FinancialYear};
use dpp_types::{
    NewUnsoldGoodsDisclosure, StoredUnsoldGoodsDisclosure, UnsoldGoodsDisclosureForm,
    UnsoldGoodsDisclosurePublishError, UnsoldGoodsDisclosureStore,
};

use super::{PgDal, db_err};

/// PostgreSQL implementation of the disclosure store.
pub struct PgUnsoldGoodsDisclosureRepo {
    dal: PgDal,
}

impl PgUnsoldGoodsDisclosureRepo {
    /// Construct a repo sharing the given pool handle.
    pub fn new(dal: PgDal) -> Self {
        Self { dal }
    }
}

fn form_name(form: UnsoldGoodsDisclosureForm) -> &'static str {
    match form {
        UnsoldGoodsDisclosureForm::Report => "report",
        UnsoldGoodsDisclosureForm::SustainabilityReport => "sustainabilityReport",
    }
}

fn form_from_name(name: &str) -> Result<UnsoldGoodsDisclosureForm, DppError> {
    match name {
        "report" => Ok(UnsoldGoodsDisclosureForm::Report),
        "sustainabilityReport" => Ok(UnsoldGoodsDisclosureForm::SustainabilityReport),
        other => Err(DppError::Internal(format!(
            "stored unsold-goods disclosure form `{other}` is unknown"
        ))),
    }
}

fn row_to_disclosure(row: &sqlx::postgres::PgRow) -> Result<StoredUnsoldGoodsDisclosure, DppError> {
    let year = FinancialYear {
        start: row.get("financial_year_start"),
        end: row.get("financial_year_end"),
    };
    let form = form_from_name(&row.get::<String, _>("form"))?;
    Ok(StoredUnsoldGoodsDisclosure {
        id: row.get("id"),
        financial_year: year,
        version: row.get("version"),
        supersedes: row.get("supersedes"),
        published_on: row.get("published_on"),
        published_at: row.get::<DateTime<Utc>, _>("published_at"),
        form,
        schema_version: row.get("schema_version"),
        jws: row.get("jws"),
        report_url: row.get("report_url"),
        record_ids: row.get("record_ids"),
    })
}

/// Hold back every publication until `tx` ends.
pub(super) async fn hold_publications(tx: &mut sqlx::PgConnection) -> Result<(), sqlx::Error> {
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended('odal.unsold_goods_disclosure', 0))")
        .execute(tx)
        .await
        .map(drop)
}

fn store_error(error: sqlx::Error) -> UnsoldGoodsDisclosurePublishError {
    UnsoldGoodsDisclosurePublishError::Store(db_err(error))
}

#[async_trait]
impl UnsoldGoodsDisclosureStore for PgUnsoldGoodsDisclosureRepo {
    async fn publish(
        &self,
        disclosure: NewUnsoldGoodsDisclosure,
    ) -> Result<StoredUnsoldGoodsDisclosure, UnsoldGoodsDisclosurePublishError> {
        let year = disclosure.financial_year;
        let mut tx = self.dal.pool().begin().await.map_err(store_error)?;

        // Publishers take turns, including when the year has no row yet to lock. The
        // table's unique constraint is the last line of defence; the lock makes the
        // version check deterministic.
        hold_publications(&mut tx).await.map_err(store_error)?;

        let latest = sqlx::query(
            "SELECT id, version
               FROM odal.unsold_goods_disclosure
              WHERE financial_year_start = $1 AND financial_year_end = $2
              ORDER BY version DESC
              LIMIT 1",
        )
        .bind(year.start)
        .bind(year.end)
        .fetch_optional(&mut *tx)
        .await
        .map_err(store_error)?
        .map(|row| (row.get::<Uuid, _>("id"), row.get::<i32, _>("version")));

        let version = match (latest, disclosure.supersedes) {
            (None, None) => 1,
            (None, Some(_)) => {
                return Err(UnsoldGoodsDisclosurePublishError::Validation(
                    "the first publication of a financial year cannot supersede a prior version"
                        .to_owned(),
                ));
            }
            (Some((_, _)), None) => {
                return Err(UnsoldGoodsDisclosurePublishError::Conflict(
                    "a later publication must supersede the latest version of the financial year"
                        .to_owned(),
                ));
            }
            (Some((latest_id, _)), Some(supersedes)) if supersedes != latest_id => {
                return Err(UnsoldGoodsDisclosurePublishError::Conflict(
                    "supersedes must name the latest version of the financial year".to_owned(),
                ));
            }
            (Some((_, latest_version)), Some(_)) => {
                latest_version.checked_add(1).ok_or_else(|| {
                    UnsoldGoodsDisclosurePublishError::Store(DppError::Internal(
                        "unsold-goods disclosure version overflow".to_owned(),
                    ))
                })?
            }
        };

        let row = sqlx::query(
            "INSERT INTO odal.unsold_goods_disclosure
                (id, financial_year_start, financial_year_end, version, supersedes,
                 published_on, form, schema_version, jws, report_url, record_ids)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
             RETURNING id, financial_year_start, financial_year_end, version, supersedes,
                       published_on, published_at, form, schema_version, jws, report_url, record_ids",
        )
        .bind(disclosure.id)
        .bind(year.start)
        .bind(year.end)
        .bind(version)
        .bind(disclosure.supersedes)
        .bind(disclosure.published_on)
        .bind(form_name(disclosure.form))
        .bind(disclosure.schema_version)
        .bind(disclosure.jws)
        .bind(disclosure.report_url)
        .bind(disclosure.record_ids)
        .fetch_one(&mut *tx)
        .await
        .map_err(store_error)?;

        tx.commit().await.map_err(store_error)?;
        row_to_disclosure(&row).map_err(UnsoldGoodsDisclosurePublishError::Store)
    }

    async fn list(&self) -> Result<Vec<StoredUnsoldGoodsDisclosure>, DppError> {
        let rows = sqlx::query(
            "SELECT id, financial_year_start, financial_year_end, version, supersedes,
                    published_on, published_at, form, schema_version, jws, report_url, record_ids
               FROM odal.unsold_goods_disclosure
              ORDER BY financial_year_start DESC, financial_year_end DESC, version DESC",
        )
        .fetch_all(self.dal.pool())
        .await
        .map_err(db_err)?;
        rows.iter().map(row_to_disclosure).collect()
    }
}
