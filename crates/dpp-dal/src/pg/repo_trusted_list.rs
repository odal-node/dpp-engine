//! The trusted lists this node has verified, and the territories it could not.
//!
//! One row per territory the verified EU list of trusted lists names, in one of
//! three states: verified, pending, or unavailable. The expected set is stored
//! separately so an initial fill can expose progress without treating unread
//! territories as absent.
//!
//! See `ops/pg/0039_trusted_list_cache.sql` and
//! `ops/pg/0054_trusted_list_coverage.sql` for the shape and reasoning,
//! and `dpp_types::trust::TrustedListStore` for what a caller may assume.

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use sqlx::Row;

use dpp_domain::DppError;
use dpp_types::trust::{CachedTrustedList, TrustedListCache, TrustedListStore};

use super::{PgDal, db_err};

/// PostgreSQL-backed trusted-list cache.
pub struct PgTrustedListRepo {
    dal: PgDal,
}

impl PgTrustedListRepo {
    /// Construct a repo sharing the given pool handle.
    pub fn new(dal: PgDal) -> Self {
        Self { dal }
    }
}

#[async_trait]
impl TrustedListStore for PgTrustedListRepo {
    async fn load(&self) -> Result<TrustedListCache, DppError> {
        let rows = sqlx::query(
            "SELECT state.expected_territories,
                    cache.territory, cache.content, cache.signed_by,
                    cache.verified_at, cache.unavailable_reason, cache.pending
               FROM odal.trusted_list_cache_state AS state
               LEFT JOIN odal.trusted_list_cache AS cache
                 ON cache.territory = ANY(state.expected_territories)
              WHERE state.singleton = TRUE
              ORDER BY cache.territory",
        )
        .fetch_all(self.dal.pool())
        .await
        .map_err(db_err)?;

        let mut out = TrustedListCache::default();
        for row in rows {
            let expected: Vec<String> = row.try_get("expected_territories").map_err(db_err)?;
            out.expected_territories = Some(expected.into_iter().collect());

            let Some(territory) = row
                .try_get::<Option<String>, _>("territory")
                .map_err(db_err)?
            else {
                continue;
            };
            let pending: Option<bool> = row.try_get("pending").map_err(db_err)?;
            let reason: Option<String> = row.try_get("unavailable_reason").map_err(db_err)?;

            // The CHECK makes all three stored states exclusive. If a malformed
            // row somehow reaches this reader, retain it as unavailable instead
            // of silently shrinking the expected scope.
            let entry = if pending == Some(true) {
                CachedTrustedList::Pending
            } else if let Some(reason) = reason {
                CachedTrustedList::Unavailable { reason }
            } else {
                let content: Option<serde_json::Value> = row.try_get("content").map_err(db_err)?;
                let signed_by: Option<String> = row.try_get("signed_by").map_err(db_err)?;
                let verified_at: Option<DateTime<Utc>> =
                    row.try_get("verified_at").map_err(db_err)?;
                match (content, signed_by, verified_at) {
                    (Some(content), Some(signed_by), Some(verified_at)) => {
                        CachedTrustedList::Verified {
                            content,
                            signed_by,
                            verified_at,
                        }
                    }
                    _ => CachedTrustedList::Unavailable {
                        reason: "the cached row is neither verified nor marked unavailable"
                            .to_owned(),
                    },
                }
            };
            out.entries.insert(territory, entry);
        }
        Ok(out)
    }

    async fn begin_refresh(&self, territories: &[String]) -> Result<(), DppError> {
        let expected_territories: Vec<String> = territories
            .iter()
            .cloned()
            .collect::<std::collections::BTreeSet<_>>()
            .into_iter()
            .collect();
        let mut tx = self.dal.pool().begin().await.map_err(db_err)?;

        sqlx::query(
            "INSERT INTO odal.trusted_list_cache_state (singleton, expected_territories)
             VALUES (TRUE, $1)
             ON CONFLICT (singleton) DO UPDATE
                SET expected_territories = EXCLUDED.expected_territories",
        )
        .bind(&expected_territories)
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;

        for territory in &expected_territories {
            sqlx::query(
                "INSERT INTO odal.trusted_list_cache (territory, pending)
                 VALUES ($1, TRUE)
                 ON CONFLICT (territory) DO NOTHING",
            )
            .bind(territory)
            .execute(&mut *tx)
            .await
            .map_err(db_err)?;
        }

        tx.commit().await.map_err(db_err)?;
        Ok(())
    }

    async fn put(&self, territory: &str, entry: &CachedTrustedList) -> Result<(), DppError> {
        // Both branches write every column, so a territory moving between the
        // two states leaves nothing of the other behind. Writing only the
        // columns a state uses would leave a stale `content` beside a fresh
        // `unavailable_reason` and trip the migration's CHECK — which is the
        // constraint doing its job, and not a failure worth discovering in
        // production.
        let (content, signed_by, verified_at, reason, pending) = match entry {
            CachedTrustedList::Verified {
                content,
                signed_by,
                verified_at,
            } => (
                Some(content.clone()),
                Some(signed_by.clone()),
                Some(*verified_at),
                None,
                false,
            ),
            CachedTrustedList::Unavailable { reason } => {
                (None, None, None, Some(reason.clone()), false)
            }
            CachedTrustedList::Pending => (None, None, None, None, true),
        };

        sqlx::query(
            r#"INSERT INTO odal.trusted_list_cache
                   (territory, content, signed_by, verified_at, unavailable_reason, pending)
               VALUES ($1, $2, $3, $4, $5, $6)
               ON CONFLICT (territory) DO UPDATE SET
                   content            = $2,
                   signed_by          = $3,
                   verified_at        = $4,
                   unavailable_reason = $5,
                   pending            = $6,
                   updated_at         = now()"#,
        )
        .bind(territory)
        .bind(content)
        .bind(signed_by)
        .bind(verified_at)
        .bind(reason)
        .bind(pending)
        .execute(self.dal.pool())
        .await
        .map_err(db_err)?;
        Ok(())
    }
}
