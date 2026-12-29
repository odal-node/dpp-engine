//! `RegistrySyncOutbox` on PostgreSQL — the transactional outbox for EU Central
//! Registry registration (`ops/pg/0006`).
//!
//! One row per passport (`passport_id UNIQUE`). The load-bearing method is
//! [`PgRegistrySyncRepo::commit_publish`]: it writes the published passport and
//! enqueues its registration row in a **single** transaction, so a crash can
//! never leave a Published passport without a queued registration.

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use sqlx::Row;
use uuid::Uuid;

use dpp_domain::{
    DppError,
    passport::{Passport, PassportId},
};
use dpp_types::{
    RegistryStatusIntent, RegistrySyncCounts, RegistrySyncOutbox, RegistrySyncRow,
    RegistrySyncStatus,
};

use super::{PgDal, PgPassportRepo, db_err, require_updated};

/// PostgreSQL implementation of [`RegistrySyncOutbox`].
pub struct PgRegistrySyncRepo {
    dal: PgDal,
    passports: PgPassportRepo,
}

impl PgRegistrySyncRepo {
    /// Construct a repo sharing the given pool handle.
    pub fn new(dal: PgDal) -> Self {
        Self {
            passports: PgPassportRepo::new(dal.clone()),
            dal,
        }
    }

    fn row_to_sync(row: &sqlx::postgres::PgRow) -> RegistrySyncRow {
        RegistrySyncRow {
            passport_id: PassportId(row.get::<Uuid, _>("passport_id")),
            status: RegistrySyncStatus::from_db(&row.get::<String, _>("status")),
            status_intent: row
                .get::<Option<String>, _>("status_intent")
                .as_deref()
                .and_then(RegistryStatusIntent::from_db),
            registry_id: row.get::<Option<String>, _>("registry_id"),
            payload: row.get::<Option<serde_json::Value>, _>("payload"),
            message: row.get::<Option<String>, _>("message"),
            attempts: row.get::<i32, _>("attempts"),
            next_attempt_at: row.get::<DateTime<Utc>, _>("next_attempt_at"),
        }
    }

    /// The write behind [`RegistrySyncOutbox::mark_submitted`] and
    /// [`RegistrySyncOutbox::mark_submitted_noting`], which differ only in what
    /// they leave in `message`.
    ///
    /// Backed off like any other incomplete row, so the poll for a verdict
    /// does not run hot against the registry. `attempts` deliberately keeps
    /// counting: a submission that never resolves is exactly the kind of
    /// stall a human needs to see.
    ///
    /// An empty id is the registry having returned none — a replayed
    /// submission is acknowledged without one — so the column keeps what it
    /// held (NULL, the first time) rather than recording `''` as an id.
    async fn submitted(
        &self,
        passport_id: PassportId,
        registry_id: &str,
        message: Option<&str>,
    ) -> Result<(), DppError> {
        let res = sqlx::query(
            r#"UPDATE odal.registry_sync SET
                 status = 'submitted',
                 registry_id = COALESCE(NULLIF($2, ''), registry_id),
                 submitted_at = COALESCE(submitted_at, now()),
                 attempts = attempts + 1,
                 last_attempt_at = now(),
                 next_attempt_at = now()
                   + (LEAST(power(2, attempts + 1), 3600) * (0.75 + random() * 0.5))
                     * interval '1 second',
                 message = $3,
                 updated_at = now()
               WHERE passport_id = $1 AND status <> 'abandoned'"#,
        )
        .bind(passport_id.0)
        .bind(registry_id)
        .bind(message)
        .execute(self.dal.pool())
        .await
        .map_err(db_err)?;
        require_updated(&res, "registry_sync row for passport", passport_id.0)
    }
}

/// Queue the registration a publish owes, inside the transaction that writes
/// the published passport.
///
/// Shared by [`RegistrySyncOutbox::commit_publish`] and the state-change log.
pub(crate) async fn queue_registration_in_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    passport_id: PassportId,
    payload: &serde_json::Value,
) -> Result<(), DppError> {
    // A previously *rejected* row is re-queued with the corrected payload so
    // a fixed passport can actually be resubmitted (and `due()`, which only
    // selects 'pending', picks it back up). So is one an operator *abandoned*:
    // publishing the passport again is a new obligation to register it, and
    // the only thing that moves a row out of that state. Rows already
    // 'registered' or 'pending' are left untouched.
    sqlx::query(
        r#"INSERT INTO odal.registry_sync (passport_id, payload, status)
           VALUES ($1, $2, 'pending')
           ON CONFLICT (passport_id) DO UPDATE SET
             payload = EXCLUDED.payload,
             status = 'pending',
             attempts = 0,
             next_attempt_at = now(),
             message = NULL,
             updated_at = now()
           WHERE odal.registry_sync.status IN ('rejected', 'abandoned')"#,
    )
    .bind(passport_id.0)
    .bind(payload)
    .execute(&mut **tx)
    .await
    .map_err(db_err)?;
    // Re-publishing is what makes a recorded `suspended` intent obsolete —
    // `Suspended -> Published` is a legal transition. Clear it unconditionally
    // (the upsert above only fires for 'rejected' rows, and a 'registered'
    // row can be carrying a stale intent too), so the future status-sync path
    // can never push a suspension for a passport that is live again.
    sqlx::query(
        r#"UPDATE odal.registry_sync
           SET status_intent = NULL, updated_at = now()
           WHERE passport_id = $1 AND status_intent IS NOT NULL"#,
    )
    .bind(passport_id.0)
    .execute(&mut **tx)
    .await
    .map_err(db_err)?;
    Ok(())
}

/// Record the status the registry is owed for `passport_id` on its row.
///
/// Shared by [`RegistrySyncOutbox::enqueue_status`] and the state-change log,
/// which records it in the transaction that changes the status.
pub(crate) async fn record_status_intent<'e>(
    executor: impl sqlx::PgExecutor<'e>,
    passport_id: PassportId,
    intent: RegistryStatusIntent,
) -> Result<(), DppError> {
    // Writes `status_intent` only — never `status`. A passport suspended
    // before its registration drained still owes that registration, so the
    // queue state is left exactly as the drain and publish left it.
    //
    // Annotates an existing row; it never creates one. Rows are created by
    // the publish transaction alone, so no row means the passport never
    // published — and `Draft -> Retired` is legal, so `retire` reaches here
    // for exactly those. Inserting would fabricate a payload-less row that
    // the drain then marks `rejected`, raising an Art. 13 alarm for a
    // passport that never owed a registration.
    sqlx::query(
        r#"UPDATE odal.registry_sync
           SET status_intent = $2, updated_at = now()
           WHERE passport_id = $1"#,
    )
    .bind(passport_id.0)
    .bind(intent.as_db())
    .execute(executor)
    .await
    .map_err(db_err)?;
    Ok(())
}

#[async_trait]
impl RegistrySyncOutbox for PgRegistrySyncRepo {
    async fn commit_publish(
        &self,
        passport: &Passport,
        payload: serde_json::Value,
    ) -> Result<(), DppError> {
        let mut tx = self.dal.begin().await?;
        // Same transaction as the passport write — the atomicity guarantee.
        self.passports.update_in_tx(&mut tx, passport).await?;
        queue_registration_in_tx(&mut tx, passport.id, &payload).await?;
        tx.commit().await.map_err(db_err)?;
        Ok(())
    }

    async fn enqueue_status(
        &self,
        passport_id: PassportId,
        intent: RegistryStatusIntent,
    ) -> Result<(), DppError> {
        record_status_intent(self.dal.pool(), passport_id, intent).await
    }

    async fn due(&self, limit: i64) -> Result<Vec<RegistrySyncRow>, DppError> {
        let rows = sqlx::query(
            r#"SELECT passport_id, status, status_intent, registry_id, payload, message,
                      attempts, next_attempt_at
               FROM odal.registry_sync
               WHERE status IN ('pending','submitted') AND next_attempt_at <= now()
               ORDER BY next_attempt_at ASC
               LIMIT $1"#,
        )
        .bind(limit)
        .fetch_all(self.dal.pool())
        .await
        .map_err(db_err)?;
        Ok(rows.iter().map(Self::row_to_sync).collect())
    }

    async fn mark_submitted(
        &self,
        passport_id: PassportId,
        registry_id: String,
    ) -> Result<(), DppError> {
        self.submitted(passport_id, &registry_id, None).await
    }

    async fn mark_submitted_noting(
        &self,
        passport_id: PassportId,
        message: String,
    ) -> Result<(), DppError> {
        self.submitted(passport_id, "", Some(&message)).await
    }

    async fn record_handle(
        &self,
        passport_id: PassportId,
        correlation_id: &str,
    ) -> Result<bool, DppError> {
        // One conditional statement, so the check and the write cannot be pulled
        // apart by another writer: it takes the identifier only while the row is
        // `submitted` and holds none. A row the drain has since ruled on, or one
        // that was handed an identifier in the meantime, does not match and the
        // answer is `false`.
        let res = sqlx::query(
            r#"UPDATE odal.registry_sync SET
                 registry_id = $2,
                 attempts = 0,
                 next_attempt_at = now(),
                 message = NULL,
                 updated_at = now()
               WHERE passport_id = $1
                 AND status = 'submitted'
                 AND COALESCE(registry_id, '') = ''"#,
        )
        .bind(passport_id.0)
        .bind(correlation_id)
        .execute(self.dal.pool())
        .await
        .map_err(db_err)?;
        Ok(res.rows_affected() > 0)
    }

    async fn abandon(&self, passport_id: PassportId, message: String) -> Result<bool, DppError> {
        // One conditional statement, so the three conditions and the write cannot
        // be pulled apart by the drain. `next_attempt_at > now()` is the one that
        // keeps this from racing it: the drain reads a row while it is due, and a
        // finished attempt is what pushes it out, so a row that is backed off is
        // one nobody is in the middle of submitting.
        let res = sqlx::query(
            r#"UPDATE odal.registry_sync SET
                 status = 'abandoned',
                 message = $2,
                 updated_at = now()
               WHERE passport_id = $1
                 AND status = 'pending'
                 AND attempts >= 1
                 AND next_attempt_at > now()"#,
        )
        .bind(passport_id.0)
        .bind(&message)
        .execute(self.dal.pool())
        .await
        .map_err(db_err)?;
        Ok(res.rows_affected() > 0)
    }

    async fn mark_deactivated(
        &self,
        passport_id: PassportId,
        message: String,
    ) -> Result<(), DppError> {
        let res = sqlx::query(
            r#"UPDATE odal.registry_sync SET
                 status = 'deactivated',
                 message = $2,
                 last_attempt_at = now(),
                 updated_at = now()
               WHERE passport_id = $1 AND status <> 'abandoned'"#,
        )
        .bind(passport_id.0)
        .bind(&message)
        .execute(self.dal.pool())
        .await
        .map_err(db_err)?;
        require_updated(&res, "registry_sync row for passport", passport_id.0)
    }

    async fn mark_registered(
        &self,
        passport_id: PassportId,
        registry_id: String,
    ) -> Result<(), DppError> {
        let res = sqlx::query(
            r#"UPDATE odal.registry_sync SET
                 status = 'registered',
                 registry_id = $2,
                 registered_at = now(),
                 last_attempt_at = now(),
                 message = NULL,
                 updated_at = now()
               WHERE passport_id = $1 AND status <> 'abandoned'"#,
        )
        .bind(passport_id.0)
        .bind(&registry_id)
        .execute(self.dal.pool())
        .await
        .map_err(db_err)?;
        require_updated(&res, "registry_sync row for passport", passport_id.0)
    }

    async fn mark_rejected(
        &self,
        passport_id: PassportId,
        message: String,
    ) -> Result<(), DppError> {
        let res = sqlx::query(
            r#"UPDATE odal.registry_sync SET
                 status = 'rejected',
                 message = $2,
                 last_attempt_at = now(),
                 updated_at = now()
               WHERE passport_id = $1 AND status <> 'abandoned'"#,
        )
        .bind(passport_id.0)
        .bind(&message)
        .execute(self.dal.pool())
        .await
        .map_err(db_err)?;
        require_updated(&res, "registry_sync row for passport", passport_id.0)
    }

    async fn resubmit(
        &self,
        passport_id: PassportId,
        failed: &str,
        payload: serde_json::Value,
        message: String,
    ) -> Result<(), DppError> {
        // Backed off exactly as `mark_attempt_failed` is, below.
        let res = sqlx::query(
            r#"UPDATE odal.registry_sync SET
                 status = 'pending',
                 registry_id = NULL,
                 payload = $2,
                 attempts = attempts + 1,
                 message = $3,
                 last_attempt_at = now(),
                 next_attempt_at = now()
                   + (LEAST(power(2, attempts + 1), 3600) * (0.75 + random() * 0.5))
                     * interval '1 second'
               WHERE passport_id = $1 AND status = 'submitted' AND registry_id = $4"#,
        )
        .bind(passport_id.0)
        .bind(&payload)
        .bind(&message)
        .bind(failed)
        .execute(self.dal.pool())
        .await
        .map_err(db_err)?;
        require_updated(
            &res,
            "submitted registry_sync row for passport",
            passport_id.0,
        )
    }

    async fn mark_attempt_failed(
        &self,
        passport_id: PassportId,
        message: String,
    ) -> Result<(), DppError> {
        // Exponential backoff on the *new* attempt count, capped at 1h, with
        // 0.75–1.25× jitter to avoid thundering-herd retries. `attempts` in the
        // expression is the pre-increment value the row already holds.
        let res = sqlx::query(
            r#"UPDATE odal.registry_sync SET
                 attempts = attempts + 1,
                 message = $2,
                 last_attempt_at = now(),
                 next_attempt_at = now()
                   + (LEAST(power(2, attempts + 1), 3600) * (0.75 + random() * 0.5))
                     * interval '1 second'
               WHERE passport_id = $1 AND status <> 'abandoned'"#,
        )
        .bind(passport_id.0)
        .bind(&message)
        .execute(self.dal.pool())
        .await
        .map_err(db_err)?;
        require_updated(&res, "registry_sync row for passport", passport_id.0)
    }

    async fn pending_for(
        &self,
        passport_id: PassportId,
    ) -> Result<Option<RegistrySyncRow>, DppError> {
        let row = sqlx::query(
            r#"SELECT passport_id, status, status_intent, registry_id, payload, message,
                      attempts, next_attempt_at
               FROM odal.registry_sync
               WHERE passport_id = $1"#,
        )
        .bind(passport_id.0)
        .fetch_optional(self.dal.pool())
        .await
        .map_err(db_err)?;
        Ok(row.as_ref().map(Self::row_to_sync))
    }

    async fn unregistered_published_count(&self) -> Result<i64, DppError> {
        // Published, but no queue row — the registration nobody is tracking.
        // `status` lives inside the passport's JSONB doc, and the wire form of
        // `PassportStatus::Published` is `"active"`, not `"Published"`.
        let count: i64 = sqlx::query_scalar(
            r#"SELECT count(*) FROM odal.passport p
               WHERE p.doc->>'status' = 'active'
                 AND NOT EXISTS (
                   SELECT 1 FROM odal.registry_sync r WHERE r.passport_id = p.id
                 )"#,
        )
        .fetch_one(self.dal.pool())
        .await
        .map_err(db_err)?;
        Ok(count)
    }

    async fn status_counts(&self, stall_threshold: i32) -> Result<RegistrySyncCounts, DppError> {
        let row = sqlx::query(
            r#"SELECT
                 count(*) FILTER (WHERE status = 'pending')                          AS pending,
                 count(*) FILTER (WHERE status = 'submitted')                         AS submitted,
                 count(*) FILTER (WHERE status = 'registered')                       AS registered,
                 count(*) FILTER (WHERE status = 'rejected')                         AS rejected,
                 count(*) FILTER (WHERE status = 'abandoned')                        AS abandoned,
                 count(*) FILTER (WHERE status = 'deactivated')                       AS deactivated,
                 count(*) FILTER (WHERE status_intent IS NOT NULL)                   AS status_intents,
                 count(*) FILTER (WHERE status IN ('pending','submitted')
                                    AND attempts >= $1)                              AS stalled
               FROM odal.registry_sync"#,
        )
        .bind(stall_threshold)
        .fetch_one(self.dal.pool())
        .await
        .map_err(db_err)?;
        Ok(RegistrySyncCounts {
            pending: row.get::<i64, _>("pending"),
            submitted: row.get::<i64, _>("submitted"),
            registered: row.get::<i64, _>("registered"),
            rejected: row.get::<i64, _>("rejected"),
            abandoned: row.get::<i64, _>("abandoned"),
            deactivated: row.get::<i64, _>("deactivated"),
            status_intents: row.get::<i64, _>("status_intents"),
            stalled: row.get::<i64, _>("stalled"),
        })
    }
}
