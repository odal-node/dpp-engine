//! `SnapshotOutbox` on PostgreSQL (`ops/pg/0023`).
//!
//! The durable reconcile queue behind the static continuity tier. Structurally
//! the same shape as `repo_webhook`/`repo_registry_sync` — enqueue, `due`, and
//! the three terminal/transient `mark_*` transitions with identical backoff —
//! with two deliberate differences. A row carries **no action and no body**, only
//! a `passport_id`: the drain derives put-or-remove from the passport's current
//! status, so replays and out-of-order retries converge instead of racing. And a
//! `mark_*` writes nothing to a row that was queued again since it was read, so
//! the outcome of an old state cannot settle a new one. See
//! `dpp_types::SnapshotOutbox` for both.
//!
//! Enqueue is an upsert on the unique `passport_id`: a second state change while
//! a reconcile is still queued re-arms the existing row rather than stacking a
//! new one, because one pending reconcile already subsumes any number of changes.

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use sqlx::Row;
use uuid::Uuid;

use dpp_domain::{DppError, passport::PassportId};
use dpp_types::{SnapshotOutbox, SnapshotOutboxCounts, SnapshotReconcileRow};

use super::{PgDal, db_err};

/// PostgreSQL implementation of [`SnapshotOutbox`].
pub struct PgSnapshotOutboxRepo {
    dal: PgDal,
}

impl PgSnapshotOutboxRepo {
    /// Construct a repo sharing the given pool handle.
    pub fn new(dal: PgDal) -> Self {
        Self { dal }
    }

    /// What a conditional `mark_*` update came to: `true` when it wrote the row,
    /// `false` when the row is there and was queued again since it was read.
    ///
    /// # Errors
    ///
    /// `DppError::NotFound` when there is no such row. Nothing deletes one, so that
    /// is an id from somewhere else and not a race.
    async fn settled(
        &self,
        res: &sqlx::postgres::PgQueryResult,
        id: Uuid,
    ) -> Result<bool, DppError> {
        if res.rows_affected() > 0 {
            return Ok(true);
        }
        let exists: bool =
            sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM odal.snapshot_outbox WHERE id = $1)")
                .bind(id)
                .fetch_one(self.dal.pool())
                .await
                .map_err(db_err)?;
        if exists {
            Ok(false)
        } else {
            Err(DppError::NotFound(format!("snapshot_outbox row {id}")))
        }
    }
}

#[async_trait]
impl SnapshotOutbox for PgSnapshotOutboxRepo {
    async fn enqueue(&self, passport_id: PassportId) -> Result<(), DppError> {
        // Re-arm on conflict: back to `pending`, due immediately, attempts reset.
        // Resetting attempts is intentional — a fresh state change deserves a
        // fresh retry budget, and an `exhausted` row must become drainable again
        // rather than stay stuck once the passport moves on.
        sqlx::query(
            r#"INSERT INTO odal.snapshot_outbox (passport_id)
               VALUES ($1)
               ON CONFLICT (passport_id) DO UPDATE SET
                 status = 'pending',
                 attempts = 0,
                 next_attempt_at = now(),
                 message = NULL,
                 reconciled_at = NULL,
                 updated_at = now()"#,
        )
        .bind(passport_id.0)
        .execute(self.dal.pool())
        .await
        .map_err(db_err)?;
        Ok(())
    }

    async fn enqueue_divergent(&self, limit: i64) -> Result<u64, DppError> {
        // One statement: select the divergent passports and upsert them through
        // the same re-arm path `enqueue` uses, so a swept row is indistinguishable
        // from a lifecycle-queued one and the drain needs no special case.
        //
        // `published_at IS NOT NULL` restricts the sweep to passports that have
        // been public at least once — a draft has nothing in the static tier to
        // repair, and without this every draft ever created would be swept in
        // forever on the "no outbox row" arm.
        //
        // `pending` rows are deliberately not matched: they are already queued
        // and the drain owns them. Re-arming them here would reset their
        // backoff every sweep and turn a failing row into a hot loop.
        let res = sqlx::query(
            r#"INSERT INTO odal.snapshot_outbox (passport_id)
               SELECT p.id
               FROM odal.passport p
               LEFT JOIN odal.snapshot_outbox s ON s.passport_id = p.id
               WHERE p.published_at IS NOT NULL
                 AND (
                       s.passport_id IS NULL
                    OR s.status = 'exhausted'
                    OR (s.status = 'reconciled' AND s.reconciled_at < p.updated_at)
                 )
               ORDER BY p.updated_at ASC
               LIMIT $1
               ON CONFLICT (passport_id) DO UPDATE SET
                 status = 'pending',
                 attempts = 0,
                 next_attempt_at = now(),
                 message = NULL,
                 reconciled_at = NULL,
                 updated_at = now()"#,
        )
        .bind(limit)
        .execute(self.dal.pool())
        .await
        .map_err(db_err)?;
        Ok(res.rows_affected())
    }

    async fn enqueue_stale(
        &self,
        older_than: chrono::Duration,
        limit: i64,
    ) -> Result<u64, DppError> {
        // An UPDATE rather than the upsert `enqueue_divergent` uses: every row
        // this can match already exists (it is selected *from* the outbox), so
        // an INSERT ... ON CONFLICT would describe a case that cannot arise.
        //
        // `p.status = 'active'` — the DB spelling of `Published` — is what keeps
        // the pass bounded. Without it every suspended, retired and
        // deactivated passport would be re-armed on every cycle for the rest of
        // the deployment's life, and each one would drive a `remove()` against
        // an object that is already gone. The set of passports needing renewal
        // is exactly the set with something in the public tier to renew.
        //
        // Ordering by `reconciled_at` renews the closest to expiry first. That
        // only matters when the corpus is larger than one batch — which is
        // precisely when getting it wrong would let a snapshot lapse.
        let res = sqlx::query(
            r#"UPDATE odal.snapshot_outbox SET
                 status = 'pending',
                 attempts = 0,
                 next_attempt_at = now(),
                 message = NULL,
                 reconciled_at = NULL,
                 updated_at = now()
               WHERE id IN (
                 SELECT s.id
                 FROM odal.snapshot_outbox s
                 JOIN odal.passport p ON p.id = s.passport_id
                 WHERE s.status = 'reconciled'
                   AND s.reconciled_at < now() - ($1::bigint * interval '1 second')
                   AND p.status = 'active'
                 ORDER BY s.reconciled_at ASC
                 LIMIT $2
               )"#,
        )
        .bind(older_than.num_seconds())
        .bind(limit)
        .execute(self.dal.pool())
        .await
        .map_err(db_err)?;
        Ok(res.rows_affected())
    }

    async fn due(&self, limit: i64) -> Result<Vec<SnapshotReconcileRow>, DppError> {
        let rows = sqlx::query(
            r#"SELECT id, passport_id, attempts, updated_at, now() AS read_at
               FROM odal.snapshot_outbox
               WHERE status = 'pending' AND next_attempt_at <= now()
               ORDER BY next_attempt_at ASC
               LIMIT $1"#,
        )
        .bind(limit)
        .fetch_all(self.dal.pool())
        .await
        .map_err(db_err)?;
        Ok(rows
            .iter()
            .map(|row| SnapshotReconcileRow {
                id: row.get::<Uuid, _>("id"),
                passport_id: PassportId(row.get::<Uuid, _>("passport_id")),
                attempts: row.get::<i32, _>("attempts"),
                written_at: row.get::<DateTime<Utc>, _>("updated_at"),
                read_at: row.get::<DateTime<Utc>, _>("read_at"),
            })
            .collect())
    }

    async fn mark_reconciled(&self, row: &SnapshotReconcileRow) -> Result<bool, DppError> {
        // `reconciled_at` is when the row was read, not when this is written. The
        // sweep compares it with the passport's last change, and a change that came
        // while the object was being written is not one this reconcile included.
        let res = sqlx::query(
            r#"UPDATE odal.snapshot_outbox SET
                 status = 'reconciled',
                 reconciled_at = $3,
                 last_attempt_at = now(),
                 attempts = attempts + 1,
                 message = NULL,
                 updated_at = now()
               WHERE id = $1 AND updated_at = $2"#,
        )
        .bind(row.id)
        .bind(row.written_at)
        .bind(row.read_at)
        .execute(self.dal.pool())
        .await
        .map_err(db_err)?;
        self.settled(&res, row.id).await
    }

    async fn mark_attempt_failed(
        &self,
        row: &SnapshotReconcileRow,
        message: String,
    ) -> Result<bool, DppError> {
        // Exponential backoff on the *new* attempt count, capped at 1h, with
        // 0.75–1.25× jitter — identical to the registry-sync and webhook
        // outboxes. `attempts` is the pre-increment value.
        let res = sqlx::query(
            r#"UPDATE odal.snapshot_outbox SET
                 attempts = attempts + 1,
                 message = $3,
                 last_attempt_at = now(),
                 next_attempt_at = now()
                   + (LEAST(power(2, attempts + 1), 3600) * (0.75 + random() * 0.5))
                     * interval '1 second',
                 updated_at = now()
               WHERE id = $1 AND updated_at = $2"#,
        )
        .bind(row.id)
        .bind(row.written_at)
        .bind(&message)
        .execute(self.dal.pool())
        .await
        .map_err(db_err)?;
        self.settled(&res, row.id).await
    }

    async fn mark_exhausted(
        &self,
        row: &SnapshotReconcileRow,
        message: String,
    ) -> Result<bool, DppError> {
        let res = sqlx::query(
            r#"UPDATE odal.snapshot_outbox SET
                 status = 'exhausted',
                 message = $3,
                 last_attempt_at = now(),
                 attempts = attempts + 1,
                 updated_at = now()
               WHERE id = $1 AND updated_at = $2"#,
        )
        .bind(row.id)
        .bind(row.written_at)
        .bind(&message)
        .execute(self.dal.pool())
        .await
        .map_err(db_err)?;
        self.settled(&res, row.id).await
    }

    async fn status_counts(&self) -> Result<SnapshotOutboxCounts, DppError> {
        let row = sqlx::query(
            r#"SELECT
                 count(*) FILTER (WHERE status = 'pending')    AS pending,
                 count(*) FILTER (WHERE status = 'reconciled') AS reconciled,
                 count(*) FILTER (WHERE status = 'exhausted')  AS exhausted
               FROM odal.snapshot_outbox"#,
        )
        .fetch_one(self.dal.pool())
        .await
        .map_err(db_err)?;
        Ok(SnapshotOutboxCounts {
            pending: row.get::<i64, _>("pending"),
            reconciled: row.get::<i64, _>("reconciled"),
            exhausted: row.get::<i64, _>("exhausted"),
        })
    }
}
