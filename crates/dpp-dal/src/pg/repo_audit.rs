//! `AuditRepository` on PostgreSQL — append-only by trigger, not convention.

use async_trait::async_trait;
use chrono::{DateTime, Duration, SubsecRound, Utc};
use sqlx::Row;

use dpp_domain::{DppError, FieldError, ValidationErrors};
use dpp_types::audit::{
    AuditChainBreak, AuditRepository, GENESIS_PREV_HASH, PassportAuditEntry, verify_audit_chain,
};

use super::{PgDal, db_err};

/// PostgreSQL implementation of [`AuditRepository`].
///
/// The DB enforces append-only via a trigger; any UPDATE/DELETE raises
/// `ODAL_AUDIT` which `db_err` maps to `DppError::Internal`.
pub struct PgAuditRepo {
    dal: PgDal,
}

impl PgAuditRepo {
    /// Construct a repo sharing the given pool handle.
    pub fn new(dal: PgDal) -> Self {
        Self { dal }
    }
}

/// Chain `entry` onto its passport's trail inside `tx`.
///
/// The body of [`AuditRepository::append`], shared with the state-change log so
/// an audit entry commits together with the change it records.
pub(crate) async fn append_in_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    entry: PassportAuditEntry,
) -> Result<(), DppError> {
    let mut entry = entry;
    // One appender per passport at a time. A status change holds the passport
    // row, but a change that writes no passport does not, and under READ
    // COMMITTED two appenders would read the same head and each link to it.
    // Held to the end of `tx`, so the head read below sees what the previous
    // holder committed.
    sqlx::query("SELECT pg_advisory_xact_lock(hashtext('odal.passport_audit'), hashtext($1))")
        .bind(&entry.passport_id)
        .execute(&mut **tx)
        .await
        .map_err(db_err)?;
    // Chain link: read this passport's current head under the same tx,
    // then hash this entry's content folded with the head's hash. The
    // append-only trigger guarantees the head cannot have been rewritten.
    let head: Option<(DateTime<Utc>, Option<String>)> = sqlx::query_as(
        r#"SELECT ts, entry_hash FROM odal.passport_audit
           WHERE passport_id = $1
           ORDER BY ts DESC, id DESC
           LIMIT 1"#,
    )
    .bind(&entry.passport_id)
    .fetch_optional(&mut **tx)
    .await
    .map_err(db_err)?;
    // The time is taken here, under the lock, and not when the entry was built: the
    // trail is read in the order of its timestamps, so that order has to be the one
    // the entries link to each other in. A clock that was set back, or two entries
    // within a microsecond, would still part the two, so an entry is always later
    // than the head it links to.
    //
    // To the microsecond *before* hashing: Postgres `timestamptz` holds no more, and
    // the value hashed must be the value read back, or the chain won't verify.
    let now = Utc::now().trunc_subsecs(6);
    entry.timestamp = match &head {
        Some((head_ts, _)) => now.max(*head_ts + Duration::microseconds(1)),
        None => now,
    };
    let prev_hash = head
        .and_then(|(_, hash)| hash)
        .unwrap_or_else(|| GENESIS_PREV_HASH.to_owned());
    // `metadata` is free JSON a caller chose, and the hasher refuses some
    // values that parse (an integer beyond 2^53 − 1). That is a refusal of
    // what the caller sent, not a fault of this node: `Validation` answers
    // `422` where `Internal` or `Serialisation` would answer `500`. Nothing
    // has been written yet, and the caller's transaction rolls back.
    let entry_hash = entry.chain_hash(&prev_hash).map_err(|e| {
        DppError::Validation(ValidationErrors {
            errors: vec![FieldError {
                field: "/metadata".to_owned(),
                message: format!("The audit entry cannot be hashed: {e}"),
            }],
        })
    })?;
    sqlx::query(
        r#"INSERT INTO odal.passport_audit
             (id, passport_id, actor, action,
              previous_status, new_status, metadata, ts, request_id,
              prev_hash, entry_hash)
           VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)"#,
    )
    .bind(entry.id)
    .bind(&entry.passport_id)
    .bind(&entry.actor)
    .bind(&entry.action)
    .bind(&entry.previous_status)
    .bind(&entry.new_status)
    .bind(&entry.metadata)
    .bind(entry.timestamp)
    // Written after `entry_hash` is computed, and not an input to it: the
    // column has been `NULL` on every row since 0005, so hashing it would
    // invalidate every chain already on disk. See `PassportAuditEntry`.
    .bind(&entry.request_id)
    .bind(&prev_hash)
    .bind(&entry_hash)
    .execute(&mut **tx)
    .await
    .map_err(db_err)?;
    Ok(())
}

#[async_trait]
impl AuditRepository for PgAuditRepo {
    /// Write one audit entry; the DB trigger enforces immutability —
    /// no updates or deletes are permitted on this table.
    ///
    /// # Errors
    /// Returns `DppError::Internal` on DB error or trigger constraint violation.
    async fn append(&self, entry: PassportAuditEntry) -> Result<(), DppError> {
        let mut tx = self.dal.begin().await?;
        append_in_tx(&mut tx, entry).await?;
        tx.commit().await.map_err(db_err)
    }

    /// Retrieve all audit entries for a passport in ascending timestamp order.
    async fn list_by_passport(
        &self,
        passport_id: &str,
    ) -> Result<Vec<PassportAuditEntry>, DppError> {
        let mut tx = self.dal.begin().await?;
        let rows = sqlx::query(
            r#"SELECT id, passport_id, actor, action,
                      previous_status, new_status, metadata, ts, request_id,
                      prev_hash, entry_hash
               FROM odal.passport_audit
               WHERE passport_id = $1
               ORDER BY ts ASC, id ASC"#,
        )
        .bind(passport_id)
        .fetch_all(&mut *tx)
        .await
        .map_err(db_err)?;
        tx.commit().await.map_err(db_err)?;
        Ok(rows
            .into_iter()
            .map(|r| PassportAuditEntry {
                id: r.get("id"),
                passport_id: r.get("passport_id"),
                actor: r.get("actor"),
                action: r.get("action"),
                previous_status: r.get("previous_status"),
                new_status: r.get("new_status"),
                metadata: r.get("metadata"),
                timestamp: r.get("ts"),
                request_id: r.get("request_id"),
                prev_hash: r.get("prev_hash"),
                entry_hash: r.get("entry_hash"),
            })
            .collect())
    }
}

impl PgAuditRepo {
    /// Verify a passport's audit chain is intact. Returns `None` when
    /// every link verifies, or the first [`AuditChainBreak`] otherwise — the
    /// tamper-evidence surface behind `GET /provenance/{id}/proof`.
    ///
    /// The entries are read in chain order (ts, id) and replayed through
    /// [`verify_audit_chain`]; entries chained since 0015 carry `entry_hash`.
    pub async fn verify_chain(
        &self,
        passport_id: &str,
    ) -> Result<Option<AuditChainBreak>, DppError> {
        let entries = self.list_by_passport(passport_id).await?;
        Ok(verify_audit_chain(&entries).err())
    }
}
