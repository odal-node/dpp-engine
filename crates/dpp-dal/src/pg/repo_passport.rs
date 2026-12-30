//! `PassportRepository` on PostgreSQL — document-style.
//!
//! Single-tenant: one operator per node, no operator-isolation boundary and no
//! `operator_id` column on the passport.
//!
//! Design notes:
//! - `patch_fields` is a row-locked read-merge-write inside one transaction —
//!   real concurrent-write safety (no string-built SQL, no lowercasing quirks).
//!
//! # Every change archives the record it replaces
//!
//! ✅ COMPLIANCE-PIN: EN 18221:2026 clause 4.2 — every change to a passport is
//! archived, from the first change on.
//!
//! Both statements that change a stored passport, `update_in_tx` and
//! `patch_doc_in_tx` (behind `patch_in_tx`), first copy the row's `doc` into
//! `passport_version` under the
//! row lock their change holds, in the change's own transaction
//! (`archive_stored`), stamped by the database's clock once that lock is held.
//! So the version is the record as it was stored, never this build's reading of
//! it: every read upcasts through the lens chain, and a version archived from a
//! reading holds a shape the passport was never signed in. And the version
//! commits with its change or not at all: a refused change leaves none, and two
//! concurrent changes each archive the record the other left.
//!
//! Every writer of passport content reaches one of the two: `update`,
//! `patch_fields`, `update_status` and `update_batch` here, the state-change
//! log, and the registry outbox's `commit_publish`. Create is not a change and
//! archives nothing: archiving starts at the first change to the passport as
//! first issued, and the live record already answers for the time before it.
//! The one write elsewhere, `mark_sealed`'s seal, is not a change to content.
//! `passport_writers_are_known` holds both: which files write the table, and
//! that each statement here that changes a passport archives first.

use async_trait::async_trait;
use sqlx::{Postgres, Row, Transaction};
use uuid::Uuid;

use dpp_domain::{
    ComplianceResult, ProductGroupData,
    catalog::ProductGroupCatalog,
    error::DppError,
    identifier::ProductIdentifier,
    passport::{CarrierQualifier, Passport, PassportId},
    ports::passport_repo::PassportRepository,
    product::ProductIdentity,
    schemas::lens::LensRegistry,
    status::PassportStatus,
};

use super::repo_passport_version::insert_version;
use super::{PgDal, db_err};

/// A passport's product identifier as one string — the SQL twin of
/// `ProductIdentifier::as_str`.
///
/// Whichever of the three EN 18219 value keys is present, and the pre-identifier
/// `productGroupData.gtin` of a document stored before the identifier existed:
/// a signed record is never rewritten, so SQL has to read both shapes where Rust
/// reads the old one through the lens chain. No scheme is needed beside it — a
/// GTIN is digits, a link an absolute `http(s)` URL, a DID starts `did:`.
///
/// 🚨 Verbatim the expression `0042_passport_identifier_index.sql` indexes.
/// Postgres uses an expression index only for a query that repeats it, so a
/// query that paraphrases this falls back to a sequential scan, silently.
/// `the_identifier_expression_is_the_one_the_index_covers` holds the two equal.
///
/// A macro rather than a `const` because sqlx takes only a literal statement,
/// and `concat!` splices a macro into one where it cannot splice a `const`.
macro_rules! identifier_sql {
    () => {
        "(COALESCE(doc->'productGroupData'->'productIdentifier'->>'gtin', \
         doc->'productGroupData'->'productIdentifier'->>'url', \
         doc->'productGroupData'->'productIdentifier'->>'did', \
         doc->'productGroupData'->>'gtin'))"
    };
}

/// A passport's effective carrier serial — the SQL twin of
/// `Passport::effective_carrier_serial`: the attributed `carrierSerial`, or else
/// `PassportId::default_carrier_serial`, the last twenty hex digits of the id's
/// lowercase canonical text. Verbatim what `idx_passport_carrier_serial`
/// indexes, for the same reason as [`identifier_sql`].
macro_rules! carrier_serial_sql {
    () => {
        "(COALESCE(doc->>'carrierSerial', right(replace(id::text, '-', ''), 20)))"
    };
}

/// Whether `passport`'s product group data carries `identifier` — the port's
/// own test, applied to the rows the SQL narrowed to.
fn carries(passport: &Passport, identifier: &ProductIdentifier) -> bool {
    passport
        .product_group_data
        .as_ref()
        .and_then(ProductGroupData::product_identifier)
        .is_some_and(|id| id == identifier)
}

/// Insert a new passport inside an open transaction.
///
/// The statement behind [`PgPassportRepo::create`], shared with the state-change
/// log so a create commits together with its audit entry and webhook deliveries.
pub(crate) async fn insert_passport_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    passport: &Passport,
) -> Result<(), DppError> {
    let doc = PgPassportRepo::to_doc(passport)?;
    sqlx::query(
        // Every scalar column here is a **projection of `doc`**, never a
        // second source of truth: the document is authoritative and these
        // exist so a value can be filtered, indexed or reported on without
        // reaching into JSONB. `passport_column_coverage.rs` fails the build
        // if a column on this table is left out of both this statement and
        // the update, which is how ten of them came to sit permanently NULL
        // while reading as authoritative.
        //
        // `version` and `supersedes_id` carry the version chain —
        // `idx_passport_supersedes` indexes the second, and "is this record
        // still the head" is a predicate, not a document read.
        //
        // `assessed_at` and `ruleset_version` live one level down, inside
        // `complianceResult`, because that is where the determination that
        // produced them lives. A missing `complianceResult` yields SQL NULL
        // through both arrows rather than an error.
        r#"INSERT INTO odal.passport
             (id, product_group, status, retention_locked, schema_version,
              version, supersedes_id,
              granularity, retention_until, product_id,
              assessed_at, ruleset_version,
              created_at, updated_at, published_at, doc)
           VALUES ($1,
                   $2->>'productGroup',
                   COALESCE($2->>'status','draft'),
                   COALESCE(($2->>'retentionLocked')::boolean, false),
                   COALESCE($2->>'schemaVersion','1.0.0'),
                   COALESCE(($2->>'version')::integer, 1),
                   NULLIF($2->>'supersedesId','')::uuid,
                   $2->>'granularity',
                   NULLIF($2->>'retentionUntil','')::timestamptz,
                   NULLIF($2->>'productId','')::uuid,
                   NULLIF($2->'complianceResult'->>'assessedAt','')::timestamptz,
                   $2->'complianceResult'->>'rulesetVersion',
                   now(), now(),
                   NULLIF($2->>'publishedAt','')::timestamptz,
                   $2)"#,
    )
    .bind(passport.id.0)
    .bind(&doc)
    .execute(&mut **tx)
    .await
    .map_err(db_err)?;
    Ok(())
}

/// PostgreSQL implementation of [`PassportRepository`].
///
/// Each method serialises to/from the `doc JSONB` column. Scalar columns
/// (`product_group`, `status`, `retention_locked`, …) are extracted from the JSON
/// and stored redundantly as real columns to support indexed queries.
pub struct PgPassportRepo {
    dal: PgDal,
    lenses: LensRegistry,
    catalog: ProductGroupCatalog,
}

/// A passport row as stored, read under the lock of the change about to be made.
struct Stored {
    doc: serde_json::Value,
    retention_locked: bool,
}

/// What a patch does to the stored compliance determination.
///
/// A caller's delta can never carry it: `complianceResult` is a protected patch
/// field, refused before anything is read. The host's determination arrives here
/// instead, so it reaches the document and its two projected columns in the same
/// statement as the rest of the patch.
enum Determination<'a> {
    /// The delta decides nothing about it: the stored one, and both columns,
    /// stay as they are.
    Untouched,
    /// This one replaces the stored one.
    Store(&'a ComplianceResult),
    /// None is stored: the key leaves the document and both columns go NULL.
    Remove,
}

impl PgPassportRepo {
    /// Construct a repo sharing the given pool handle.
    pub fn new(dal: PgDal) -> Self {
        Self {
            dal,
            lenses: LensRegistry::new(),
            catalog: ProductGroupCatalog::new(),
        }
    }

    fn to_doc(passport: &Passport) -> Result<serde_json::Value, DppError> {
        serde_json::to_value(passport).map_err(|e| DppError::Internal(format!("serialize: {e}")))
    }

    /// Deserialize a stored document, upcasting `productGroupData` through the
    /// registered lens chain first if it predates the product group's current
    /// schema version — see `Passport::from_stored` in dpp-domain. Every
    /// passport read goes through this, not raw `serde_json::from_value`, so
    /// a non-additive dpp-domain change to a persisted product group-data shape
    /// fails a specific document instead of every one at once.
    fn read_doc(&self, doc: serde_json::Value) -> Result<Passport, DppError> {
        Passport::from_stored(doc, &self.lenses, &self.catalog)
    }

    /// [`read_doc`](Self::read_doc) over every row's `doc`.
    fn read_docs(&self, rows: Vec<sqlx::postgres::PgRow>) -> Result<Vec<Passport>, DppError> {
        rows.into_iter()
            .map(|r| self.read_doc(r.get::<serde_json::Value, _>("doc")))
            .collect()
    }

    /// The public signature this node made last, or `None` where it has published nothing.
    ///
    /// Found by the audit trail and not by `published_at`, which is the first publish: a
    /// suspended passport that is published again is signed again and keeps that date.
    /// Every publish appends its entry in its own transaction. The entries' ids are UUIDs
    /// of version 7, so the primary key leads from the newest one back to the last publish.
    ///
    /// # Errors
    ///
    /// The query failed.
    pub async fn newest_public_signature(&self) -> Result<Option<String>, DppError> {
        sqlx::query_scalar(
            "SELECT p.doc->>'publicJwsSignature' \
             FROM (SELECT passport_id FROM odal.passport_audit \
                   WHERE action = 'published' ORDER BY id DESC LIMIT 1) AS last \
             JOIN odal.passport p ON p.id = last.passport_id::uuid",
        )
        .fetch_optional(self.dal.pool())
        .await
        .map(Option::flatten)
        .map_err(db_err)
    }

    fn uuid_of(id: PassportId) -> Uuid {
        id.0
    }

    /// The stored passport, locked until `tx` ends, or `None` when there is none.
    pub(crate) async fn current_for_update_in_tx(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        id: PassportId,
    ) -> Result<Option<Passport>, DppError> {
        let row = sqlx::query("SELECT doc FROM odal.passport WHERE id = $1 FOR UPDATE")
            .bind(Self::uuid_of(id))
            .fetch_optional(&mut **tx)
            .await
            .map_err(db_err)?;
        row.map(|r| self.read_doc(r.get::<serde_json::Value, _>("doc")))
            .transpose()
    }

    /// The stored row of `id`, locked until `tx` ends and archived as the
    /// version the change about to be made in `tx` replaces, or `None` when
    /// there is none.
    ///
    /// ✅ COMPLIANCE-PIN: EN 18221:2026 clause 4.2. The column as stored, in the
    /// change's own transaction: see this file's header.
    async fn archive_stored(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        id: PassportId,
    ) -> Result<Option<Stored>, DppError> {
        let Some(row) =
            sqlx::query("SELECT doc, retention_locked FROM odal.passport WHERE id = $1 FOR UPDATE")
                .bind(Self::uuid_of(id))
                .fetch_optional(&mut **tx)
                .await
                .map_err(db_err)?
        else {
            return Ok(None);
        };
        insert_version(&mut **tx, Self::uuid_of(id)).await?;
        Ok(Some(Stored {
            doc: row.get("doc"),
            retention_locked: row.get("retention_locked"),
        }))
    }

    /// Apply a passport update (scalar columns + `doc`) inside a caller-supplied
    /// transaction. Shared by [`PassportRepository::update`], the state-change
    /// log, and the transactional outbox's `commit_publish`, so the publish-write
    /// and the outbox insert commit atomically without duplicating this SQL.
    /// Archives the stored record first (`archive_stored`). Errors `NotFound` if
    /// no row matched.
    ///
    /// # Why `doc || $2` rather than `doc = $2`
    ///
    /// Writing the serialised struct over the whole column erases every stored key
    /// the struct does not model. That is not a stale value in memory — it is gone
    /// from the database. `update_status` is a read-modify-write (`find_by_id`,
    /// mutate, `update`), and publish takes the same path, so the erasure happens on
    /// the one write that matters most: the retention guard tests
    /// `OLD.retention_locked`, which is still false while the row is a draft, so the
    /// guard does not fire, the lossy write lands, and `retention_locked` becomes
    /// true in that same statement. Every later write is guarded, so it can never be
    /// repaired in place.
    ///
    /// `||` is a shallow merge at the top level: the struct wins on every key it
    /// models, and keys it does not model survive. That is exactly the
    /// envelope/`productGroupData` split — `productGroupData` is fully modelled and versioned
    /// through the lens chain, so replacing it wholesale is correct on a draft; the
    /// envelope is the axis with no such mechanism. A locked row is the exception,
    /// below.
    ///
    /// **Constraint this carries:** the `Passport` fields are
    /// `skip_serializing_if = "Option::is_none"`, so a field going `Some` -> `None`
    /// is absent from `$2` and will no longer clear the stored key. No production
    /// path does that today (checked: every envelope-field assignment to `None` is
    /// inside a test). A field that genuinely needs clearing must write an explicit
    /// JSON `null` rather than rely on omission.
    ///
    /// # A locked row takes only what the caller changed
    ///
    /// `passport` is a *reading* of the row, not its stored bytes. Every read
    /// upcasts `productGroupData` through the lens chain
    /// ([`read_doc`](Self::read_doc)), and deserialising fills in whatever the
    /// current struct models and the stored document predates, such as a `null`
    /// for a field added since. Written back whole, that difference is a change to
    /// content the passport's signatures commit to, and `passport_retention_guard`
    /// refuses it although the caller changed nothing but the status. So a
    /// passport published before a lens hop could not change status at all: a
    /// node upgraded from core 0.20.0 to 0.22.0, whose lens rewrites `gtin` as a
    /// `productIdentifier`, could no longer suspend, retire or supersede anything
    /// it had published.
    ///
    /// So on a locked row the update carries only the top-level keys whose value
    /// differs from a fresh reading of the stored row, taken under the row lock:
    /// the ones the caller changed. Everything else stays as stored. A change to
    /// content still differs from the reading, so it is still written and the
    /// guard still refuses it: this removes a false refusal, never a true one. A
    /// draft is written whole, which is how it takes the current shape.
    ///
    /// A locked row also stays locked. A write built from a reading taken before
    /// a concurrent publish carries `retentionLocked: false`, and the guard lets
    /// that flag change, so it would otherwise unlock the row. The write is
    /// serialised as locked, which makes the flag an unchanged key.
    ///
    /// # The determination is the exception to the constraint above
    ///
    /// `complianceResult` is cleared when the passport carries none: the key
    /// leaves the document and `assessed_at` and `ruleset_version`, which are
    /// projections of it, go NULL. A stored determination is the one of the
    /// content stored beside it, and a passport with no determination to carry
    /// says there is none now, which an omission could not say. So a publish
    /// that could not assess the content it signs stores no verdict, rather than
    /// signing the verdict of an earlier edit.
    ///
    /// The two columns follow the passport exactly where they used to be
    /// `COALESCE`d onto their stored values, so a determination with no ruleset
    /// version no longer keeps the version of the one before it.
    ///
    /// A locked row's determination is frozen with the rest of its content, and
    /// the retention guard does not list it among the mutable keys. A write that
    /// carries the stored one has nothing to settle, as for any unchanged key. One
    /// that carries a different one is sent, and refused by the guard.
    pub(crate) async fn update_in_tx(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        passport: &Passport,
    ) -> Result<(), DppError> {
        let stored = self
            .archive_stored(tx, passport.id)
            .await?
            .ok_or_else(|| DppError::NotFound(passport.id.to_string()))?;
        let reading = if stored.retention_locked {
            Some(Self::to_doc(&self.read_doc(stored.doc)?)?)
        } else {
            None
        };
        let mut doc = if reading.is_some() {
            let mut locked = passport.clone();
            locked.retention_locked = true;
            Self::to_doc(&locked)?
        } else {
            Self::to_doc(passport)?
        };
        // Decided before the unchanged keys are dropped below, which would make
        // a determination the passport shares with the stored row look absent.
        let settles_determination = match &reading {
            Some(reading) => reading.get("complianceResult") != doc.get("complianceResult"),
            None => true,
        };
        if let Some(reading) = &reading
            && let (Some(written), Some(reading)) = (doc.as_object_mut(), reading.as_object())
        {
            written.retain(|key, value| reading.get(key) != Some(value));
        }
        sqlx::query(
            // The scalar columns re-projected from `$2`, each `COALESCE`d onto its
            // stored value for the reason the doc comment above gives: an omitted
            // key is absent, not null, so a column must keep what it has rather
            // than be cleared by a partial document. On a locked row that covers
            // `product_group` too, since an unchanged key is not sent.
            //
            // `retention_until` is the one that matters most here — it is sealed at
            // publish, so it is never present at create and would stay NULL forever
            // if only the insert wrote it.
            //
            // `assessed_at`, `ruleset_version` and the determination in `doc` are
            // the exception, for the reason the doc comment above gives: `$3` says
            // the write settles the determination, and then all three follow `$2`
            // exactly, a missing `complianceResult` removing the key and nulling
            // both columns. `jsonb_exists` rather than the `?` operator, which
            // reads as a placeholder to some drivers.
            r#"UPDATE odal.passport SET
                 product_group    = COALESCE($2->>'productGroup', product_group),
                 status           = COALESCE($2->>'status', status),
                 retention_locked = COALESCE(($2->>'retentionLocked')::boolean, retention_locked),
                 schema_version   = COALESCE($2->>'schemaVersion', schema_version),
                 granularity      = COALESCE($2->>'granularity', granularity),
                 retention_until  = COALESCE(NULLIF($2->>'retentionUntil','')::timestamptz, retention_until),
                 product_id       = COALESCE(NULLIF($2->>'productId','')::uuid, product_id),
                 assessed_at      = CASE WHEN $3
                                         THEN NULLIF($2->'complianceResult'->>'assessedAt','')::timestamptz
                                         ELSE assessed_at END,
                 ruleset_version  = CASE WHEN $3
                                         THEN $2->'complianceResult'->>'rulesetVersion'
                                         ELSE ruleset_version END,
                 published_at     = COALESCE(NULLIF($2->>'publishedAt','')::timestamptz, published_at),
                 doc              = CASE WHEN $3 AND NOT jsonb_exists($2, 'complianceResult')
                                         THEN (doc || $2) - 'complianceResult'
                                         ELSE doc || $2 END
               WHERE id = $1"#,
        )
        .bind(passport.id.0)
        .bind(&doc)
        .bind(settles_determination)
        .execute(&mut **tx)
        .await
        .map_err(db_err)?;
        Ok(())
    }

    /// Merge `delta` into the stored passport inside `tx`.
    ///
    /// The body of [`PassportRepository::patch_fields`], shared with the
    /// state-change log so a draft update commits together with its audit entry
    /// and webhook deliveries.
    pub(crate) async fn patch_in_tx(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        id: PassportId,
        delta: serde_json::Value,
    ) -> Result<Passport, DppError> {
        self.patch_doc_in_tx(tx, id, delta, Determination::Untouched)
            .await
    }

    /// [`patch_in_tx`](Self::patch_in_tx) that also stores the determination of
    /// the content it leaves: `determination` replaces the stored one, or
    /// removes it when `None`.
    ///
    /// The host's own write, which is why it is not a field of `delta`: the
    /// determination is protected against a caller's patch, and this path is
    /// where the host writes it. The statement is the delta's, so the version
    /// archived is the record as it was, and the document and the two columns
    /// projected from the determination change together.
    pub(crate) async fn patch_with_determination_in_tx(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        id: PassportId,
        delta: serde_json::Value,
        determination: Option<&ComplianceResult>,
    ) -> Result<Passport, DppError> {
        let determination = match determination {
            Some(result) => Determination::Store(result),
            None => Determination::Remove,
        };
        self.patch_doc_in_tx(tx, id, delta, determination).await
    }

    async fn patch_doc_in_tx(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        id: PassportId,
        delta: serde_json::Value,
        determination: Determination<'_>,
    ) -> Result<Passport, DppError> {
        // Reject protected/state-machine fields up front: they are set only via
        // the publish pipeline / update_status and back scalar columns this path
        // does not rewrite, so patching them would bypass the state machine and
        // desync the doc from its enforcing column. The rule itself lives in
        // `crate::protected_fields` so the in-memory backend answers with it too.
        //
        // Only the caller's delta is held to it. The determination is the host's
        // and arrives beside the delta, never inside it.
        crate::protected_fields::refuse_protected(&delta)?;

        // Row lock makes concurrent patches serialise instead of clobbering.
        let Some(stored) = self.archive_stored(tx, id).await? else {
            return Err(DppError::NotFound(id.to_string()));
        };
        let mut doc = stored.doc;
        if let (serde_json::Value::Object(dm), serde_json::Value::Object(pm)) = (&delta, &mut doc) {
            for (k, v) in dm {
                if v.is_null() {
                    pm.remove(k);
                } else {
                    pm.insert(k.clone(), v.clone());
                }
            }
        }
        let settles_determination = !matches!(determination, Determination::Untouched);
        if let serde_json::Value::Object(pm) = &mut doc {
            match determination {
                Determination::Untouched => {}
                Determination::Store(result) => {
                    let value = serde_json::to_value(result)
                        .map_err(|e| DppError::Internal(format!("serialize: {e}")))?;
                    pm.insert("complianceResult".to_owned(), value);
                }
                Determination::Remove => {
                    pm.remove("complianceResult");
                }
            }
        }
        let passport = self.read_doc(doc.clone())?;
        // The scalar columns are all protected fields (rejected above), so they
        // can never drift from the doc via this path. The two the determination
        // projects are the exception, and are written only when it is: `$3` says
        // so, and then both follow the document exactly.
        sqlx::query(
            r#"UPDATE odal.passport SET
                 doc             = $2,
                 assessed_at     = CASE WHEN $3
                                        THEN NULLIF($2->'complianceResult'->>'assessedAt','')::timestamptz
                                        ELSE assessed_at END,
                 ruleset_version = CASE WHEN $3
                                        THEN $2->'complianceResult'->>'rulesetVersion'
                                        ELSE ruleset_version END
               WHERE id = $1"#,
        )
        .bind(Self::uuid_of(id))
        .bind(&doc)
        .bind(settles_determination)
        .execute(&mut **tx)
        .await
        .map_err(db_err)?;
        Ok(passport)
    }
}

#[async_trait]
impl PassportRepository for PgPassportRepo {
    /// Persist a new passport; scalar columns are populated from the JSON doc.
    async fn create(&self, passport: Passport) -> Result<Passport, DppError> {
        let mut tx = self.dal.begin().await?;
        insert_passport_in_tx(&mut tx, &passport).await?;
        tx.commit().await.map_err(db_err)?;
        Ok(passport)
    }

    /// Fetch by id regardless of status — for authenticated internal reads.
    async fn find_by_id(&self, id: PassportId) -> Result<Option<Passport>, DppError> {
        let mut tx = self.dal.begin().await?;
        let row = sqlx::query("SELECT doc FROM odal.passport WHERE id = $1")
            .bind(Self::uuid_of(id))
            .fetch_optional(&mut *tx)
            .await
            .map_err(db_err)?;
        tx.commit().await.map_err(db_err)?;
        row.map(|r| self.read_doc(r.get::<serde_json::Value, _>("doc")))
            .transpose()
    }

    /// Fetch only `active` (published) passports — public resolver path.
    async fn find_published_by_id(&self, id: PassportId) -> Result<Option<Passport>, DppError> {
        // Public resolver path: only active (published) passports are served.
        let row = sqlx::query("SELECT doc FROM odal.passport WHERE id = $1 AND status = 'active'")
            .bind(Self::uuid_of(id))
            .fetch_optional(self.dal.pool())
            .await
            .map_err(db_err)?;
        row.map(|r| self.read_doc(r.get::<serde_json::Value, _>("doc")))
            .transpose()
    }

    /// Every passport carrying `identifier`, at the level `batch_id` and
    /// `serial_number` name — the port's contract, answered from
    /// `idx_passport_identifier` rather than the default `list()` scan.
    ///
    /// The SQL narrows to candidates; the port's own rule then decides. So the
    /// answer is the default implementation's exactly, including for a stored
    /// identifier the SQL expression reads but the typed payload refuses — an
    /// untyped group whose `productIdentifier` does not parse carries none.
    async fn find_by_identifier(
        &self,
        identifier: &ProductIdentifier,
        batch_id: Option<&str>,
        serial_number: Option<&str>,
    ) -> Result<Vec<Passport>, DppError> {
        let rows = sqlx::query(concat!(
            "SELECT doc FROM odal.passport WHERE ",
            identifier_sql!(),
            " = $1 \
               AND CASE WHEN $3::text IS NOT NULL THEN doc->>'serialNumber' = $3 \
                        ELSE doc->>'batchId' IS NOT DISTINCT FROM $2 \
                         AND doc->>'serialNumber' IS NULL END \
             ORDER BY created_at"
        ))
        .bind(identifier.as_str())
        .bind(batch_id)
        .bind(serial_number)
        .fetch_all(self.dal.pool())
        .await
        .map_err(db_err)?;
        Ok(self
            .read_docs(rows)?
            .into_iter()
            .filter(|p| {
                carries(p, identifier)
                    && match serial_number {
                        Some(serial) => p.serial_number.as_deref() == Some(serial),
                        None => p.batch_id.as_deref() == batch_id && p.serial_number.is_none(),
                    }
            })
            .collect())
    }

    /// Every passport a printed carrier names — the port's contract, answered
    /// from `idx_passport_carrier_serial` for a serial and from the identifier
    /// index otherwise.
    ///
    /// Filtered afterwards by the port's own rule, for the reason
    /// [`find_by_identifier`](Self::find_by_identifier) gives.
    async fn find_by_carrier(
        &self,
        identifier: &ProductIdentifier,
        qualifier: &CarrierQualifier<'_>,
    ) -> Result<Vec<Passport>, DppError> {
        let rows = match qualifier {
            CarrierQualifier::Serial(serial) => {
                sqlx::query(concat!(
                    "SELECT doc FROM odal.passport WHERE ",
                    identifier_sql!(),
                    " = $1 AND ",
                    carrier_serial_sql!(),
                    " = $2 ORDER BY created_at"
                ))
                .bind(identifier.as_str())
                .bind(serial.as_ref())
                .fetch_all(self.dal.pool())
                .await
            }
            CarrierQualifier::Batch(batch) => {
                sqlx::query(concat!(
                    "SELECT doc FROM odal.passport WHERE ",
                    identifier_sql!(),
                    " = $1 AND doc->>'granularity' = 'batch' AND doc->>'batchId' = $2 \
                     ORDER BY created_at"
                ))
                .bind(identifier.as_str())
                .bind(batch.as_ref())
                .fetch_all(self.dal.pool())
                .await
            }
            CarrierQualifier::Model => {
                sqlx::query(concat!(
                    "SELECT doc FROM odal.passport WHERE ",
                    identifier_sql!(),
                    " = $1 AND doc->>'granularity' = 'model' ORDER BY created_at"
                ))
                .bind(identifier.as_str())
                .fetch_all(self.dal.pool())
                .await
            }
            // A level added to core after this build: every record carrying the
            // identifier, left to the port's own rule below to decide.
            _ => {
                sqlx::query(concat!(
                    "SELECT doc FROM odal.passport WHERE ",
                    identifier_sql!(),
                    " = $1 ORDER BY created_at"
                ))
                .bind(identifier.as_str())
                .fetch_all(self.dal.pool())
                .await
            }
        }
        .map_err(db_err)?;
        Ok(self
            .read_docs(rows)?
            .into_iter()
            .filter(|p| {
                carries(p, identifier)
                    && match qualifier {
                        CarrierQualifier::Serial(serial) => p.effective_carrier_serial() == *serial,
                        level => p.carrier_qualifier().as_ref() == Some(level),
                    }
            })
            .collect())
    }

    /// Every passport carrying `identifier`, at any level and in any status —
    /// the port's contract, answered from `idx_passport_identifier` rather than
    /// the default `list()` scan.
    ///
    /// Filtered afterwards by the port's own rule, for the reason
    /// [`find_by_identifier`](Self::find_by_identifier) gives.
    ///
    /// # A row that cannot be read fails the lookup
    ///
    /// Every row carrying the identifier is read, whatever its lot or status,
    /// and one that does not decode fails the whole lookup rather than being
    /// skipped. Publish asks this whether the identifier is already held, and a
    /// row it cannot read is one it cannot rule out: skipped, it could be the
    /// live holder, and two live holders of one identifier cannot be repaired,
    /// where a publish refused for it can be retried once the row reads. The
    /// two lookups above read their rows the same way.
    async fn find_by_product_identifier(
        &self,
        identifier: &ProductIdentifier,
    ) -> Result<Vec<Passport>, DppError> {
        let rows = sqlx::query(concat!(
            "SELECT doc FROM odal.passport WHERE ",
            identifier_sql!(),
            " = $1 ORDER BY created_at"
        ))
        .bind(identifier.as_str())
        .fetch_all(self.dal.pool())
        .await
        .map_err(db_err)?;
        Ok(self
            .read_docs(rows)?
            .into_iter()
            .filter(|p| carries(p, identifier))
            .collect())
    }

    /// Find a passport by exact compound identity (product group, identifier,
    /// batch, serial), across `Draft` and `Published` — backs the import
    /// delta-matcher. Indexed by `0042_passport_identifier_index.sql`.
    ///
    /// A retired `unsold-goods` row carries no identifier, so it never matches
    /// here: a discard-event report identifies no single product, not a query bug.
    async fn find_by_identity(
        &self,
        identity: &ProductIdentity,
    ) -> Result<Option<Passport>, DppError> {
        let product_group_str = serde_json::to_value(&identity.product_group)
            .ok()
            .and_then(|v| v.as_str().map(str::to_owned))
            .ok_or_else(|| DppError::Internal("failed to serialise product_group".into()))?;
        let rows = sqlx::query(concat!(
            "SELECT doc FROM odal.passport \
             WHERE status IN ('draft','active') \
               AND product_group = $1 \
               AND ",
            identifier_sql!(),
            " = $2 \
               AND doc->>'batchId' IS NOT DISTINCT FROM $3 \
               AND doc->>'serialNumber' IS NOT DISTINCT FROM $4 \
             ORDER BY created_at"
        ))
        .bind(&product_group_str)
        .bind(&identity.identifier)
        .bind(identity.batch_id.as_deref())
        .bind(identity.serial_number.as_deref())
        .fetch_all(self.dal.pool())
        .await
        .map_err(db_err)?;
        Ok(self
            .read_docs(rows)?
            .into_iter()
            .find(|p| ProductIdentity::from_passport(p).as_ref() == Some(identity)))
    }

    /// The record that supersedes `id`, from the indexed `supersedes_id` column
    /// rather than the port's default `list()` scan.
    ///
    /// Two rows are fetched so a second claimant is seen: more than one record
    /// naming `id` as its predecessor is refused, as the port requires, rather
    /// than one being picked.
    async fn find_superseding(&self, id: PassportId) -> Result<Option<Passport>, DppError> {
        let rows = sqlx::query("SELECT doc FROM odal.passport WHERE supersedes_id = $1 LIMIT 2")
            .bind(Self::uuid_of(id))
            .fetch_all(self.dal.pool())
            .await
            .map_err(db_err)?;
        let mut claimants = self.read_docs(rows)?;
        match claimants.len() {
            0 | 1 => Ok(claimants.pop()),
            _ => Err(DppError::SuccessionUnresolvable {
                id: id.to_string(),
                reason: "more than one record claims it as their predecessor".into(),
            }),
        }
    }

    /// Fetch by id without a status filter; equivalent to `find_by_id`.
    async fn find_by_id_any_status(&self, id: PassportId) -> Result<Option<Passport>, DppError> {
        let mut tx = self.dal.begin().await?;
        let row = sqlx::query("SELECT doc FROM odal.passport WHERE id = $1")
            .bind(Self::uuid_of(id))
            .fetch_optional(&mut *tx)
            .await
            .map_err(db_err)?;
        tx.commit().await.map_err(db_err)?;
        row.map(|r| self.read_doc(r.get::<serde_json::Value, _>("doc")))
            .transpose()
    }

    /// Replace the stored doc; errors if no row with the given id exists.
    async fn update(&self, passport: Passport) -> Result<Passport, DppError> {
        let mut tx = self.dal.begin().await?;
        self.update_in_tx(&mut tx, &passport).await?;
        tx.commit().await.map_err(db_err)?;
        Ok(passport)
    }

    /// Merge a partial JSON delta into the stored doc under a row-level lock.
    ///
    /// Concurrent callers serialise on `FOR UPDATE` — no last-write-wins
    /// clobbering. Null values in `delta` remove the corresponding key.
    async fn patch_fields(
        &self,
        id: PassportId,
        delta: serde_json::Value,
    ) -> Result<Passport, DppError> {
        let mut tx = self.dal.begin().await?;
        let passport = self.patch_in_tx(&mut tx, id, delta).await?;
        tx.commit().await.map_err(db_err)?;
        Ok(passport)
    }

    /// Convenience wrapper: load, set status and `updated_at`, then write.
    ///
    /// The passport is read under the row lock the write holds, in the same
    /// transaction, as the state-change log's status write reads it. A read
    /// before the lock is a reading of a row that may change while the write
    /// waits, and the write stores the passport's determination exactly: a
    /// status-only change would then remove one an edit had just stored.
    async fn update_status(
        &self,
        id: PassportId,
        status: PassportStatus,
    ) -> Result<Passport, DppError> {
        let mut tx = self.dal.begin().await?;
        let Some(mut passport) = self.current_for_update_in_tx(&mut tx, id).await? else {
            return Err(DppError::NotFound(id.to_string()));
        };
        passport.status = status;
        passport.updated_at = chrono::Utc::now();
        self.update_in_tx(&mut tx, &passport).await?;
        tx.commit().await.map_err(db_err)?;
        Ok(passport)
    }

    /// List passports with optional status filter, full-text ILIKE search, and
    /// exact `facilityId` match (facility is a grouping/filter dimension,
    /// never an isolation boundary).
    async fn list(
        &self,
        status: Option<PassportStatus>,
        q: Option<&str>,
        facility_id: Option<&str>,
        limit: u32,
        offset: u32,
    ) -> Result<Vec<Passport>, DppError> {
        let needle = q.map(str::trim).filter(|s| !s.is_empty());
        let mut tx = self.dal.begin().await?;
        let rows = sqlx::query(
            r#"SELECT doc FROM odal.passport
               WHERE ($1::text IS NULL OR status = $1)
                 AND ($2::text IS NULL
                      OR doc->>'productName'           ILIKE '%' || $2 || '%'
                      OR doc->>'batchId'               ILIKE '%' || $2 || '%'
                      OR doc->'manufacturer'->>'name'  ILIKE '%' || $2 || '%')
                 AND ($3::text IS NULL OR doc->'facility'->>'value' = $3)
               ORDER BY created_at DESC
               LIMIT $4 OFFSET $5"#,
        )
        .bind(status.map(|s| s.to_string()))
        .bind(needle)
        .bind(facility_id)
        .bind(i64::from(limit))
        .bind(i64::from(offset))
        .fetch_all(&mut *tx)
        .await
        .map_err(db_err)?;
        tx.commit().await.map_err(db_err)?;
        rows.into_iter()
            .map(|r| self.read_doc(r.get::<serde_json::Value, _>("doc")))
            .collect()
    }

    /// Count passports with optional status and `facilityId` filters (the
    /// latter giving per-facility counts without a new endpoint).
    async fn count(
        &self,
        status: Option<PassportStatus>,
        facility_id: Option<&str>,
    ) -> Result<u64, DppError> {
        let mut tx = self.dal.begin().await?;
        let total: i64 = sqlx::query_scalar(
            r#"SELECT COUNT(*) FROM odal.passport
               WHERE ($1::text IS NULL OR status = $1)
                 AND ($2::text IS NULL OR doc->'facility'->>'value' = $2)"#,
        )
        .bind(status.map(|s| s.to_string()))
        .bind(facility_id)
        .fetch_one(&mut *tx)
        .await
        .map_err(db_err)?;
        tx.commit().await.map_err(db_err)?;
        Ok(total.max(0) as u64)
    }
}

#[cfg(test)]
mod tests {
    /// Whitespace-insensitive, since Postgres compares parsed expressions and
    /// the migration is laid out for reading.
    fn squash(sql: &str) -> String {
        sql.split_whitespace().collect::<Vec<_>>().join(" ")
    }

    /// The expressions the queries use are the ones the indexes cover.
    ///
    /// Postgres uses an expression index only for a query that repeats the
    /// expression. A query that paraphrases it — reorders the `COALESCE`, adds
    /// a cast — still returns the right rows, through a sequential scan, and
    /// nothing reports the difference until the table is large.
    #[test]
    fn the_identifier_expression_is_the_one_the_index_covers() {
        let migration = squash(include_str!(
            "../../../../ops/pg/0042_passport_identifier_index.sql"
        ));
        for (name, expr) in [
            ("identifier", identifier_sql!()),
            ("carrier serial", carrier_serial_sql!()),
        ] {
            // The index wraps the expression in one more pair of parentheses,
            // which is how `CREATE INDEX` takes an expression.
            let indexed = format!("({})", squash(expr));
            assert!(
                migration.contains(&indexed),
                "the {name} expression the queries use is not the one 0042 indexes:\n{indexed}"
            );
        }
    }
}
