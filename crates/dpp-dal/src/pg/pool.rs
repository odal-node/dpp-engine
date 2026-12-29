//! Shared `PgDal` connection pool handle and migration runner.

use sqlx::postgres::{PgPool, PgPoolOptions};
use sqlx::{Postgres, Transaction};

use dpp_domain::DppError;

use super::db_err;

/// The migrations this build was compiled with.
static MIGRATIONS: sqlx::migrate::Migrator = sqlx::migrate!("../../ops/pg");

/// A migration as sqlx records it: its version, and the checksum of its file.
type Recorded = (i64, Vec<u8>);

/// Shared Postgres handle. Cloning is cheap (the pool is internally Arc'd).
#[derive(Clone)]
pub struct PgDal {
    pool: PgPool,
}

impl PgDal {
    /// Connect as the app role.
    ///
    /// Does NOT run schema migrations — migrations require DDL privileges that
    /// `odal_app` does not have. Call [`PgDal::migrate`] first (as a privileged
    /// role) or run them via ops tooling before starting the node.
    ///
    /// Single-tenant: there is one operator per node, so there is no
    /// operator-isolation boundary to enforce in-process — tenant isolation is
    /// an infrastructure concern (one node per operator). The DB carries no RLS.
    ///
    /// Refuses to connect as a superuser role: a superuser silently disables
    /// the meaning of the append-only audit trigger (it cannot bind the table
    /// owner), so a misconfigured `DATABASE_URL` pointing at a privileged role
    /// instead of `odal_app` would quietly drop that guarantee. This guard is
    /// specific to the app-role runtime connection — [`PgDal::migrate`]
    /// legitimately requires a privileged role and is unaffected.
    pub async fn connect(database_url: &str) -> Result<Self, DppError> {
        let pool = PgPoolOptions::new()
            .max_connections(10)
            .connect(database_url)
            .await
            .map_err(db_err)?;

        let is_superuser: bool =
            sqlx::query_scalar("SELECT rolsuper FROM pg_roles WHERE rolname = current_user")
                .fetch_one(&pool)
                .await
                .map_err(db_err)?;
        if is_superuser {
            return Err(DppError::Internal(
                "DATABASE_URL connects as a superuser role — refusing to boot. \
                 The app role must be a non-superuser (odal_app) so the \
                 append-only audit trigger's guarantee actually holds."
                    .to_owned(),
            ));
        }

        Ok(Self { pool })
    }

    /// Run embedded sqlx migrations via a **privileged** connection URL.
    ///
    /// Must be called before [`PgDal::connect`] on a fresh database — typically
    /// from a separate migration step that connects as the `postgres` superuser
    /// or the `odal_migrate` DDL role. The app role (`odal_app`) cannot run DDL.
    ///
    /// Idempotent: sqlx tracks applied migrations in `_sqlx_migrations` and
    /// skips any that are already applied. Returns the versions this call applied,
    /// so an empty list says the schema was current.
    /// Of several calls at once, one applies them and the others wait for it.
    pub async fn migrate(migration_url: &str) -> Result<Vec<i64>, DppError> {
        let pool = PgPoolOptions::new()
            .max_connections(2)
            .connect(migration_url)
            .await
            .map_err(db_err)?;

        // One caller at a time: sqlx lets go of its own lock before the grant below, and
        // PostgreSQL fails one of two grants on a table that run at once. The lock belongs
        // to its connection, so that one is held to the end and the other does the work.
        let mut lock = pool.acquire().await.map_err(db_err)?;
        sqlx::query("SELECT pg_advisory_lock(hashtext('dpp-node migrate'))")
            .execute(&mut *lock)
            .await
            .map_err(db_err)?;

        let before = applied_migrations(&pool).await?.unwrap_or_default();
        MIGRATIONS
            .run(&pool)
            .await
            .map_err(|e| DppError::Internal(format!("migration: {e}")))?;
        // sqlx's own table, so no file in `ops/pg` creates it or can grant on it.
        // The app role reads it in `check_schema`.
        sqlx::query("GRANT SELECT ON _sqlx_migrations TO odal_app")
            .execute(&pool)
            .await
            .map_err(db_err)?;
        let mut applied = applied_migrations(&pool).await?.unwrap_or_default();
        applied.retain(|migration| !before.contains(migration));

        lock.close().await.map_err(db_err)?;
        pool.close().await;
        Ok(applied.into_iter().map(|(version, _)| version).collect())
    }

    /// Refuse a database whose schema is not the one this build was compiled with.
    ///
    /// The app role cannot repair it, and a node that started anyway would fail
    /// later, at whichever query first met the difference.
    ///
    /// # Errors
    ///
    /// Returns `DppError::Internal`, saying what to do, if a migration of this build
    /// has not been applied, if one it does not know or with other content has been, and
    /// if the check itself cannot be made.
    pub async fn check_schema(&self) -> Result<(), DppError> {
        let expected: Vec<Recorded> = MIGRATIONS
            .iter()
            .map(|m| (m.version, m.checksum.to_vec()))
            .collect();
        let applied = applied_migrations(&self.pool).await?;
        compare_schema(&expected, applied.as_deref()).map_err(DppError::Internal)
    }

    /// Raw pool handle — for repo methods that acquire connections without
    /// wrapping them in an explicit transaction.
    pub fn pool(&self) -> &PgPool {
        &self.pool
    }

    /// Cheap liveness probe: runs `SELECT 1` to confirm the DB is reachable.
    ///
    /// # Errors
    /// Returns `DppError::Internal` if the query fails.
    pub async fn ping(&self) -> Result<(), DppError> {
        sqlx::query("SELECT 1")
            .execute(&self.pool)
            .await
            .map(|_| ())
            .map_err(db_err)
    }

    /// Begin a plain transaction. Used by the read-merge-write and multi-step
    /// write paths that need atomicity (no operator context — single-tenant).
    pub async fn begin(&self) -> Result<Transaction<'static, Postgres>, DppError> {
        self.pool.begin().await.map_err(db_err)
    }
}

/// The migrations sqlx has recorded as applied, or `None` when this role has no
/// record it can read: nothing has been migrated, or only by a build that did not
/// grant the app role the right to read it.
async fn applied_migrations(pool: &PgPool) -> Result<Option<Vec<Recorded>>, DppError> {
    let readable: Option<bool> =
        sqlx::query_scalar("SELECT has_table_privilege(to_regclass('_sqlx_migrations'), 'SELECT')")
            .fetch_one(pool)
            .await
            .map_err(db_err)?;
    if readable != Some(true) {
        return Ok(None);
    }
    sqlx::query_as("SELECT version, checksum FROM _sqlx_migrations WHERE success ORDER BY version")
        .fetch_all(pool)
        .await
        .map(Some)
        .map_err(db_err)
}

/// Whether `applied` is exactly `expected`, or what is wrong and what to do.
fn compare_schema(expected: &[Recorded], applied: Option<&[Recorded]>) -> Result<(), String> {
    const REMEDY: &str = "run `dpp-node migrate` of this release, with DATABASE_MIGRATE_URL set \
                          to a role that may change the schema, and start the node again";
    let Some(applied) = applied else {
        return Err(format!(
            "this release has not migrated the database: {REMEDY}"
        ));
    };
    let has = |list: &[Recorded], version: i64| list.iter().any(|(v, _)| *v == version);
    if let Some((unknown, _)) = applied.iter().find(|(v, _)| !has(expected, *v)) {
        return Err(format!(
            "the database was migrated by a newer release, with migration {unknown}, which this \
             one does not have: run that release, or restore the backup taken before the upgrade"
        ));
    }
    if let Some((missing, _)) = expected.iter().find(|(v, _)| !has(applied, *v)) {
        return Err(format!(
            "the database schema is older than this release, from migration {missing} on: {REMEDY}"
        ));
    }
    if let Some((changed, _)) = applied.iter().find(|m| !expected.contains(m)) {
        return Err(format!(
            "migration {changed} was applied to the database from another version of its file \
             than this release has: run the build that applied it, or restore a backup"
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The record of these versions, each with the checksum its file would have.
    fn recorded(versions: &[i64]) -> Vec<Recorded> {
        versions
            .iter()
            .map(|v| (*v, v.to_be_bytes().to_vec()))
            .collect()
    }

    /// Fails on a build that is older than the newest file; `build.rs` prevents that.
    #[test]
    fn every_migration_file_is_compiled_in() {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../ops/pg");
        let mut files: Vec<i64> = std::fs::read_dir(dir)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .filter(|name| name.ends_with(".sql"))
            .map(|name| name.split('_').next().unwrap().parse().unwrap())
            .collect();
        files.sort_unstable();
        let compiled: Vec<i64> = MIGRATIONS.iter().map(|m| m.version).collect();
        assert_eq!(compiled, files);
    }

    #[test]
    fn a_database_with_exactly_this_builds_migrations_is_accepted() {
        let built = recorded(&[1, 2]);
        assert_eq!(compare_schema(&built, Some(&built)), Ok(()));
    }

    /// Each refusal names its own way out: migrating does not help a database that
    /// is ahead, and restoring a backup does not help one that is behind.
    #[test]
    fn a_database_behind_or_ahead_is_refused_with_what_to_do() {
        let built = recorded(&[1, 2]);
        for behind in [None, Some(recorded(&[])), Some(recorded(&[1]))] {
            let refusal = compare_schema(&built, behind.as_deref()).unwrap_err();
            assert!(refusal.contains("`dpp-node migrate`"), "{refusal}");
        }
        let refusal = compare_schema(&built, Some(&recorded(&[1, 2, 3]))).unwrap_err();
        assert!(refusal.contains("migration 3"), "{refusal}");
        assert!(refusal.contains("newer release"), "{refusal}");
    }

    /// The same versions do not make the same schema: a build from a branch can have
    /// another file under a number a release uses too.
    #[test]
    fn a_migration_applied_from_another_file_is_refused() {
        let built = recorded(&[1, 2]);
        let mut applied = built.clone();
        applied[1].1 = b"another file".to_vec();
        let refusal = compare_schema(&built, Some(&applied)).unwrap_err();
        assert!(refusal.contains("migration 2 "), "{refusal}");
        assert!(refusal.contains("another version of its file"), "{refusal}");
    }
}
