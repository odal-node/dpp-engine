//! One throwaway-Postgres harness, shared by every integration suite that needs
//! a database.
//!
//! # Why it is shared at all
//!
//! Rust cannot share `#[cfg(test)]` code across crate boundaries, so a
//! `mod helpers` in one suite is invisible to the next. That is why `start_pg`
//! was copied into eight files instead of being written once — and by the time
//! it was extracted, those eight copies had already drifted into **six**
//! distinct implementations of the same fifteen lines.
//!
//! The cost was never aesthetic. Each copy carried its own hardcoded readiness
//! sleep, so getting the bootstrap sequence right was eight independent
//! problems; and a change to it — a new role grant, a different image pin —
//! meant eight edits or seven silent divergences.
//!
//! # Why it lives in `dpp-dal` and not its own crate
//!
//! Every consumer already depends on `dpp-dal`: this crate's own suites, and
//! `dpp-node`'s five. A crate holding one function for callers who could
//! already see it earns nothing, and the workspace takes no crate fission
//! before 1.0.
//!
//! Gated behind `test-harness`, off by default. `dpp-dal` is `publish = false`,
//! so this ships nowhere regardless; the feature keeps `testcontainers` and a
//! container-spawning API out of every ordinary build of the DAL. Nothing
//! outside a `[dev-dependencies]` entry may enable it.

use crate::pg::{PgDal, sqlx};
use testcontainers::{
    ContainerAsync, GenericImage, ImageExt,
    core::{Mount, WaitFor, ports::ContainerPort},
    runners::AsyncRunner,
};

/// A temporary directory and a passphrase derived from its random name.
///
/// Use this for test keystores so every fixture gets a distinct passphrase
/// without spelling one in source. Keep the directory alive alongside the store.
pub fn temp_keystore_passphrase() -> (tempfile::TempDir, String) {
    let dir = tempfile::Builder::new()
        .rand_bytes(24)
        .tempdir()
        .expect("temp dir");
    let passphrase = dir
        .path()
        .file_name()
        .expect("a named directory")
        .to_string_lossy()
        .into_owned();
    (dir, passphrase)
}

/// The image every suite tests against. One constant, so a pin bump is one edit.
const POSTGRES_IMAGE: (&str, &str) = ("postgres", "17");

/// How long to wait after the container reports ready before connecting.
///
/// Postgres restarts once during first-time init, so the readiness line on
/// stderr appears *before* the server is actually reachable. Connecting into
/// that window fails, which is why every copy of this harness carried a sleep.
const POST_INIT_SETTLE: std::time::Duration = std::time::Duration::from_millis(1500);

/// Point this at a running Postgres and [`start_pg`] will clone a database on
/// it instead of starting a container.
///
/// # Why this exists
///
/// [`start_pg`] started a fresh `postgres:17` per call, and it is called from
/// 61 places. Measured across the workspace, **171 tests consumed 86% of all
/// test time** at 12–16s apiece — almost all of it container boot, the settle
/// above, and re-running every migration.
///
/// The obvious fix — start one container and share it in a `OnceLock` — does
/// not work: **nextest runs each test in its own process**, confirmed by two
/// tests in one binary reporting two PIDs. So the server has to outlive the
/// test process and be found through the environment.
///
/// Set it to a superuser URL on a database that already exists (`.../postgres`
/// is fine). The harness does the rest, idempotently and safely across
/// concurrent test processes.
///
/// Unset, everything behaves exactly as before — a bare `cargo nextest run`
/// still works, just slowly.
const SHARED_ADMIN_URL_ENV: &str = "ODAL_TEST_PG_ADMIN_URL";

/// The migrated database every per-test database is cloned from.
const TEMPLATE_DB: &str = "odal_test_template";

/// Advisory-lock key serialising template creation across test processes.
///
/// Arbitrary but fixed. Postgres advisory locks are per-cluster, which is
/// exactly the scope needed: many processes, one server, one template.
const TEMPLATE_LOCK_KEY: i64 = 0x0DA1_7E57_0DA1_7E57_u64 as i64;

/// A running Postgres with the app role provisioned and no migrations applied.
///
/// The building block. Suites that want the ordinary arrangement should call
/// [`start_pg`]; this exists for the ones that need to control which migrations
/// run, such as a test of a migration itself.
pub struct RawPg {
    /// Superuser connection URL — DDL, raw trigger assertions, migrations.
    pub admin_url: String,
    /// Application-role URL. `odal_app` has no DDL and a narrow DELETE set, so
    /// a test connecting as this role exercises the privileges production has.
    pub app_url: String,
    /// Held so the container outlives the test; dropping it stops the container.
    pub container: ContainerAsync<GenericImage>,
}

/// A running Postgres with every migration applied and a connected [`PgDal`].
pub struct TestPg {
    /// Connected as `odal_app`, the role production uses.
    pub dal: PgDal,
    /// Superuser URL, kept for assertions that need to bypass the app role —
    /// checking that a trigger fired, or that an append-only table refuses.
    pub admin_url: String,
    /// Application-role URL, for a suite that opens its own pool.
    pub app_url: String,
    /// The container this test owns, when it started one.
    ///
    /// `None` on the shared-server path: that server outlives the process, so
    /// there is nothing here to keep alive. Held only so dropping `TestPg`
    /// stops a container the test did start.
    _container: Option<ContainerAsync<GenericImage>>,
}

/// Start Postgres and provision the `odal_app` role. No migrations.
///
/// The role is created exactly as `ops/bootstrap/pg-init.sh` does, so a suite
/// meets the same privilege boundary a deployed node does.
pub async fn start_pg_raw() -> RawPg {
    start_raw(None).await
}

/// Where [`start_pg_raw_mounting`] puts its folder inside the container.
pub const MOUNTED_FOLDER: &str = "/mounted";

/// As [`start_pg_raw`], with `folder` of this machine at [`MOUNTED_FOLDER`], for
/// a test that hands a file from one server to another.
pub async fn start_pg_raw_mounting(folder: &std::path::Path) -> RawPg {
    let folder = folder.to_str().expect("a UTF-8 path");
    start_raw(Some(Mount::bind_mount(folder, MOUNTED_FOLDER))).await
}

async fn start_raw(mount: Option<Mount>) -> RawPg {
    let image = GenericImage::new(POSTGRES_IMAGE.0, POSTGRES_IMAGE.1)
        .with_exposed_port(ContainerPort::Tcp(5432))
        .with_wait_for(WaitFor::message_on_stderr(
            "database system is ready to accept connections",
        ))
        // The official Postgres image's own required env vars for a throwaway
        // container — NOT the app's DATABASE_POSTGRES_PASS / DATABASE_APP_PASS
        // scheme, which these deliberately do not mirror.
        .with_env_var("POSTGRES_USER", "postgres")
        .with_env_var("POSTGRES_PASSWORD", "test")
        .with_env_var("POSTGRES_DB", "odal");
    let image = match mount {
        Some(mount) => image.with_mount(mount),
        None => image,
    };

    let container = image.start().await.expect("start postgres container");
    let port = container
        .get_host_port_ipv4(5432)
        .await
        .expect("mapped port");
    let admin_url = format!("postgres://postgres:test@127.0.0.1:{port}/odal");
    let app_url = format!("postgres://odal_app:test@127.0.0.1:{port}/odal");

    tokio::time::sleep(POST_INIT_SETTLE).await;

    let admin = sqlx::postgres::PgPoolOptions::new()
        .max_connections(1)
        .connect(&admin_url)
        .await
        .expect("admin connect");
    sqlx::query("CREATE ROLE odal_app LOGIN PASSWORD 'test'")
        .execute(&admin)
        .await
        .expect("create app role");
    admin.close().await;

    RawPg {
        admin_url,
        app_url,
        container,
    }
}

/// Start Postgres, apply every migration, and connect as `odal_app`.
///
/// Migrations need DDL, so they run through the admin URL; the returned
/// [`PgDal`] then connects as the app role without re-running them, which
/// mirrors the ops workflow.
pub async fn start_pg() -> TestPg {
    if let Ok(admin_url) = std::env::var(SHARED_ADMIN_URL_ENV)
        && !admin_url.trim().is_empty()
    {
        return clone_from_template(admin_url.trim()).await;
    }

    let raw = start_pg_raw().await;

    PgDal::migrate(&raw.admin_url)
        .await
        .expect("apply migrations via admin");

    let dal = PgDal::connect(&raw.app_url).await.expect("app connect");

    TestPg {
        dal,
        admin_url: raw.admin_url,
        app_url: raw.app_url,
        _container: Some(raw.container),
    }
}

/// A database on `pg`'s server that no migration has been applied to.
pub struct EmptyDb {
    /// Superuser connection URL, for the migrations.
    pub admin_url: String,
    /// Application-role URL.
    pub app_url: String,
}

/// Create an empty database beside `pg`'s own.
///
/// For a test of the migration step itself. On the shared server it costs a fraction
/// of a second, where [`start_pg_raw`] boots a container. It lives as long as `pg`.
pub async fn empty_database(pg: &TestPg) -> EmptyDb {
    let db = format!("odal_empty_{}", uuid::Uuid::now_v7().simple());
    let admin = connect_admin(&pg.admin_url).await;
    // As in `clone_from_template`: an identifier cannot be bound, and this one is ours.
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(r#"CREATE DATABASE "{db}""#)))
        .execute(&admin)
        .await
        .unwrap_or_else(|e| panic!("create {db}: {e}"));
    admin.close().await;

    let admin_url = with_database(&pg.admin_url, &db);
    let app_url = app_url_for(&admin_url);
    EmptyDb { admin_url, app_url }
}

/// Sessions on `pg`'s database waiting for a lock.
///
/// For a race test that holds a row and has to know the request it started is
/// queued behind it before letting go, rather than hoping a sleep was long
/// enough.
///
/// # Panics
///
/// If `pg_stat_activity` cannot be read.
pub async fn sessions_waiting_for_a_lock(pg: &TestPg) -> i64 {
    sqlx::query_scalar(
        "SELECT count(*) FROM pg_stat_activity
         WHERE datname = current_database() AND wait_event_type = 'Lock'",
    )
    .fetch_one(pg.dal.pool())
    .await
    .expect("read pg_stat_activity")
}

/// The SQLSTATE a database error carries, so a test can tell which line refused.
///
/// `None` when the error is not a database error, such as a failed connection.
pub fn sqlstate(error: &sqlx::Error) -> Option<String> {
    error
        .as_database_error()
        .and_then(|e| e.code())
        .map(|c| c.into_owned())
}

/// `url` as what stands before its query, and the query without the settings in
/// `replaced`, which would override what the caller puts in their place.
///
/// Everything else is kept as it is written: the certificate checks above all, which
/// sqlx takes in several spellings (`sslmode` and `ssl-mode`, `sslrootcert`,
/// `ssl-root-cert` and `ssl-ca`). Naming the ones to keep missed some, and the derived
/// connection was then made without them. Not written back by sqlx either: it turns the
/// path of a certificate into `file: <path>`, which it does not read as a path again.
///
/// A key is compared as sqlx reads it: `db%6Eame` is `dbname`.
fn split_query<'a>(url: &'a str, replaced: &[&str]) -> (&'a str, String) {
    let (base, query) = url.split_once('?').unwrap_or((url, ""));
    let kept: Vec<&str> = query
        .split('&')
        .filter(|pair| {
            url::form_urlencoded::parse(pair.as_bytes())
                .next()
                .is_some_and(|(key, _)| !key.is_empty() && !replaced.contains(&&*key))
        })
        .collect();
    if kept.is_empty() {
        (base, String::new())
    } else {
        (base, format!("?{}", kept.join("&")))
    }
}

/// The same connection as `url`, to another database.
fn with_database(url: &str, database: &str) -> String {
    let (base, query) = split_query(url, &["dbname"]);
    let server = base.trim_end_matches('/');
    // The path, when there is one: the slashes of `postgres://` are not it.
    let server = match server.rfind('/') {
        Some(i) if !server[..i].ends_with('/') => &server[..i],
        _ => server,
    };
    format!("{server}/{database}{query}")
}

/// Give this test its own database, cloned from the migrated template.
///
/// `CREATE DATABASE ... TEMPLATE` copies the template inside Postgres — measured
/// at roughly 190ms here, against 12–16s to boot a container and migrate it.
/// Since Postgres 15 the copy is WAL-logged block by block, so many clones write
/// a great deal of WAL; CI turns durability off on its throwaway server
/// (`scripts/tune-test-postgres.sh`) so that writing costs no fsyncs.
async fn clone_from_template(admin_url: &str) -> TestPg {
    ensure_template(admin_url).await;

    // Short and unique. Postgres caps identifiers at 63 bytes, and a full UUID
    // with its hyphens would need quoting everywhere it appears in a log.
    let suffix = uuid::Uuid::now_v7().simple().to_string();
    let db = format!("odal_test_{}", &suffix[..16]);

    let admin = connect_admin(admin_url).await;
    // Identifiers cannot be bound as parameters, and this name is built from a
    // UUID above rather than from anything a caller supplies.
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        r#"CREATE DATABASE "{db}" TEMPLATE "{TEMPLATE_DB}""#
    )))
    .execute(&admin)
    .await
    .unwrap_or_else(|e| panic!("clone {TEMPLATE_DB} into {db}: {e}"));
    admin.close().await;

    let test_admin_url = with_database(admin_url, &db);
    let app_url = app_url_for(&test_admin_url);
    let dal = PgDal::connect(&app_url).await.expect("app connect");

    TestPg {
        dal,
        admin_url: test_admin_url,
        app_url,
        _container: None,
    }
}

/// The app-role URL for a database, derived from its superuser URL.
///
/// The role and password are the harness's own fixed pair, matching what
/// [`start_pg_raw`] provisions — not anything read from the environment.
fn app_url_for(admin_url: &str) -> String {
    let (base, query) = split_query(admin_url, &["user", "password"]);
    let after_scheme = base.split_once("://").map_or(base, |(_, rest)| rest);
    let host_and_db = after_scheme
        .rsplit_once('@')
        .map_or(after_scheme, |(_, rest)| rest);
    format!("postgres://odal_app:test@{host_and_db}{query}")
}

/// Create the `odal_app` role and the migrated template, once per server.
///
/// Guarded by a Postgres advisory lock rather than a process-local `Once`,
/// because the racing parties are separate processes: nextest runs every test
/// in its own. The first to take the lock builds the template and the rest wait
/// and then find it already there.
async fn ensure_template(admin_url: &str) {
    let admin = connect_admin(admin_url).await;

    acquire_template_lock(&admin).await;

    // The critical section returns its failure rather than panicking inside it.
    //
    // This is the whole point of the split. `pg_advisory_lock` is a *session*
    // lock, so a panic between the lock and the unlock skips both the unlock and
    // `admin.close()`, and the lock then rides on the connection's eventual
    // teardown while every other test process queues behind it. With 361
    // processes on one server that is not a slow test, it is a stuck one — and
    // the slowest thing under the lock is `PgDal::migrate`, so the window is
    // widest exactly where a failure is most likely.
    //
    // Observed as `TERMINATING [>120.000s]` on a different vault test each run:
    // 360 tests passing and one making no progress at all until nextest's
    // `terminate-after` killed it.
    let built = build_template_if_missing(&admin, admin_url).await;

    // Released on both paths, before anything can unwind.
    let released = sqlx::query("SELECT pg_advisory_unlock($1)")
        .bind(TEMPLATE_LOCK_KEY)
        .execute(&admin)
        .await;
    admin.close().await;

    if let Err(e) = built {
        panic!("build template database: {e}");
    }
    released.expect("release template lock");
}

/// Take the template lock, waiting a bounded time rather than forever.
///
/// `pg_advisory_lock` blocks with **no timeout**, so a holder that dies without
/// releasing turns every waiter into a hang that only the test runner's kill
/// resolves — which reports as a slow test and sends the reader after a
/// stopwatch instead of a stuck lock. `pg_try_advisory_lock` returns immediately
/// and lets the wait be bounded here, so the failure says what it is.
///
/// The budget is generous on purpose: building the template runs the whole
/// migration set, and on a cold CI runner that is far from instant. It is a
/// deadlock detector, not a performance bound.
async fn acquire_template_lock(admin: &sqlx::PgPool) {
    const LOCK_WAIT: std::time::Duration = std::time::Duration::from_secs(90);
    const POLL: std::time::Duration = std::time::Duration::from_millis(100);

    let deadline = std::time::Instant::now() + LOCK_WAIT;
    loop {
        let taken: bool = sqlx::query_scalar("SELECT pg_try_advisory_lock($1)")
            .bind(TEMPLATE_LOCK_KEY)
            .fetch_one(admin)
            .await
            .expect("try template lock");
        if taken {
            return;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "waited {}s for the template lock ({TEMPLATE_LOCK_KEY}) and never got it. \
             Another test process holds it and has not released it — most likely it \
             panicked while building the template. Check for an earlier failure in this \
             run; the server keeps a session lock until that connection is gone.",
            LOCK_WAIT.as_secs()
        );
        tokio::time::sleep(POLL).await;
    }
}

/// Build the role and migrated template if they are not already there.
///
/// Split out so [`ensure_template`] can release the lock on the failure path;
/// see the comment at its call site.
async fn build_template_if_missing(
    admin: &sqlx::PgPool,
    admin_url: &str,
) -> Result<(), sqlx::Error> {
    let exists: Option<i32> = sqlx::query_scalar("SELECT 1 FROM pg_database WHERE datname = $1")
        .bind(TEMPLATE_DB)
        .fetch_optional(admin)
        .await?;

    if exists.is_none() {
        // Provisioned exactly as `ops/bootstrap/pg-init.sh` does, so a suite
        // meets the same privilege boundary a deployed node does. Ignore the
        // duplicate error: the role is cluster-wide and may predate us.
        let _ = sqlx::query("CREATE ROLE odal_app LOGIN PASSWORD 'test'")
            .execute(admin)
            .await;

        sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
            r#"CREATE DATABASE "{TEMPLATE_DB}""#
        )))
        .execute(admin)
        .await?;

        // Migrate through its own pool, then close it. `CREATE DATABASE ...
        // TEMPLATE` refuses while anything is connected to the template, so
        // leaving this pool open would break every clone that follows.
        let template_url = with_database(admin_url, TEMPLATE_DB);
        PgDal::migrate(&template_url)
            .await
            .map_err(|e| sqlx::Error::Protocol(format!("migrate template database: {e}")))?;
    }
    Ok(())
}

async fn connect_admin(url: &str) -> sqlx::PgPool {
    sqlx::postgres::PgPoolOptions::new()
        .max_connections(1)
        .connect(url)
        .await
        .unwrap_or_else(|e| panic!("admin connect to {url}: {e}"))
}

/// Start Postgres and apply migrations in order, stopping **before** the first
/// whose filename begins with `stop_before`.
///
/// For testing a migration itself: bring the schema to the state that existed
/// just before it, then apply it and assert what it did.
///
/// # Panics
///
/// If `stop_before` matches no migration. A test pinned to a prefix that no
/// longer exists would otherwise apply every migration and silently assert
/// nothing — the failure mode this whole crate exists to reduce.
pub async fn start_pg_before(stop_before: &str) -> RawPg {
    let raw = start_pg_raw().await;

    let admin = sqlx::postgres::PgPoolOptions::new()
        .max_connections(1)
        .connect(&raw.admin_url)
        .await
        .expect("admin connect");

    let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/../../ops/pg");
    let mut files: Vec<_> = std::fs::read_dir(dir)
        .expect("read ops/pg")
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.extension().is_some_and(|x| x == "sql"))
        .collect();
    files.sort();

    let mut stopped = false;
    for path in files {
        let name = path.file_name().unwrap_or_default().to_string_lossy();
        if name.starts_with(stop_before) {
            stopped = true;
            break;
        }
        let sql = std::fs::read_to_string(&path).expect("read migration");
        // Repo-controlled migration text from ops/pg, never caller input.
        sqlx::raw_sql(sqlx::AssertSqlSafe(sql))
            .execute(&admin)
            .await
            .unwrap_or_else(|e| panic!("apply {name}: {e}"));
    }
    admin.close().await;

    assert!(
        stopped,
        "no migration in ops/pg starts with '{stop_before}', so every migration was \
         applied and the test would assert against the wrong schema"
    );

    raw
}

#[cfg(test)]
mod with_database_tests {
    use sqlx::postgres::{PgConnectOptions, PgSslMode};

    use super::{app_url_for, with_database};

    /// What sqlx connects with, given `url`.
    fn read(url: &str) -> PgConnectOptions {
        url.parse().expect("a URL sqlx connects with")
    }

    /// Everything sqlx read, the certificates and the server included.
    fn all(options: &PgConnectOptions) -> String {
        format!("{options:?}")
    }

    /// 🚨 The database is the only thing that changes, and then the role, by what sqlx
    /// reads from the URL and not by its text. A certificate check that is lost here
    /// sends the password to a server nobody verified.
    #[test]
    fn only_the_database_and_then_the_role_change() {
        let certificates = [
            "sslmode=verify-full&sslrootcert=/ca.pem&sslcert=/c.pem&sslkey=/k.pem",
            "ssl-mode=verify-full&ssl-root-cert=/ca.pem&ssl-cert=/c.pem&ssl-key=/k.pem",
            "ssl-mode=verify-full&ssl-ca=/ca.pem&sslcert=/c.pem&sslkey=/k.pem",
            // A key may itself be percent-encoded.
            "ssl%6Dode=verify-full&sslroot%63ert=/ca.pem&sslcert=/c.pem&sslkey=/k.pem",
        ]
        .map(|query| format!("postgres://u:p@h:5432/admin?{query}"));
        for url in &certificates {
            assert_eq!(all(&read(url)), all(&read(&certificates[0])), "{url}");
            assert!(matches!(read(url).get_ssl_mode(), PgSslMode::VerifyFull));
        }

        let elsewhere = [
            "postgres://u:p%40ss@h:6543/admin",
            "postgres://u:p%40ss@h:6543/admin/",
            "postgres://u:p%40ss@h:6543",
            "postgres://u:p%40ss@h:6543/?",
            "postgres://u:p@h:6543/admin?dbname=other&sslmode=require",
            // The query overrides the server and the role the URL begins with.
            "postgres://x:y@elsewhere:1/admin?host=h&port=6543&user=u&password=p",
            // Those keys may be percent-encoded as well, and any of them twice.
            "postgres://u:p@h:6543/admin?db%6Eame=other&sslmode=require&dbname=third",
            "postgres://x:y@h:6543/admin?us%65r=u&pass%77ord=p&%70assword=q",
        ]
        .map(str::to_owned);

        for admin in certificates.iter().chain(&elsewhere) {
            let derived = with_database(admin, "odal_test_x");
            let expected = read(admin).database("odal_test_x");
            assert_eq!(all(&read(&derived)), all(&expected), "{admin}");

            let app = app_url_for(&derived);
            let expected = expected.username("odal_app").password("test");
            assert_eq!(all(&read(&app)), all(&expected), "{admin}");
        }
    }
}
