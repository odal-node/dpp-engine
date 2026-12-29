# Database architecture

PostgreSQL is the only supported datastore. The move from the earlier backend was
completed on 2026-06-11.

---

## PostgreSQL

**Schema:** the migrations in `ops/pg/`, starting at `0001_extensions_roles_schemas.sql`.
They are FK-ordered and append-only: a new migration is added, an applied one is never
edited or renumbered. See [`ops/pg/README.md`](../../ops/pg/README.md) for the current
range. They are applied by `PgDal::migrate(url)` at boot with a privileged role, or applied
beforehand by ops tooling.

**Connection:** `PgDal::connect(database_url)` connects as the least-privilege app role
`odal_app`. It cannot run DDL, and may `DELETE` only from the counter and queue tables
listed under "The DELETE set" in `ops/pg/README.md`, which `just grants-check` holds to the
actual grants. The node refuses to start if `DATABASE_URL` connects as a superuser,
because a superuser owns the audit table and the append-only trigger could not bind it.

The node is **single-tenant**, with **no row-level security**: one operator per node, so
there is no in-process isolation boundary to enforce.

**Repositories:** one per concern in `crates/dpp-dal/src/pg/`, for example
`PgPassportRepo`, `PgAuditRepo`, `PgApiKeyRepo` and `PgOperatorConfigRepo`, plus the outbox
repositories (registry sync, registry transfer, seal, snapshot), evidence, webhooks,
idempotency keys, scan telemetry, trusted lists, unsold-goods discard records and their evidence, personal-data records and the documents attached to `derivedFrom` edges.

**Job store:** `PgJobStore` in `crates/dpp-node/src/infra/pg_job_store.rs`.

**Environment variables:**

```bash
DATABASE_URL=postgres://odal_app:<pass>@host:5432/odal            # least-privilege app role
DATABASE_MIGRATE_URL=postgres://postgres:<pass>@host:5432/odal    # migration role (optional)
```

`dpp-node migrate` applies the migrations with `DATABASE_MIGRATE_URL` and exits. The
Compose file runs it before the node and gives the node only `DATABASE_URL`. A node that
is given `DATABASE_MIGRATE_URL` as well migrates at start-up, which is for development.

The node starts only on the schema it was built with. It reads which migrations are
applied from the table sqlx keeps, `_sqlx_migrations`, and refuses a database that is
behind or ahead, or was migrated from other files than its own, saying what to do. So a
database it did not migrate through one of these two ways is refused too.

### A database migrated by hand

A database whose `ops/pg` files were run by hand has no record. `dpp-node migrate` then
starts from the first file and fails on a table that exists. Give the database the
record first, once. This checks nothing, so do it only when every file up to the last
one you ran was run whole and unchanged.

1. Back up the database, and stop the node.
2. Create an empty database, and migrate it with this release:

   ```bash
   createdb -h host -U postgres odal_record
   DATABASE_MIGRATE_URL=postgres://postgres:<pass>@host:5432/odal_record dpp-node migrate
   ```

3. Copy its record, then take out the migrations you had not run. `53` stands for the
   number of the last file you ran:

   ```bash
   pg_dump --clean --if-exists --table=_sqlx_migrations -h host -U postgres odal_record \
     | psql -h host -U postgres -v ON_ERROR_STOP=1 -1 odal
   psql -h host -U postgres -c 'DELETE FROM _sqlx_migrations WHERE version > 53' odal
   dropdb -h host -U postgres odal_record
   ```

4. Run `dpp-node migrate` on the database itself. It applies the rest.
