# `ops/pg`: the migration set

Append-only, FK-ordered, never renumbered, and **never edited once it exists on
`main`**.

## Why "never edited" is a separate rule from "never renumbered"

`PgDal::migrate` runs `sqlx::migrate!`, which stores a **checksum** of each
migration file in `_sqlx_migrations`. Editing an applied file (one character of
one comment is enough) makes the recorded checksum disagree, and sqlx aborts.
On a node that has already applied it, the effect is that the node **refuses to
boot**.

"Append-only, never renumbered" is a rule a repo-wide comment sweep can obey
while breaking the checksum, and that is exactly what happened to
`0015_audit_hash_chain.sql`: a formatting commit stripped an internal tag from a
header line. It is the only migration in the set with two commits.

`PgDal::migrate` also lets `odal_app` read `_sqlx_migrations`, which is how a node that
cannot migrate knows that it has to refuse. That grant is made there and not in a
migration, because the table is the one sqlx makes and not one of this set.

`just reset-db` exists as the development workaround. There is no production
equivalent: the remedy on a live node is a manual `_sqlx_migrations` update.

`just migrations-check` fails the gate on any change to a file that already
exists on the base branch. To change what a migration did, add a new numbered
one.

## The DELETE set

The app role `odal_app` cannot run DDL, and may `DELETE` only from these tables:

```
odal.import_job       (granted 0010) — expired-job cleanup, every 6 hours
odal.scan_telemetry   (granted 0025) — rolling retention horizon
odal.qr_render        (granted 0025) — rolling retention horizon
odal.idempotency_key  (granted 0036) — retry window expiry, hourly
odal.evidence_file_content (granted 0058) — evidence bytes after their keep-until has passed
```

Two more were granted and correctly **revoked** when the retire-not-delete policy
landed: `odal.facility` (0012 → revoked 0013) and `odal.operator_identifier`
(0012 → revoked 0014).

The counters and queues above are ephemeral. `evidence_file_content` is the one
evidence exception: it holds only the bytes, and those may be deleted once the
law no longer requires them. The file's hash in `evidence_file`, every citation,
its delivery figure and the append-only erasure record stay. **No passport,
audit, seal or registry-identity data has a DELETE grant.**

`idempotency_key` is a queue by that test, and it is worth saying why rather
than leaving it to be inferred. A row records that one client request was
answered, so that resending it replays the answer instead of creating a second
resource. It is evidence of nothing once the client's retry budget is spent;
the *outcome* it protects is already in `passport_audit`, which has no DELETE
grant and never will. Keeping the key rows instead would be an unbounded store
of request bodies and response bodies, which is a slow leak and a larger
disclosure surface, not a stronger record.

This list lives here, not in a migration, precisely because of the rule above:
it has to be editable when a grant changes, and a migration is not. `CLAUDE.md`
and `.env.example` point here rather than restating a count. Both of them said
"one sanctioned exception" long after there were three, which is how the claim
was found to have drifted.

`just grants-check` fails the gate when this list and the actual grants in
`ops/pg/*.sql` disagree.

## Grants and new tables

`0010`'s `GRANT … ON ALL TABLES` is a one-time snapshot: it covers the tables
that existed when it ran and nothing after. **Every migration that creates a
table must ship its own grant.** Every one since `0010` does (checked
table by table), but this holds by discipline rather than by construction, since
there is no `ALTER DEFAULT PRIVILEGES`. `dal/tests/pg_integration.rs` carries a
parity test asserting `odal_app` can read every table, which is the mechanical
half of the same rule.
