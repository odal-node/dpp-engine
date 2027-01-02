# Data model

How the node stores its data in PostgreSQL. The SQL files in
[`ops/pg/`](../../ops/pg/) are the definition: this page explains the layout and the
invariants, and indexes which migration creates what. For column lists, read the
migration.

## Storage model

- **Two schemas.** `odal` holds every engine table. `identity` holds the node's
  `did:web` document and key metadata.
- **Documents plus query columns.** Each record's full `serde` JSON lives in a
  `doc JSONB` column with camelCase keys, exactly as the API returns it. Fields that
  queries, constraints or indexes need (id, product group, status, version chain,
  timestamps) are also real snake_case columns.
- **The component graph is in the document.** A passport's components are
  `componentRefs` inside `doc`, walked by `dpp-vault`'s `verify_tree`. There are no
  component, material or supplier tables.
- **Single tenant.** One operator per node, so there is no row-level security.
  `operator_id` columns, where they exist, record the node's constant identity for
  provenance.
- **Least-privilege application role.** The node connects as `odal_app`, which cannot
  run DDL and can `DELETE` only from the tables in
  [the DELETE set](../../ops/pg/README.md#the-delete-set): counters and queues, and the
  bytes of evidence documents behind a discard. Never passport, audit, evidence dossier,
  seal or registry-identity data.

## Invariants enforced by the database

| Invariant | Mechanism | Migration |
|---|---|---|
| A published passport's content cannot change | Retention trigger on `passport`: once `retention_locked` is set, an update may only touch an allow-list of keys (status, signatures, carrier URLs, lint result, seal) | `0004`, extended by `0011`, `0018`, `0027`, `0028` |
| Audit trails and version history are append-only | Triggers refusing `UPDATE` and `DELETE` on `passport_audit`, `registry_identity_audit` and `passport_version` | `0005`, `0013`, `0040` |
| Published unsold-goods disclosure versions cannot change or be removed | Append-only trigger on `unsold_goods_disclosure` | `0056` |
| The bytes of an evidence document never change, and leave only with a record of their erasure | Trigger on `evidence_file_content` | `0058` |
| The audit trail is tamper-evident | Each entry stores a SHA-256 hash over its canonical (JCS) content and the previous entry's hash | `0015` |
| Facilities and operator identifiers are retired, never deleted | `retired_at` column, partial unique index on live rows, `DELETE` revoked | `0013`, `0014` |
| Every past version of a live passport is kept | `passport_version` rows written on every change, readable with `GET /vault/api/v1/dpp/{id}/versions?asOf=` | `0040` |

## Tables

| Table | Holds | Created in |
|---|---|---|
| `operator_config` | The operator's identity: legal name, address, country, contact, retention policy, registry verification, enterprise size class, and the role and law it answers under for ESPR Annex III point (k) | `0002`, `0031`, `0049`, `0053` |
| `operator_identifier` | Economic operator identifiers (VAT, LEI, EORI, DUNS) under ESPR Art. 13; one is primary | `0002` |
| `facility` | Facilities under ESPR Annex III; one is the default | `0002` |
| `registry_identity_audit` | Append-only history of facility and identifier changes | `0013` |
| `api_key` | API keys: SHA-256 hash, 12-character prefix for lookup, scope | `0003` |
| `passport` | Passports. Status is one of `draft`, `active`, `suspended`, `superseded`, `retired`, `deactivated` | `0004`, renamed columns in `0032`, `0041` |
| `passport_version` | Historical versions of a passport (EN 18221 clause 4.2 archiving) | `0040` |
| `passport_audit` | Hash-chained audit trail per passport, including credentialed reads | `0005`, `0015`, `0026`, `0034` |
| `passport_transfer` | The dual-signed transfer-of-responsibility chain | `0017` |
| `evidence_dossier` | Stored, immutable evidence dossiers | `0021` |
| `personal_data_record` | Personal data a passport statement names, held outside the passport so it can be erased | `0043` |
| `discard_record` | ESPR Art. 24 and Art. 25 discards: one record per discard, the record as dpp-core's discard-record schema checks it, under that schema version. Append-only, no `DELETE` | `0051` |
| `discard_record_passport` | The passports of the units a discard discards. A join in this node's storage. Append-only | `0051` |
| `evidence_file` | The SHA-256 of each document behind a discard, and when it was first stored. Append-only | `0052`, `0058` |
| `evidence_file_content` | The bytes of those documents. May be deleted once the law no longer requires them | `0058` |
| `evidence_file_erasure` | When a document's bytes were erased, and why. Append-only | `0058` |
| `evidence_file_figure` | The delivery figure a document states, once for the document. Append-only | `0055` |
| `discard_record_evidence` | A document attached to a discard record under an evidence kind. Append-only | `0052` |
| `unsold_goods_disclosure` | Immutable yearly disclosure versions: a signed report JWS or a sustainability-report URL, the version chain and the discard-record snapshot | `0056` |
| `unsold_goods_report` | The one-line-per-category disclosure lines written before 0.17.0. Unused: no repo reads or writes it. `0057` drops it where it is empty | `0008`, `0037`, `0057` |
| `import_job` | Import jobs and their row-addressed reports | `0007`, `0020` |
| `idempotency_key` | Replayable answers to client requests sent with `Idempotency-Key` | `0036` |
| `scan_telemetry`, `qr_render` | Aggregate resolution and QR-render counts per passport and day. No IP, agent or session columns | `0025` |
| `registry_sync` | Outbox: EU registry registration per passport | `0006`, `0024`, `0030` |
| `registry_transfer` | Outbox: registry notification of a transfer of responsibility | `0029` |
| `seal_outbox`, `seal_audit_state` | Outbox for eIDAS sealing, and the position of the stored-seal audit | `0028`, `0038` |
| `snapshot_outbox` | Outbox for the static continuity tier | `0023`, `0033` |
| `webhook_subscription`, `webhook_delivery` | Webhook receivers, with since when one is unavailable, and the delivery outbox | `0022`, `0059`, `0061` |
| `trusted_list_cache` | EU Trusted Lists the node has verified, those it could not read and why, and those it has still to read | `0039`, `0054` |
| `trusted_list_cache_state` | One row: the territories the EU list of trusted lists names, so a restart in the middle of a refresh knows what is still missing | `0054` |
| `node_signal` | Outcomes of the node's own work that leave no other trace (a publish refused at signing, a ruleset load), kept across restarts and served on `GET /vault/api/v1/node/health` | `0048` |
| `obligation_notice`, `obligation_notice_state` | The dated-obligation notices the node has announced, each once across instances, and the first day its notice pass covers. Append-only | `0050` |
| `identity.did_document`, `identity.key_pair` | The node's DID document and key metadata (snake_case `doc` keys, unlike the rest) | `0009` |

`0001` creates the schemas, extensions and roles; `0010` holds the initial grants.
Every later migration that creates a table ships its own grant, and a test in
`dpp-dal` checks that `odal_app` can read every table.

## Outboxes

Side effects that leave the node (EU registry registration, transfer notification,
sealing, snapshot publishing, webhook delivery) are queued as outbox rows and
delivered by drainers in `dpp-node` with retry and backoff. The two registry outboxes
and the webhook deliveries are written in the same transaction as the change that
raises them, so a crash loses nothing. Seal and snapshot rows are queued just after
commit, and a periodic sweep queues anything missed. Outbox rows are
only written for backends that are configured, so no backlog builds up for a backend
the node does not use. [DESIGN-PATTERNS.md](DESIGN-PATTERNS.md#4-outboxes) has the
details.

## Migrations

- Migrations are applied by `sqlx::migrate!` with a privileged role
  (`DATABASE_MIGRATE_URL`), by `dpp-node migrate` before the node starts, or in
  development at start-up. [DATABASE.md](DATABASE.md) says how the two differ.
- Files are append-only and never renumbered or edited: sqlx records a checksum of
  each applied file, and a node whose recorded checksum disagrees refuses to start.
  `just migrations-check` fails on any edit to an existing migration. To change what
  a migration did, add a new one. See [`ops/pg/README.md`](../../ops/pg/README.md).

## Initial data

No migration seeds operator data. `odal bootstrap` mints the first API key over the
API, and `odal operator set`, `odal facility add` and `odal operator-id add` fill in
the operator's identity. See the [CLI reference](../../cli/README.md).
