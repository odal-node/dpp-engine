# Generated API response checks

Schemathesis generates requests from the OpenAPI contract and checks each
response against it: no `5xx`, a documented status, a body that matches its
schema, a documented content type. The nightly run uses the bundled OpenAPI 3.1
description, a node started in the job, and all Schemathesis checks.

## Decision: keep

The first run found real `500` responses for malformed-but-schema-valid input.
Two of those defects were fixed and are covered by node integration tests (below).
The rest of what it found is listed under [Open findings](#open-findings). That
is enough to keep the check. It also means the nightly cannot gate yet: it is
**report-only** (the Schemathesis step has `continue-on-error`), so the job stays
green, the step shows as failed, and the findings are in the uploaded reports.
Once the open findings are fixed, remove that line and the job fails on a
finding.

## The nightly run

`.github/workflows/schemathesis-nightly.yml` builds the node stack with
`just up`, bootstraps an admin key, seeds the registry values a passport needs
to publish, and runs Schemathesis from its Docker image, pinned to `4.34.4`. No
Python environment or dependency is added to the repository. The reports
(JUnit and NDJSON) are uploaded as an artifact and kept for 30 days.

The run covers 82 of the description's 104 operations, for 120 seconds, with a
fixed seed (`$GITHUB_RUN_NUMBER`) so a failure can be replayed.

| Left out | Why |
|---|---|
| Resolver and standalone-identity paths | Not mounted by the node. The shared root `/health` is `resolverHealth`, while the node's `/health` returns a different minimal body. |
| `readDppByCredential` | Resolves a caller-supplied `did:web`, so a generated DID makes the node look up a generated host. |
| `createWebhook`, `testWebhook` | A subscription and a test delivery make the node post to a generated URL. |
| `ingestScanBatch` | An mTLS-only sink for the resolver, not an operation a client can call. |
| `reloadRuleset` | Answers `501` by design on a node with no signed ruleset channel, and a `501` is a `5xx` to the server-error check. |

Two things about how it is run were learned the hard way, and the workflow
carries a comment for the first:

- **Give Schemathesis one `--exclude-*` flag.** Every exclude flag on a command
  line is combined into a single filter that must match all of them. With
  `--exclude-path-regex` beside `--exclude-operation-id-regex` the filter matched
  nothing, the run printed "1 filter matched no API operations", and the
  credential read, the webhook routes and the scan sink were all fuzzed.
- **Do not bootstrap with `just bootstrap -- --legal-name ...`.** `just` passes
  the `--` on to the CLI, which then reads every flag after it as a positional
  argument, and it splits a value that contains a space. The workflow calls
  `cargo run -p dpp-cli -- bootstrap` itself, after loading `.env`.

## Running it locally

Start a node with a scratch database and keystore, then bootstrap it. The CLI
reads `ADMIN_USERNAME` and `ADMIN_PASSWORD` from its environment and does not
load `.env`, so load it first. Give the `odal` binary its own `HOME`, so the key
lands there and not in `~/.config/odal`. Give it to the binary and not to
`cargo`: with a replaced `HOME`, `cargo` cannot find its toolchain and downloads
another one.

```sh
cargo build -p dpp-cli --bin odal
set -a; . ./.env; set +a
HOME=$(mktemp -d) target/debug/odal bootstrap \
  --legal-name 'Schemathesis CI' --country DE \
  --address 'CI-only address' --contact-email 'ci@example.invalid'
```

then seed the facility, the operator identifier and the operator's
`responsibility` as the workflow's "Seed CI-only registry values" step does, and
run the same `docker run schemathesis/schemathesis:4.34.4 run ...` command as the
workflow's last step against `http://127.0.0.1:8001`.

## Measured run

Run on 2026-12-02 against a local node (the `dpp-node` binary on a PostgreSQL 17
container, bootstrapped with an admin key), with the nightly's own command.

| Setting | Result |
|---|---|
| Schema | `api/openapi.bundled.yaml` (OpenAPI `3.1.0`) |
| Checks | `--checks all` |
| Scope | 82 of 104 operations (see above) |
| Runtime | 120.05 seconds (`--max-time 120`, so the fuzzing phase is cut short) |
| Generated cases | 10,381 |
| Failures | 48 unique (seed 3; seed 1 also found 48, with a different mix) |

The first run, on 2026-11-27, was broader (99 of 104 operations, 16,863 cases, 69
failures including 5 server errors) and found the two defects below. It was run
before the nightly's scope was settled, so it is a record of how the defects were
found and not a baseline for the nightly.

### Fixed

1. `POST /vault/api/v1/dpp` accepted a well-formed `supersedesId` that did not
   identify a stored passport. PostgreSQL rejected the insert on its foreign
   key, and the API returned `500`. The handler now checks the reference first
   and returns the already-documented `422`, and so does the dry run,
   `POST /vault/api/v1/dpp/validate`, which must refuse what create refuses.
2. NUL bytes in free-text filters reached PostgreSQL in the passport list,
   identity lookup, and public GTIN lookup. PostgreSQL rejected those query
   values and the API returned `500`. The handlers now reject them with a
   documented RFC 9457 `400` before querying the database.

Both have real-Postgres integration coverage in
`crates/dpp-node/tests/smoke.rs`.

### Open findings

The 48 are not 48 defects. By check:

| Check | Count | What it is |
|---|---|---|
| Server error | 4 | An API key named like an existing one reaches the database's unique constraint and answers `500`, where a `409` is the answer. `PATCH /operator` answers `500` for values PostgreSQL then refuses: a country code longer than its column, a retention period beyond what it can store, a NUL byte. |
| Response violates schema | 5 | `PATCH /operator` stores a `contactEmail`, `didWebUrl` or `brandLogoUrl` that its own response schema calls malformed. A passport's `responsibleOperator.country` is stored without the `^[A-Z]{2}$` check its schema states. A replayed API-key creation has no `secret`, by design: it carries the already-delivered marker instead. |
| Undocumented status | 7 | The `500`s above; `415` on `registry/handle` and `registry/abandon`; `422` on a `PATCH /operator` body that does not deserialize. |
| Schema-valid request rejected | 25 | Mostly rules a schema cannot state: the default facility or primary identifier cannot be retired while others exist, `asOf` may not be in the future, the obligations window is at most 3660 days, a `supersedesId` must name a stored passport, a GTIN needs a valid check digit. These are false positives for the schema and stay so. One is a defect: `plugins` echoes the server's path of the file it refused. |
| Schema-violating request accepted | 4 | `credentials`, `discard-records` and `evidence/verify` accept a body outside what their schema declares. Not triaged further. |
| Deleted resource still available | 2 | A retired operator identifier's audit trail is still readable. By design: the trail is append-only. |
| Created resource not found | 1 | `DELETE /facilities/{id}` answered `404` for a facility the same scenario had just created. Not triaged. |

The reports artifact lists every failure with a command that reproduces it.

They are tracked in #741 (API-key names), #742 (operator configuration), #743
(the plugin path), #744 (undocumented statuses) and #745 (reaching the passport
routes, and the findings not yet looked into). #746 decides when the run gates.

### Not covered

28 operations repeatedly returned `404`, because the run holds no passport to
address: the routes that take a `{dppId}` are only exercised against ids that do
not exist. Seeding a passport, and linking it into the stateful phase, would
reach them.
