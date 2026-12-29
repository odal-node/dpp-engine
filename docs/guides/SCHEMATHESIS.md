# Generated API response checks

Schemathesis generates requests from the OpenAPI contract and checks each
response against it: no `5xx`, a documented status, a body that matches its
schema, a documented content type. The nightly run uses the bundled OpenAPI 3.1
description, a node started in the job, and all Schemathesis checks.

## Decision: keep

The first run found real `500` responses for malformed-but-schema-valid input,
and a response schema the node did not keep. The defects it found are
[fixed](#fixed), each with a test, and what is left is listed under [Open
findings](#open-findings). That is enough to keep the check. It also means the
nightly cannot gate yet: it is **report-only** (the Schemathesis step has
`continue-on-error`), so the job stays green, the step shows as failed, and the
findings are in the encrypted artifact. Once the open findings are fixed, or the
checks it gates on are narrowed, remove that line and the job fails on a finding.

## The nightly run

`.github/workflows/schemathesis-nightly.yml` builds the node stack with
`just up`, bootstraps an admin key, seeds the registry values a passport needs
to publish, and runs Schemathesis from its Docker image, pinned to `4.34.4`. The
seeding and the run are `scripts/schemathesis.sh seed` and `run`, which a local
run calls too, so the image, the scope and the flags have one home. No Python
environment or dependency is added to the repository. When it finds something, its
output and reports (JUnit and NDJSON) are uploaded as an encrypted artifact and kept
for 30 days: the log is public, and a finding may not be fixed yet.
[`fuzz/README.md`](../../fuzz/README.md#read-what-a-nightly-run-found) says how the
maintainer reads it. A local run shows everything.

The run covers 82 of the description's 104 operations, for 120 seconds, with a
fixed seed (`$GITHUB_RUN_NUMBER`) so a failure can be replayed.

| Left out | Why |
|---|---|
| Resolver and standalone-identity paths | Not mounted by the node. The shared root `/health` is `resolverHealth`, while the node's `/health` returns a different minimal body. |
| `readDppByCredential` | Resolves a caller-supplied `did:web`, so a generated DID makes the node look up a generated host. |
| `createWebhook`, `testWebhook` | A subscription and a test delivery make the node post to a generated URL. |
| `ingestScanBatch` | An mTLS-only sink for the resolver, not an operation a client can call. |
| `reloadRuleset` | Answers `501` by design on a node with no signed ruleset channel, and a `501` is a `5xx` to the server-error check. |

Two things about how it is run were learned the hard way, and the script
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

```sh
just schemathesis        # seed 3, the measured run's
just schemathesis 42     # any other; a nightly's seed is its run number
```

It builds the node and the CLI (debug), starts a PostgreSQL 17 container on a
free port and the node on port 18001 with a keystore and credentials made for
the run, bootstraps and seeds it as the nightly does, and runs the nightly's
Schemathesis command against it. The node and the CLI start with an empty
environment, and the node from a temporary directory under `/tmp`, whatever
`TMPDIR` says: the node loads a `.env` from its working directory or any
directory above it, and started inside the checkout it took the dev node's seal
provider from there. A `.env` above `/tmp` stops the run before it starts. So
the run reads no `.env`, and reaches neither the dev database and services nor
`~/.config/odal`: the CLI's `HOME` is the temporary directory. That `HOME` is
given to the binary and never to `cargo`, which with a replaced `HOME` cannot
find its toolchain and downloads another one. The node, the container and the
temporary directory, with the keystore and the API key, go when the run ends;
the run's directory under `target/schemathesis/` keeps the reports, the run's
log and the node's log.

One run at a time on the machine, from whichever checkout: the container's name
and the node's port are the machine's. A second run is refused while one is
live, and clears what a run that was killed before it could stop left behind.
The lock is `/tmp/odal-schemathesis.lock`.

It checks `api/openapi.bundled.yaml` as committed, so after editing `api/` run
`just openapi-bundle` first. It needs Docker, and on macOS or Windows Docker
Desktop's host networking, for the Schemathesis container to reach the node. It
exits non-zero while the run finds failures, which it does until the open
findings below are fixed.

## Measured run

Run on 2026-12-02 and 03 against a local node (the `dpp-node` binary on a
PostgreSQL 17 container, bootstrapped with an admin key), with the nightly's own
command and one seed, before and after the fixes below.

| Setting | Result |
|---|---|
| Schema | `api/openapi.bundled.yaml` (OpenAPI `3.1.0`) |
| Checks | `--checks all` |
| Scope | 82 of 104 operations (see above) |
| Runtime | 120 seconds (`--max-time 120`, so the fuzzing phase is cut short) |
| Generated cases | about 10,000 a run |
| Seed | 3 |

| Check | Before | After | What is left |
|---|---|---|---|
| Server error | 4 | 3 | Every one is a NUL byte in a JSON body on a route that does not check its text (#747). The causes the first run found are gone; the run now reaches these. |
| Response violates schema | 5 | 0 | |
| Undocumented status | 7 | 3 | The `500`s above. |
| Schema-valid request rejected | 25 | 25 | Rules a schema cannot state (below). They stay. |
| Schema-violating request accepted | 4 | 3 | `credentials`, `discard-records` and `evidence/verify` accept a body outside what their schema declares. Not triaged (#745). |
| Deleted resource still available | 2 | 2 | A retired operator identifier's audit trail is still readable. By design: the trail is append-only. |
| Created resource not found | 1 | 0 | `DELETE /vault/api/v1/facilities/{id}` answered `404` for a facility the same scenario had just created, in one run. Not triaged (#745). |
| **Unique failures** | **48** | **36** | |

The total falls less than the causes do, because a run finds what it reaches in
its time budget, and with the first causes gone it reaches the next. The seed
changes the mix: seed 1 found 48 before the fixes too, with a different spread.

The first run, on 2026-11-27, was broader (99 of 104 operations, 16,863 cases, 69
failures including 5 server errors) and found the first two defects below. It was
run before the nightly's scope was settled, so it is a record of how the defects
were found and not a baseline for the nightly.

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
3. An API key named like an existing one answered `500` from the database's
   unique constraint. It is a `422`, as a duplicate facility is (#741).
4. `PATCH /vault/api/v1/operator` answered `500` for a country that does not fit
   its column, a retention period it cannot hold, a `dataResidency` outside the
   column's two values, and a NUL byte; and it stored an email, a URL and a
   country that its own response schema calls malformed, which reached the
   responsible-operator statement of a passport. Each is a `400`, and the
   request schema states the same limits (#742).
5. A refusal from `POST /vault/api/v1/plugins` named the node's staging path. It
   names the file as the product group's, and the log keeps the path (#743).
6. The `415` every JSON route answers for another media type was missing from
   fourteen operations, and the `422` for JSON of the wrong shape from two
   (#744). JSON that does not parse is a `400`, which all of them listed.
7. A NUL byte in a JSON body answered `500` on the routes that do not check their own
   text. The JSON extractor that the vault and the identity service share refuses it with
   a `400` before any handler runs (#747). The table above was measured before this.

Each has a test that fails without it: the first two and the API-key and
operator ones against a real PostgreSQL in `crates/dpp-node/tests/smoke.rs`, the
plugin one in the plugin host's own tests, and the last in
`crates/dpp-vault/tests/json_nul_rejection.rs`.

### Open findings

- **#745.** The run cannot reach the routes that take a passport, and three
  findings are not looked into (above).
- **Schema-valid request rejected.** Mostly rules a schema cannot state: the
  default facility or primary identifier cannot be retired while others exist,
  `asOf` may not be in the future, the obligations window is at most 3660 days, a
  `supersedesId` must name a stored passport, a GTIN needs a valid check digit, a
  `registryVerifiedAt` may not be in the future. These are false positives for the
  schema and stay so.
- **A replayed API-key creation has no `secret`**, by design: it carries
  `secretAlreadyDelivered` in its place, which the operation's text says and the
  response schema does not yet.

#746 decides when the run gates. The reports list every failure with a command that
reproduces it.

### Not covered

28 operations repeatedly returned `404`, because the run holds no passport to
address: the routes that take a `{dppId}` are only exercised against ids that do
not exist. Seeding a passport, and linking it into the stateful phase, would
reach them (#745).
