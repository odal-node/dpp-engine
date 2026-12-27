# Mutation testing for domain logic

Mutation testing changes one expression at a time (for example, reversing a
comparison or replacing a function result with a constant) and reruns the tests.
A mutant that survives identifies either an assertion gap or an equivalent change.

## First run

Recorded on 2026-12-13 with `cargo-mutants 27.1.0`, `cargo-nextest 0.9.148`, and
`rustc 1.100.0`. Both runs used the default feature set; database-backed
integration tests were intentionally not enabled.

The scopes were the row validators and the Vault domain logic:

```text
cargo mutants --package dpp-integrator \
  --file 'crates/dpp-integrator/src/domain/validate/**' --test-tool nextest
cargo mutants --package dpp-vault \
  --file 'crates/dpp-vault/src/domain/**' --test-tool nextest
```

| Module | Runtime | Caught | Missed | Timed out | Unviable | Total |
|---|---:|---:|---:|---:|---:|---:|
| `dpp-integrator` validators | 5 min | 54 | 7 | 0 | 15 | 76 |
| `dpp-vault` domain | 58 min | 195 | 163 | 0 | 147 | 505 |
| **Total** | **63 min** | **249** | **170** | **0** | **162** | **581** |

Unviable mutants did not produce runnable test cases. The Vault run took almost
an hour and had 163 survivors, so repeating it monthly is worthwhile; four-way
sharding keeps scheduled wall-clock time practical.

## Survivor follow-up

Tests were added alongside the affected domain modules for supported import keys,
service read/write paths, lifecycle and audit behavior, outbox delivery, exact
numeric/date/graph boundaries, and fail-closed verification. The in-memory
service ports keep these checks on the default-feature path and do not need a
database. The expanded default-feature suites pass `742` tests (`1` skipped).
The re-read after a lost conditional write in `registry_abandon.rs` and
`registry_handle.rs` has a service test of its own:
`an_abandon_that_loses_the_race_reports_the_rows_current_state` and
`a_handle_that_loses_the_race_reports_the_rows_current_state`. Each gives the
service a registry queue whose write takes nothing and whose row has moved by
the second read, and asserts that the answer is the row's new state and that no
audit entry is written.

Seven of the first run's survivors were equivalent for the scoped behavior. The
final Vault run confirms the Vault cases and adds the catalog accessors and the
exact-deadline boundary; these are recorded rather than hidden:

| Mutant | Why it is equivalent |
|---|---|
| Integrator `BatteryFacts.placed_on_market` field deletion | This branch runs only when the parsed date is absent and explicitly sets `None`, the same value as `BatteryFacts::default()`. |
| Integrator `BatteryFacts.operator_scope` field deletion | With no placing date, `undetermined_fields` reports the missing date before it consults the due-diligence operator declaration. |
| Vault `scope_note` `PassportScope::Required` arm deletion | That arm returns `None`, the same result as the match's fallback arm. |
| Vault `catalog()` default replacement | `ProductGroupCatalog::default()` delegates to `new()`, so it returns the same embedded descriptors; service callers do not depend on instance identity. |
| Vault `instruments()` default replacement | `InstrumentCatalog::default()` delegates to `new()`, so it returns the same embedded instruments; service callers do not depend on instance identity. |
| Vault `schema_registry()` default replacement | `VersionedSchemaRegistry::default()` delegates to `new()`, so it returns the same embedded schemas; service callers do not depend on instance identity. |
| Vault `UniqueKeysVisitor::expecting` replacement | The `serde_json` visitor handles every JSON value type directly; `expecting` is not used for this parse path. |
| Vault `verify_transfer_chain`: line 126 guard replaced with `true` | `TransferChain` validates required signatures on append and deserialization, so a record missing its from-signature cannot reach the verifier. |
| Vault `verify_transfer_chain`: line 126 guard replaced with `false` | Core refuses a completed record without its from-signature before the verifier can receive it. |
| Vault `verify_transfer_chain`: line 165 guard replaced with `false` | Core refuses a completed record without its acceptance attestation before the verifier can receive it. |
| Vault retention guard `<` replaced with `<=` | This differs only when the service's `Utc::now()` sample exactly equals the deadline; the service has no injectable clock to make that instant deterministic. |

## Caught by the integration-tests suite

The default-feature mutation run does not include database-backed tests. These
surviving mutants are caught by the integration-tests suite:

| Mutant | Test that catches it |
|---|---|
| `lifecycle.rs`: replace `<` with `==` in `PassportService::retire` | `tests/error_paths.rs::retire_recently_published_returns_422_retention_guard` |
| `lifecycle.rs`: replace `<` with `>` in `PassportService::retire` | `tests/error_paths.rs::retire_recently_published_returns_422_retention_guard` |
| `publish.rs`: replace `==` with `!=` in `publish_with_response_limit` | `tests/facility_operator_stamping.rs::a_draft_is_published_under_the_operators_current_primary_identifier` |
| `publish.rs`: replace the `refused` match guard with `true` | `tests/facility_operator_stamping.rs::an_unregistrable_identity_is_refused_only_before_a_registration_was_queued` |
| `publish.rs`: replace the `refused` match guard with `false` | `tests/facility_operator_stamping.rs::a_vat_primary_identifier_is_refused_at_publish_where_a_registration_is_owed` |
| `publish.rs`: replace the `passport_obligation_live` match guard with `true` | `tests/facility_operator_stamping.rs::a_vat_primary_identifier_is_refused_at_publish_where_a_registration_is_owed` |
| `publish.rs`: replace the `passport_obligation_live` match guard with `false` | `tests/facility_operator_stamping.rs::a_vat_primary_identifier_is_refused_at_publish_where_a_registration_is_owed` |

The metrics above are the pre-follow-up baseline. The first pass reached the
local one-hour command limit after classifying 495 of 521 mutants; `--iterate`
resumed from the saved outcomes and classified the remaining 26.

After the production helper extractions were reverted and the service tests were
updated, the Vault scope was run once on 2026-12-14 with `cargo-mutants 27.1.0`
and `cargo-nextest 0.9.148`. It used default features, `--locked`, and the same
Vault domain glob; database-backed integration tests were not enabled. The
unmutated baseline passed (104s build + 6s test). Compiler temporary files were
placed under ignored `target/` to avoid exhausting `/tmp`.

| Run | Runtime | Caught | Missed | Timed out | Unviable | Total |
|---|---:|---:|---:|---:|---:|---:|
| `dpp-vault` domain, post-review | 60m | 340 | 18 | 0 | 147 | 505 |

Head commit: `cade46d7d34fbf47ccaaca2322f69b149e6b64ef` (the run used the
uncommitted working tree at that head). The single-run outcomes are saved at
`target/mutants-vault-issue825-final-success/mutants.out/outcomes.json`.

The 18 missed mutants are classified above: nine equivalent cases, seven caught
by the database-backed integration tests, and the two `if !took` guards on the
lost-race re-read. Those two had no test when the run was made; the race tests
named above were added after it, and each fails when its guard is flipped by
hand. They have not been through a mutation run yet. The new service-level
tests catch the publish reevaluation and blank-identity mutants.

## `dpp-identity` baseline

Recorded on 2026-12-13 with the same toolchain and default-feature, database-free
test setup. The full crate source scope was run with ignored local caches
excluded:

```text
cargo mutants --package dpp-identity \
  --file 'crates/dpp-identity/src/**' --test-tool nextest \
  --cargo-arg=--locked --gitignore true \
  --output target/mutants-identity-baseline
```

| Module | Runtime | Caught | Missed | Timed out | Unviable | Total |
|---|---:|---:|---:|---:|---:|---:|
| `dpp-identity` source | 6 min | 32 | 13 | 0 | 14 | 59 |

The unmutated baseline passed (57s build + 8s test). All 13 survivors were
actionable assertion gaps, not equivalent mutants:

| Mutant group | Follow-up assertion |
|---|---|
| `main.rs` startup result (1) | `tests/startup.rs` runs the binary with an isolated, empty environment and requires prompt failure identifying `KEY_STORE_PATH`. |
| `config.rs` required-variable result (2) | A test calls `var` with a unique absent variable and asserts the error names it. |
| `NotOffered` display formatting (7) | A full-string assertion checks separators, ordering, and the default marker across all offered algorithms. |
| `open_or_create` missing-store guard (1) | A wrong-passphrase open of an existing store must preserve the open error rather than return a create error. |
| `report_open_failure` body and branch (2) | Captured tracing output checks both locked and integrity failures, including their event codes and branch-specific diagnostics. |

The identity scope was rerun on 2026-12-13 after these tests were added, using
`cargo-mutants 27.1.0`, `cargo-nextest 0.9.148`, default features, and the same
database-free package source scope:

```text
cargo mutants --package dpp-identity \
  --file 'crates/dpp-identity/src/**' --test-tool nextest \
  --cargo-arg=--locked --gitignore true \
  --output target/mutants-identity-reviewed
```

| Run | Runtime | Caught | Missed | Timed out | Unviable | Total |
|---|---:|---:|---:|---:|---:|---:|
| `dpp-identity` source, post-review | 6 min | 45 | 0 | 0 | 14 | 59 |

The unmutated baseline passed again (54s build + 8s test); all 13 reviewed
survivors were caught. `dpp-identity` is now included in the monthly workflow.

## Schedule and report

`.github/workflows/mutants.yml` runs on the first day of each month at 02:00 UTC
and supports manual dispatch. It uses four shards per package, `cargo-nextest`,
and default features only. `dpp-integrator`, `dpp-vault`, and `dpp-identity` keep
the scoped globs of the baselines; `dpp-common`, `dpp-types`, `dpp-render`,
`dpp-resolver`, and `dpp-seal` are run whole. A mutant is judged by the tests of its
own crate: one that only another crate's tests or a database-backed suite would
catch is listed as a survivor. Survivors and
timeouts are listed in the workflow summary; exits `0`, `2` (survivors), and `3`
(timeouts) are reportable outcomes, not blockers. Other tool failures remain
visible as failed scheduled runs. The workflow does not run on pull requests.

The design follows the [cargo-mutants CI guidance](https://mutants.rs/ci.html)
and the monthly, sharded, report-only
[`dpp-core` workflow](https://github.com/odal-node/dpp-core/blob/main/.github/workflows/mutants.yml).