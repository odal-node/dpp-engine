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

Seven of the first run's survivors are equivalent for the scoped behavior and
are recorded rather than hidden:

| Mutant | Why it is equivalent |
|---|---|
| Integrator `BatteryFacts.placed_on_market` field deletion | This branch runs only when the parsed date is absent and explicitly sets `None`, the same value as `BatteryFacts::default()`. |
| Integrator `BatteryFacts.operator_scope` field deletion | With no placing date, `undetermined_fields` reports the missing date before it consults the due-diligence operator declaration. |
| Vault `scope_note` `PassportScope::Required` arm deletion | That arm returns `None`, the same result as the match's fallback arm. |
| Vault `UniqueKeysVisitor::expecting` replacement | The `serde_json` visitor handles every JSON value type directly; `expecting` is not used for this parse path. |
| Vault `verify_transfer_chain` completed-record signature guards (3) | `TransferChain` refuses completed records missing either signature; a focused test verifies core rejects both malformed forms before the verifier can receive them. |

The metrics above are the pre-follow-up baseline. After adding focused assertions,
the same Vault domain scope was rerun on 2026-12-13 with `cargo-mutants 27.1.0`
and `cargo-nextest 0.9.148` (default features; database-backed integration tests
disabled). The first pass reached the local one-hour command limit after
classifying 495 of 521 mutants; `--iterate` resumed from the saved results and
classified the remaining 35.

| Run | Runtime | Caught | Missed | Timed out | Unviable | Total |
|---|---:|---:|---:|---:|---:|---:|
| `dpp-vault` domain, post-follow-up | 67m 22s* | 361 | 12 | 0 | 148 | 521 |

\* Cumulative mutation runtime: the one-hour initial pass plus a 7m22s
continuation. The unmutated baseline passed again (111s build + 6s test). The run
used `--gitignore true` to omit ignored local build caches.

Five of the 12 surviving Vault mutants are the equivalent cases already listed
above. Seven additional survivors remain unclassified and warrant focused
review: `validate_operator_identifier` in
`crates/dpp-vault/src/domain/registry_identity_service.rs`; the `catalog`,
`instruments`, and `schema_registry` accessors in
`crates/dpp-vault/src/domain/service/mod.rs`; both `responsibility.is_some()`
guard variants in `create.rs`; and the `should_refuse_missing_statement` guard
in `publish.rs`.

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
and supports manual dispatch. It uses four shards per package for
`dpp-integrator`, `dpp-vault`, and `dpp-identity`, `cargo-nextest`, the same
scoped globs as the baselines, and default features only. Survivors and
timeouts are listed in the workflow summary; exits `0`, `2` (survivors), and `3`
(timeouts) are reportable outcomes, not blockers. Other tool failures remain
visible as failed scheduled runs. The workflow does not run on pull requests.

The design follows the [cargo-mutants CI guidance](https://mutants.rs/ci.html)
and the monthly, sharded, report-only
[`dpp-core` workflow](https://github.com/odal-node/dpp-core/blob/main/.github/workflows/mutants.yml).