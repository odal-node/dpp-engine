# =============================================================================
# justfile — Odal Node (dpp-engine) task runner
# Install: cargo install just cargo-nextest cargo-audit cargo-deny
# Some recipes need Docker (infra, integration tiers, image builds).
# Usage:   just <recipe>
# =============================================================================

set dotenv-load

# Pinned Redocly CLI release. CI pins the same string; the two must stay equal
# or they will disagree about what the spec is allowed to contain.
REDOCLY_VERSION := "2.46.2"

# Every compose invocation here, with the env file named explicitly.
#
# `docker compose -f docker/docker-compose.yml` resolves its env file relative to
# the **compose file's** directory, not the working directory. So it looks for
# `docker/.env`, does not find it, and every `${VAR:?...}` in the file fails
# interpolation — `just up` died with "DATABASE_POSTGRES_PASS must be set in
# .env" while that variable was set, with a value, in the `.env` beside the
# justfile.
#
# Two things made it worse than a clear error. It fails at *parse* time, before
# any build step runs, so the stack was simply never rebuilt and the running
# containers kept serving an older image — the failure looks like nothing
# happening. And `env_file: ../.env` inside the compose file resolves correctly
# from `docker/`, so the container would have received the variables fine; only
# compose's own `${...}` substitution could not see them. That split is why
# reading the compose file does not reveal the bug.
#
# `set dotenv-load` above does not help: it loads `.env` into the recipe's
# environment, and compose interpolation reads the env file it was given, not
# the environment it inherits.
#
# `odal up` was never affected — it passes `--env-file` itself
# (`cli/src/core/infra.rs`). This was only ever the in-repo developer path,
# which is the one CLAUDE.md tells you to use.
COMPOSE := "docker compose --env-file .env"

# `--locked` for the cargo commands CI also runs by name (`lint`, `audit`'s deny).
#
# CI passes it on every step that resolves the workspace, so a `Cargo.lock` that
# has drifted from the manifests fails the build and names the file, instead of
# being re-resolved and thrown away. Drift is a property of the lock, not of the
# command, so one locked command in `just check` is enough to surface it here.
#
# Empty while `.cargo/config.toml` exists: that file is the `[patch]` onto the
# sibling `../dpp-core` that `just core-local` installs, and it rewrites the lock
# by design — the same reason `docker/node.Dockerfile` leaves `--locked` off its
# local stage. `just core-published` removes it and the flag comes back.
LOCKED := if path_exists(justfile_directory() + "/.cargo/config.toml") == "true" { "" } else { "--locked" }

# What the node and the CLI ship may not hold, beyond what Clippy refuses by itself.
#
# - `unsafe`, unless the place allows it and a SAFETY comment says why it is sound;
# - `todo!` and `unimplemented!`, which panic, and `mem::forget`, which keeps a key in memory;
# - `let _ =` on a result: the error is handled, logged, or let go with a reason;
# - a text cut at a byte position, which panics inside a character of several bytes.
#
# An exception is an `#[allow(..., reason = "...")]` at the place itself. Tests are not
# held to these: they set environment variables, which is `unsafe`, and cut what they wrote.
SHIPPED_LINTS := "-D unsafe_code -D clippy::undocumented_unsafe_blocks -D clippy::todo -D clippy::unimplemented -D clippy::mem_forget -D clippy::let_underscore_must_use -D clippy::string_slice"

# ---------------------------------------------------------------------------
# Why the gate's checks live in scripts/ rather than as shebang recipes
#
# `just` runs a recipe whose body starts with `#!` as a script, and on Windows it
# translates the interpreter path with `cygpath`. Where `cygpath` is not on PATH
# the recipe dies with "Could not find `cygpath` executable" and takes `just
# check` down with it — which makes CLAUDE.md's "never commit before `just check`
# is green" unsatisfiable. That is a real failure and it is why this started, but
# state it accurately: it depends on the Git Bash install, not on Windows as
# such. A checkout with `cygpath` present (it ships at `/usr/bin/cygpath` in a
# full Git for Windows) runs the shebang recipes fine, so this is a portability
# hazard rather than a platform-wide break.
#
# The reasons that hold everywhere, and are why the change is worth making
# regardless of which shell you have:
#
# - A script can be run and tested on its own (`bash scripts/x.sh`), which a
#   recipe body cannot. `scripts/check-audit-register.sh` already had a
#   `.test.sh` beside it for exactly that reason.
# - The rule and its allow-list get one home, next to the code that enforces
#   them, instead of being embedded in a task runner.
# - No interpreter translation happens at all, so the hazard above cannot recur.
#
# `set shell` is not the fix: it applies to recipes *without* a shebang, and
# those run each line in its own shell, which breaks any script using a variable.
# ---------------------------------------------------------------------------

# ---------------------------------------------------------------------------
# Quality gates
# ---------------------------------------------------------------------------

# Run unit tests (no Docker) with nextest
test:
    cargo nextest run --workspace

# Run the Criterion benches that need no infrastructure
#
# Not `--workspace`: that would also build every crate's unit tests in bench mode.
# The ones that need Docker are `just bench-infra`.
bench:
    cargo bench --benches -p dpp-render -p dpp-integrator -p dpp-common -p dpp-plugin-host

# Run the Criterion benches that need Docker (dal, vault, node)
#
# One shared Postgres for the whole run, as `just test-integration` has: the DAL
# and vault benches go through the shared harness, which clones a database on
# the server `ODAL_TEST_PG_ADMIN_URL` names. The NATS bench starts a container of
# its own.
#
# The targets are named rather than `--benches`, which would also run each crate's
# unit tests again in bench mode.
bench-infra:
    bash scripts/shared-test-pg.sh cargo bench -p dpp-dal -p dpp-vault -p dpp-node --features dpp-dal/integration-tests,dpp-vault/integration-tests,dpp-node/integration-tests --bench pg_repo --bench publish_serve --bench nats_throughput

# Run the Docker-backed integration tiers (dal, vault, plugin-host, node)
#
# One shared Postgres for the whole run rather than one container per test.
# The 171 tests that started their own were 86% of all test time; the harness
# now clones a per-test database from a migrated template on this server
# instead, at roughly 190ms against 12-16s.
#
# `just test-integration-isolated` keeps the old container-per-test behaviour,
# which is what a bare `cargo nextest run` still does.
test-integration:
    bash scripts/shared-test-pg.sh just _test-integration-tiers

# The tiers themselves. Runs against whatever `ODAL_TEST_PG_ADMIN_URL` names,
# or container-per-test when it is unset.
_test-integration-tiers:
    #!/usr/bin/env bash
    set -euo pipefail
    cargo nextest run -p dpp-dal         --features integration-tests
    cargo nextest run -p dpp-vault       --features integration-tests
    cargo nextest run -p dpp-plugin-host --features integration-tests   # fuel test: Linux only
    # `operator_paths.rs` drives the real `odal`, another package's binary.
    cargo build -p dpp-cli --bin odal
    cargo nextest run -p dpp-node        --features integration-tests

# Builds the tag unless BIN_DIR holds its `dpp-node` and `odal`. Needs Docker.
# The next release is tested upgrading from it (docs/governance/RELEASE.md).
# After tagging a release: capture a database its own binaries wrote
capture-upgrade-fixture VERSION BIN_DIR='':
    bash scripts/capture-upgrade-fixture.sh '{{VERSION}}' '{{BIN_DIR}}'

# Run the PostgreSQL integration lane (pg_integration T1–T7; needs Docker)
test-pg:
    cargo nextest run -p dpp-dal --features integration-tests --test pg_integration

# Simulate the whole eIDAS sealing loop and print every record it produces
# (needs Docker). Publish -> outbox -> drain -> seal on the passport, with real
# Postgres, real Ed25519 signing and the real adapter over real HTTP; only the
# provider endpoint is a local stand-in, and it verifies the HMAC by recomputing
# it over the bytes it received. Use this to inspect what a seal actually looks
# like before eID Easy sandbox credentials exist.
seal-sim:
    cargo test -p dpp-node --features integration-tests --test seal_outbox -- --nocapture --test-threads=1

# The database-level half of the same feature: migration 0028, the retention
# guard, the (passport_id, payload_hash) key and the payload_hash CHECK.
test-seal-db:
    cargo nextest run -p dpp-dal --features integration-tests --test pg_seal_outbox

# Run clippy (all warnings are errors) — the one definition of this step.
#
# CI's Clippy job runs `just lint`, so the lint a contributor passes here and the
# one the pull request is held to are the same command, not two copies that can
# drift. They did: the local copy left the feature-gated suites out, and a lint
# that existed only in one of them passed `just check` and failed after the push.
#
# The `integration-tests` features are ON. Those suites need Docker to *run*, not
# to be checked, and are otherwise built nowhere short of the Docker tiers, so a
# stale import in one surfaced late. Clippy with the features on type-checks them
# and lints them, which makes a separate compile-only step redundant.
#
# Safe to fold rather than run twice: features are additive and the workspace has
# **zero** `cfg(not(feature = "integration-tests"))` code, so nothing compiled by
# the default build is skipped by this one. If that ever stops being true, the
# default-feature pass has to come back.
#
# The second command holds what the node and the CLI ship, and no test, to SHIPPED_LINTS.
#
# Features are named per package rather than via `--all-features`, which would
# also enable `cli/desktop` (pulls in rfd, kept out of server-side builds on
# purpose — see cli/Cargo.toml). That is not a gap this
# closes. `dpp-plugin-host/wasm-fixture-tests` is on: linting `tests/sdk_abi.rs`
# needs no wasm target, only running it does, and the integration tiers run it.
#
# This type-checks and lints the gated suites; it cannot run them. A change to a
# string, a status code or an error message that one of them pins fails only when
# it runs — `just test-integration`, or the one suite:
# `cargo nextest run -p <crate> --features integration-tests --test <name>`.
lint:
    cargo clippy {{ LOCKED }} --workspace --all-targets --features dpp-dal/integration-tests,dpp-vault/integration-tests,dpp-plugin-host/integration-tests,dpp-plugin-host/wasm-fixture-tests,dpp-node/integration-tests -- -D warnings
    cargo clippy {{ LOCKED }} --workspace --lib --bins --features dpp-node/s3 -- -D warnings {{ SHIPPED_LINTS }}

# Validate api/openapi.yaml (needs Node; no install — npx fetches on demand).
#
# Redocly is already the tool behind the generated api/openapi.html, so this is
# the same validator that renders the spec. `.redocly.lint-ignore.yaml` baselines
# the problems the spec has today so this passes now and fails on NEW ones —
# shrink that file, never regenerate it, or the gate stops meaning anything.
#
# The version is pinned and CI pins the same one. With `@latest` the two
# disagree about what is valid the moment Redocly publishes, and a spec that did
# not change starts failing. Bump both together or not at all.
#
# Not in `just check`: this needs Node and the network, which nothing else in
# that gate does. CI is what enforces it.
#
# Lints the BUNDLE, not the multi-file root. `.redocly.lint-ignore.yaml` is
# keyed by filename and JSON pointer; the bundle has the same document shape the
# baseline was written against, so those pointers still resolve. Linting the
# root instead would report every problem against a `paths/*.yaml` file and
# force the baseline to be regenerated.
openapi-check: openapi-bundle
    git diff --exit-code -- api/openapi.bundled.yaml api/openapi.bundled.json
    npx --yes @redocly/cli@{{ REDOCLY_VERSION }} lint api/openapi.bundled.yaml

# Regenerate the single-file bundle from the multi-file tree.
#
# api/openapi.bundled.yaml is a committed build artifact: the docs site verifies
# its vendored copy with `git show <commit>:<path>`, which reads a blob out of
# history and so cannot see a file that only exists after a build step.
# `redocly bundle` is byte-deterministic, so `openapi-check` can prove the
# committed bundle still matches the tree with a plain diff.
#
# The JSON bundle is the same document, emitted a second time for the OpenAPI
# contract test (crates/dpp-node/tests/openapi_contract.rs), which reads the
# spec with `serde_json` and checks it against the types that implement it.
# Reading the YAML instead would mean adding a YAML parser to the workspace,
# and the only established one is unmaintained — a `cargo audit` cost paid so a
# test could read a file the build already knows how to emit as JSON. Both
# bundles are committed and both are diffed by `openapi-check`, so neither can
# drift from the tree or from each other.
openapi-bundle:
    npx --yes @redocly/cli@{{ REDOCLY_VERSION }} bundle api/openapi.yaml -o api/openapi.bundled.yaml
    npx --yes @redocly/cli@{{ REDOCLY_VERSION }} bundle api/openapi.yaml -o api/openapi.bundled.json

# Regenerate the browsable spec (api/openapi.html, git-ignored build artifact).
openapi-html:
    npx --yes @redocly/cli@{{ REDOCLY_VERSION }} build-docs api/openapi.bundled.yaml -o api/openapi.html

# A debug build of the node on a throwaway PostgreSQL container, bootstrapped
# and seeded as the nightly's is, checked with the nightly's flags
# (scripts/schemathesis.sh holds both). It reads no `.env` and leaves the dev
# database alone; its node listens on 18001.
#
# Needs Docker, and checks api/openapi.bundled.yaml as it stands: after editing
# api/, run `just openapi-bundle` first. Reports, the run's log and the node's
# log land in target/schemathesis/. Exits non-zero while the run finds failures,
# which it does today: docs/guides/SCHEMATHESIS.md lists the open ones. SEED
# defaults to the measured run's 3; a nightly's seed is its run number:
#   just schemathesis 42
#
# Run the nightly Schemathesis check locally (Docker; ~2 min after the build)
schemathesis SEED='3':
    bash scripts/schemathesis.sh local '{{SEED}}'

# Validate .coderabbit.yaml against CodeRabbit's published schema (needs Node
# and the network; no install — npx fetches on demand).
#
# Unlike every other gate here, the file being checked is not read by this build
# at all: it is read by a service, on a pull request, days from now. A key it
# does not recognise fails nothing and reports nothing — it just quietly stops
# being a setting. That is not hypothetical for this file; `auto_review.enabled:
# false` was found to skip `pre_merge_checks` along with the review and pass the
# CodeRabbit status vacuously, visible only in the live check output.
#
# The schema is fetched fresh every run — drift is the whole point, and a
# vendored copy is exactly what cannot show it. The validator is pinned, for the
# reason REDOCLY_VERSION above is pinned.
#
# Not in `just check`: needs Node and the network, which nothing in that gate
# does. Same call as openapi-check.
#
# Proves values, not nested key spelling — the schema closes additional
# properties at the top level only. scripts/coderabbit-check.sh says where the
# line falls.
coderabbit-check:
    bash scripts/coderabbit-check.sh

# Prove the gate above still rejects what it claims to. It is a wrapper around a
# validator reached over the network, so it has two ways to pass while checking
# nothing, and both look like a green run.
coderabbit-check-self-test:
    bash scripts/coderabbit-check.test.sh

# Compare the IETF rows of the standards register with the RFC Editor's index.
#
# Not in `check` or `ci`, deliberately: it asks someone else's server, and a gate
# that fails because that server is down is a gate people stop trusting. CI runs
# it weekly as `standards-status.yml`. It reports and never edits the register,
# because `Read` records a person reading a source. `--self-test` runs it on
# fixtures; `--index FILE` and `--register FILE` take saved copies. Needs Node.
[positional-arguments]
standards-status *args:
    node .github/scripts/standards_status.mjs "$@"

# Capture a frozen stored-doc fixture for the compatibility guard (needs Docker).
#
# Creates and publishes a passport through the real vault, then writes the row's
# `doc` to crates/dpp-dal/tests/fixtures/passport_docs/{sector}/v{version}.json.
# The version comes from the stored document, not from an argument — the point is
# to record what the system wrote, not what we expected it to write.
#
# Run this when a sector's schema_version moves, BEFORE bumping dpp-domain: a
# fixture captured after the bump can only catch the bump after next. It refuses
# to overwrite an existing fixture, because a frozen document that gets rewritten
# has stopped being evidence about the release that produced it.
# Rewrite each CSV import template's header from its validator's column list.
#
# The header is generated; the example rows below it are not, and are preserved.
# Their value is that a person chose plausible values — a generated row would be
# placeholders, teaching an operator nothing about what a real value looks like.
#
# Run after changing a column list, then commit the result. The committed files
# stay committed (the handler embeds them with `include_str!`), and
# `every_template_header_matches_its_validator_columns` proves they still match:
# the same arrangement `openapi-check` uses for the API bundle.
regenerate-templates:
    cargo test -p dpp-integrator --test regenerate_templates \
        -- --ignored --exact regenerate_templates --nocapture

# Rewrite the `required` list of the redacted passport schema from core's policy.
#
# `RedactedPassportResponse` documents every route that serves a redacted view,
# and what such a view always carries is core's decision, not ours. The list is
# derived from `dpp_domain::access::redact_passport` for every product group,
# schema version and audience those routes serve, and written to
# api/components/schemas/passport/RedactedPassportRequired.yaml. Nothing else in
# `api/` is generated.
#
# Run after a dpp-core bump or a change to `PassportResponse`'s `required`, and
# commit what it changes. The full list is read from the bundle, so the recipe
# bundles first (or an edited `PassportResponse` would not be seen yet), writes
# the list, then bundles again so the bundle carries it. Needs Node, as
# `openapi-bundle` does. `the_committed_list_is_what_the_policy_derives` fails,
# naming this recipe, when the file is stale.
regenerate-redacted-required: openapi-bundle
    cargo test -p dpp-node --test redacted_passport_required \
        -- --ignored --exact regenerate_redacted_required --nocapture
    just openapi-bundle

# The argument is a catalog key, so it may contain a hyphen,
# which a Rust function name cannot — hence the substitution.
capture-fixture PRODUCT_GROUP:
    cargo test -p dpp-vault --features integration-tests \
        --test capture_doc_fixture capture_{{replace(PRODUCT_GROUP, "-", "_")}} \
        -- --ignored --exact --nocapture

# Format all code
fmt:
    cargo fmt --all

# Check formatting without modifying files (CI-safe)
fmt-check:
    cargo fmt --all --check

# Forbid println!/eprintln!/dbg! in service-crate src (use tracing:: instead)
debug-check:
    bash scripts/debug-check.sh

# Keep RSA use verification-only: certificate validation needs public-key
# verification, not private-key operations.
no-rsa-private-key:
    bash scripts/no-rsa-private-key.sh

# Keep test keystore passphrases out of source literals.
no-hardcoded-keystore-passphrases:
    bash scripts/no-hardcoded-keystore-passphrases.sh

# Prove the keystore passphrase guard catches literals and rejects missing scope.
no-hardcoded-keystore-passphrases-self-test:
    bash scripts/no-hardcoded-keystore-passphrases.test.sh

# No API key, webhook secret, signed token or private key is written into a file: a
# test makes its own when it runs.
no-written-secrets:
    bash scripts/no-written-secrets.sh

# Prove no-written-secrets still refuses each of them, and an exemption for nothing.
no-written-secrets-self-test:
    bash scripts/no-written-secrets.test.sh

# Hold the claim in crates/dpp-seal/Cargo.toml: trusted list XML is parsed on
# roxmltree's default, DTD-refusing path. roxmltree 0.21.0 added
# `ParsingOptions::entity_resolver`, which resolves external entities by URI —
# XXE, on documents this node fetches over the network. Safety is now a property
# of the call sites, so naming either `parse_with_options` or `ParsingOptions`
# in dpp-seal is the failure.
no-xml-entity-resolution:
    bash scripts/no-xml-entity-resolution.sh

# Prove the gate above still rejects what it claims to reject, and still accepts
# the committed crate. Its built-in self-test runs against a scratch tree and can
# pass where the real crate has been renamed out from under it; this cannot.
no-xml-entity-resolution-self-test:
    bash scripts/no-xml-entity-resolution.test.sh

# Forbid raw "dpp.passport."/"dpp.import." subject literals outside dpp-common::event
# (event_type/NATS-subject strings must come from the `subjects` constants, or a
# renamed subject silently stops matching subscribers).
#
# The service crates are listed explicitly rather than globbed, matching the CI
# job of the same name. A `crates/*/src` glob also covers crates that cannot
# comply: `dpp-types` is pure data and depends only on dpp-domain/dpp-rules, so
# reaching the constants would mean taking a dependency on dpp-common and
# inverting the layering. Globbing made this recipe fail where CI passed, which
# is worse than not checking those crates — a local gate that cries wolf is one
# people stop running.
subjects-check:
    bash scripts/subjects-check.sh

# Keep "archive" meaning EN 18221 clause 4.2 and nothing else.
#
# The word once named three things here — clause 4.2's version history, a
# terminal lifecycle status, and the ESPR Art. 10(4) back-up copy — and while it
# did, the clause 4.2 gap was invisible because the name looked taken. Renaming
# the other two fixed it once; nothing stopped it recurring. The rule and its
# reasoning live in the script.
vocabulary-check:
    bash scripts/vocabulary-check.sh

# Prove each of vocabulary-check's five rules actually refuses something.
vocabulary-check-self-test:
    bash scripts/vocabulary-check.test.sh

# Every table with a live DELETE grant must be named in ops/pg/README.md.
#
# "The app role cannot DELETE" is the sentence a reader uses to reason about
# whether an application-level compromise can destroy evidence, and it drifted:
# CLAUDE.md and .env.example both said "one sanctioned exception" while three
# tables carried the grant. Both now point at the README; this keeps it true.
#
# The list lives in the README rather than in 0010 because a migration cannot be
# edited once applied (see migrations-check) and this list must be.
grants-check:
    bash scripts/grants-check.sh

# Refuse a modification to a migration that already exists on the default branch.
#
# `sqlx::migrate!` checksums every file, so editing an applied one makes a node
# that has already run it refuse to boot — a hard failure with no in-product
# remedy. `reset-db` below exists because this has already happened once (0015,
# a comment-only change during a repo-wide sweep). "Append-only" was written
# down as "never renumbered", which a comment sweep respects while breaking the
# checksum, so this checks the property that actually matters.
migrations-check:
    bash scripts/migrations-check.sh

# Prove migrations-check still refuses what it claims to, in the checkout shapes
# CI hands it: it once skipped itself in every one of them and reported success.
migrations-check-self-test:
    bash scripts/migrations-check.test.sh

# Every script in scripts/ must be run by a workflow, or be listed in the script
# as local-only with the reason.
#
# `check` and CI are two hand-written lists, and for a long while six guards were
# in the first and not the second. A new guard that no workflow runs fails here.
ci-guard-check:
    bash scripts/ci-guard-check.sh

# No engine type restates one dpp-core already has: by name, by shape, by value.
#
# Reads the public API of the pinned core crates from rustdoc JSON, which only a
# nightly toolchain writes, and holds the engine's own structs, enums and literal
# constants to the record in scripts/core-shadows.tsv. Without nightly it is
# skipped here, because the pinned stable toolchain is all the rest of this file
# needs. CI always has it and always runs this, so a skip is never a pass there.
core-shadows:
    #!/usr/bin/env bash
    set -euo pipefail
    if ! cargo +nightly --version >/dev/null 2>&1; then
        echo "core-shadows: no 'nightly' toolchain (a dated one is not it) — skipped (CI runs it)."
        exit 0
    fi
    bash scripts/core-api.sh check

# Prove core-shadows still refuses what it claims to.
core-shadows-self-test:
    bash scripts/core-api.test.sh

# Prove ci-guard-check still refuses what it claims to.
ci-guard-check-self-test:
    bash scripts/ci-guard-check.test.sh

# One compiler everywhere, and every base image pinned by digest.
#
# rust-toolchain.toml, the Dockerfiles' builder images and every workflow's
# `toolchain:` input must name the same channel (workflows may also say
# `nightly`), every image a Dockerfile pulls carries its digest, and every
# `cargo install` names a version.
toolchain-pin-check:
    bash scripts/toolchain-pin-check.sh

# Prove toolchain-pin-check still refuses what it claims to.
toolchain-pin-check-self-test:
    bash scripts/toolchain-pin-check.test.sh

# Record CI time per job and print the partitioning trigger.
#
# Requires an authenticated `gh` CLI. Run at each release cut and paste the
# output into the release pull request so the numbers are recorded.
# Default is 12 runs; pass a number to analyse more or fewer.
ci-timing *ARGS:
    bash scripts/ci-timing.sh {{ARGS}}

# Record the tree id of the current working tree.
#
# Runs at the end of `just check` so the pre-commit hook can prove the committed
# tree is the one that passed the gate. Uses a temporary index, so the real
# index is left untouched.
check-tree:
    bash scripts/check-tree.sh

# Prove check-tree and the pre-commit hook work together.
check-tree-self-test:
    bash scripts/check-tree.test.sh

# Install the git hooks directory.
#
# Sets `core.hooksPath` to `.githooks/` so git picks up the pre-commit hook
# that enforces Rule 5 of CLAUDE.md: never commit before a green `just check`.
# `--no-verify` still bypasses the hook, and CI remains the gate of record.
install-hooks:
    git config core.hooksPath .githooks
    @echo "Hooks installed. Pre-commit will refuse a commit whose tree has not passed \`just check\`."

# The gate itself needs a pull request's number, labels and body, so only CI
# (`.github/workflows/changelog.yml`) runs it.
# Prove changelog-check still refuses a pull request with no entry of its own.
changelog-check-self-test:
    bash scripts/changelog-check.test.sh

# Print the trust-anchor digests from a saved Official Journal notice.
lotl-anchor NOTICE:
    bash scripts/lotl-anchor.sh {{quote(NOTICE)}}

# Prove lotl-anchor still refuses a notice whose certificates and digests disagree.
lotl-anchor-self-test:
    bash scripts/lotl-anchor.test.sh

# Not a gate: it lists, and a person decides. CI runs it on a pull request that
# touches `api/`. It reads the working tree, so edits not committed yet count. Needs
# oasdiff (https://github.com/oasdiff/oasdiff) on the PATH.
# List what this branch changes in the API description that a client could break on.
api-breaking-report BASE="origin/main":
    bash scripts/api-breaking-report.sh "$(git merge-base {{quote(BASE)}} HEAD)"

# Prove api-breaking-report still lists changes, and fails when it cannot compare.
api-breaking-report-self-test:
    bash scripts/api-breaking-report.test.sh

# The gate itself needs a pushed tag, so only `.github/workflows/release.yml`
# runs it, before any image is built.
# Prove release-tag-check still refuses a tag that is not a release of main.
release-tag-check-self-test:
    bash scripts/release-tag-check.test.sh

# Prove findings.sh still keeps what a nightly run finds out of the public log. Needs gpg.
findings-self-test:
    bash scripts/findings.test.sh

# Every fuzz target is built by fuzz/Cargo.toml, run by the nightly fuzz job, and
# named in fuzz/README.md. The reasoning lives in the script.
fuzz-targets-check:
    bash scripts/fuzz-targets-check.sh

# Prove fuzz-targets-check still refuses what it claims to.
fuzz-targets-check-self-test:
    bash scripts/fuzz-targets-check.test.sh

# The slow-test budget reads what CI measured, so only CI runs it. This proves it
# still fails a slow test and passes one that only met a busy machine.
slow-test-check-self-test:
    bash scripts/slow-test-check.test.sh

# Format-check and lint the fuzz targets on the pinned stable toolchain.
#
# The fuzz crate is its own workspace, so `fmt-check` and `lint` never see it,
# and until this ran on pull requests only the nightly fuzz job compiled it: a
# change that broke a target was found the morning after it merged. It starts
# from the workspace lock, as the nightly job does (fuzz/.gitignore says why),
# so it cannot pass `--locked`: cargo prunes that lock to the fuzz crate's graph.
#
# Not in `check`, because it builds a second workspace from cold; CI runs it on
# every pull request, as it does `openapi-check`.
fuzz-check:
    cp Cargo.lock fuzz/Cargo.lock
    cargo fmt --manifest-path fuzz/Cargo.toml --check
    cargo clippy --manifest-path fuzz/Cargo.toml --bins -- -D warnings

# Forbid un-guarded outbound HTTP client construction in service crate src.
#
# The rule, the allow-list and the reasoning live in scripts/outbound-check.sh —
# one home, and a script that can be run and tested on its own.
outbound-check:
    bash scripts/outbound-check.sh

# Forbid public type/fn/const definitions in mod.rs (index files should be
# `mod`/`pub use` only — the re-layout's whole point). Two allocation-plan
# exceptions are named and excluded: service/mod.rs (PassportService + its
# builders) and validate/mod.rs (dispatch fn + its error type).
mod-rs-check:
    bash scripts/mod-rs-check.sh

# The API description's version must match the workspace crate version. Pure
# text comparison — no Node, so unlike openapi-check this belongs in the gate.
spec-version-check:
    bash scripts/spec-version-check.sh

# Run security audit against the RustSec advisory database. --deny yanked/
# unmaintained so those stop passing silently (a yanked crate is a
# maintainer's explicit "don't use this") — kept separate from vulnerability
# denial (already the default) so the two classes can be tuned independently.
audit:
    cargo audit --deny yanked --deny unmaintained
    bash scripts/check-audit-register.sh
    bash scripts/check-audit-register.test.sh
    cargo deny {{ LOCKED }} check bans licenses sources

# Build documentation (engine does not gate docs with -D warnings yet)
doc:
    cargo doc --workspace --no-deps

# Fast gate (no Docker): fmt, clippy over every target (the Docker-gated suites
# included — see `lint`), the repository's guard scripts, unit tests and the audit
# `check-tree` runs last so it only records the tree when every other gate passed.
check: fmt-check lint debug-check no-rsa-private-key no-hardcoded-keystore-passphrases no-hardcoded-keystore-passphrases-self-test no-written-secrets no-written-secrets-self-test no-xml-entity-resolution no-xml-entity-resolution-self-test subjects-check vocabulary-check vocabulary-check-self-test mod-rs-check harness-check contract-fixture-check contract-fixture-check-self-test spec-version-check outbound-check grants-check migrations-check migrations-check-self-test ci-guard-check ci-guard-check-self-test toolchain-pin-check toolchain-pin-check-self-test changelog-check-self-test release-tag-check-self-test findings-self-test lotl-anchor-self-test api-breaking-report-self-test fuzz-targets-check fuzz-targets-check-self-test slow-test-check-self-test core-shadows core-shadows-self-test check-plugins test audit check-tree-self-test check-tree

# Full local CI mirror — adds the Docker tiers (needs Docker running)
ci: check test-integration test-pg

# ---------------------------------------------------------------------------
# Build
# ---------------------------------------------------------------------------

# Release build for all workspace crates
build:
    cargo build --workspace --release

# Build the node image (context = parent dir with dpp-core/ + dpp-engine/ as siblings)
docker-node:
    docker build -f docker/node.Dockerfile --build-arg GIT_SHA="$(git rev-parse HEAD)" -t ghcr.io/odal-node/dpp-node:dev ..

# Build the resolver container image (same sibling-repo context as above)
docker-resolver:
    docker build -f docker/resolver.Dockerfile --build-arg GIT_SHA="$(git rev-parse HEAD)" -t ghcr.io/odal-node/dpp-resolver:dev ..

# Build the node image from the sibling ../dpp-core SOURCE (pre-publish dev:
# the engine uses core API that isn't on crates.io yet). Same parent context;
# BUILD_MODE=local flips node.Dockerfile to patch in the sibling core.
docker-node-local:
    docker build -f docker/node.Dockerfile --build-arg GIT_SHA="$(git rev-parse HEAD)" --build-arg BUILD_MODE=local -t ghcr.io/odal-node/dpp-node:dev ..

# Build the resolver image from the sibling ../dpp-core source (pre-publish dev)
docker-resolver-local:
    docker build -f docker/resolver.Dockerfile --build-arg GIT_SHA="$(git rev-parse HEAD)" --build-arg BUILD_MODE=local -t ghcr.io/odal-node/dpp-resolver:dev ..

# Bring up the full self-host stack, building node/resolver from crates.io.
up:
    GIT_SHA="$(git rev-parse HEAD)" {{ COMPOSE }} -f docker/docker-compose.yml up -d --build

# Bring up the full stack, building node/resolver from the sibling ../dpp-core
# source (pre-publish dev — use until dpp-core's changes are published).
up-local:
    GIT_SHA="$(git rev-parse HEAD)" {{ COMPOSE }} -f docker/docker-compose.yml -f docker/docker-compose.local.yml up -d --build

# ---------------------------------------------------------------------------
# Run / dev (dpp-engine is a service; these have no analogue in dpp-core)
# ---------------------------------------------------------------------------

# Start local infrastructure (PostgreSQL + Redis + NATS) via Docker Compose
infra:
    {{ COMPOSE }} -f docker/docker-compose.dev.yml up -d

# Stop local infrastructure
infra-down:
    {{ COMPOSE }} -f docker/docker-compose.dev.yml down

# Wipe + recreate the dev DB (drops pg-data volume) — fixes migration checksum errors
reset-db:
    {{ COMPOSE }} -f docker/docker-compose.dev.yml down -v
    {{ COMPOSE }} -f docker/docker-compose.dev.yml up -d

# One-time DB + role provisioning for a MANAGED / external Postgres (RDS, Cloud
# SQL, DBA-provisioned). Creates the `odal` database and sets the odal_app
# password, then you run `just migrate`. NOT needed for the bundled container —
# its image auto-creates the DB on first init. Override the superuser URL and
# app password via env:
#   SUPER_URL=postgres://postgres:PASS@host:5432/postgres DATABASE_APP_PASS=... just db-bootstrap
db-bootstrap SUPER_URL='postgres://postgres:dev_only_password@localhost:5432/postgres':
    psql "{{SUPER_URL}}" -v ON_ERROR_STOP=1 \
      -v app_pass="${DATABASE_APP_PASS:-dev_only_password}" \
      -f ops/bootstrap/bootstrap.sql

# Apply the schema migrations (ops/pg) and exit. The same command the Compose file
# runs before the node, and the way to migrate a database it does not manage.
#   DATABASE_MIGRATE_URL=postgres://postgres:PASS@host:5432/odal just migrate
migrate:
    DATABASE_MIGRATE_URL="${DATABASE_MIGRATE_URL:-postgres://postgres:dev_only_password@localhost:5432/odal}" \
      cargo run -p dpp-node -- migrate

# Run the MVP node (vault + identity + integrator on one port). Needs a .env.
node:
    cargo run -p dpp-node

# Run the standalone public resolver
resolver:
    cargo run -p dpp-resolver

# Run the management CLI (debug build): `just cli -- bootstrap`, `just cli -- status`, …
cli *ARGS:
    cargo run -p dpp-cli -- {{ARGS}}

# Launch the interactive console (release build — use this for real operator use)
console:
    cargo run --release -p dpp-cli

# Bootstrap a fresh node (operator config + first API key).
# Requires ADMIN_USERNAME / ADMIN_PASSWORD in .env (auto-loaded).
# Pass operator fields as flags:
#   just bootstrap -- --legal-name "Acme" --country DE --address "..." --contact-email "x@acme.de"
# For interactive setup run `odal` (no args) or `just console` instead.
bootstrap *ARGS:
    cargo run -p dpp-cli -- bootstrap {{ARGS}}

# ---------------------------------------------------------------------------
# Core dependency source (dpp-core: local checkout vs published crates)
# ---------------------------------------------------------------------------

# Build against the sibling ../dpp-core working tree (enables the patch override).
core-local:
    cp .cargo/config.toml.example .cargo/config.toml
    @echo "dpp-core -> local ../dpp-core (patch active). 'just core-published' reverts."

# Build against the published dpp-core crates from the registry (removes the override).
core-published:
    rm -f .cargo/config.toml
    @echo "dpp-core -> published registry versions (Cargo.toml)."

# Build product group Wasm plugin(s) from the sibling ../dpp-core checkout and
# copy them into ./plugins (gitignored). Dev convenience for the `core-local` flow.
# Auto-discovers product-group-* crates so it can't drift from dpp-core's plugin
# list, and installs each as product-group-<name>.wasm, the only file name the
# plugin loader accepts (dpp-plugin-host `loader::discover`).
# NOTE: these artifacts are UNSIGNED — fine for local `just node` with
# ALLOW_UNSIGNED_PLUGINS=true. Production plugins must come signed from the
# dpp-core release pipeline (see dpp-core PLUGIN-HOST.md §7), not from here.
# Usage:  just build-plugins            # every product group
#         just build-plugins battery    # one or more ("battery" or "product-group-battery")
build-plugins *PLUGINS:
    #!/usr/bin/env bash
    set -euo pipefail
    CORE_DIR="../dpp-core"
    if [ ! -d "$CORE_DIR/plugins" ]; then
        echo "ERROR: $CORE_DIR/plugins not found — this recipe needs the sibling"
        echo "dpp-core checkout (the same one 'just core-local' patches against)."
        exit 1
    fi
    DEST="$(pwd)/plugins"
    mkdir -p "$DEST"
    SELECTED="{{PLUGINS}}"
    if [ -z "$SELECTED" ]; then
        SELECTED="$(ls -d "$CORE_DIR"/plugins/product-group-* | xargs -n1 basename)"
    fi
    for raw in $SELECTED; do
        name="${raw#product-group-}"
        dir="$CORE_DIR/plugins/product-group-${name}"
        if [ ! -d "$dir" ]; then echo "skip: no such plugin '$dir'"; continue; fi
        echo "Building product-group-${name}..."
        ( cd "$dir" && cargo build --target wasm32-wasip1 --release )
        # The plugins share ONE cargo workspace, so cargo writes to
        # plugins/target — not plugins/product-group-<name>/target. This read the
        # per-crate path, which stale target dirs from an older layout still
        # populate, so `ls | head -n1` found a months-old binary, `cp` succeeded,
        # and the recipe reported success while shipping it. Name the artifact
        # instead of globbing, so a miss is an error rather than a wrong file.
        # cargo turns the crate name's hyphens into underscores.
        art="$CORE_DIR/plugins/target/wasm32-wasip1/release/product_group_${name//-/_}.wasm"
        if [ ! -f "$art" ]; then
            echo "ERROR: cargo reported success but $art does not exist."
            exit 1
        fi
        # A build that produced nothing is the failure this recipe exists to
        # make impossible. One find pass, not a per-file loop.
        if [ -n "$(find "$dir/src" "$dir/Cargo.toml" -newer "$art" | head -n1)" ]; then
            echo "ERROR: $art is older than its own source — the build did not run."
            exit 1
        fi
        cp "$art" "$DEST/product-group-${name}.wasm"
        echo "  -> plugins/product-group-${name}.wasm"
    done
    echo "Done. Unsigned; set ALLOW_UNSIGNED_PLUGINS=true for local 'just node'."

# Fail when an installed plugin binary is older than the source it was built
# from. `build-plugins` copies unsigned dev artifacts in, and nothing else
# notices when one goes stale — the battery plugin ran two months behind its
# source because the copy step read a directory cargo had stopped writing to.
#
# Every binary is accounted for; none is skipped. This recipe used to skip any
# binary whose source it could not find, and it looked for `sector-<name>`
# after dpp-core had renamed its plugins `product-group-<name>`, so it skipped
# all of them and reported every one current. The binaries were the old
# `sector-<name>.wasm`, which the loader refuses by name, so the node ran with
# no plugins while this said all was well.
#
# Skips cleanly when the sibling checkout is absent, so CI (which has no
# ../dpp-core and loads signed artifacts anyway) stays green.
check-plugins:
    #!/usr/bin/env bash
    set -euo pipefail
    CORE_DIR="../dpp-core"
    if [ ! -d "$CORE_DIR/plugins" ]; then
        echo "check-plugins: no sibling dpp-core checkout — skipped."
        exit 0
    fi
    shopt -s nullglob
    bad=0
    checked=0
    for art in plugins/*.wasm; do
        stem="$(basename "$art" .wasm)"
        name="${stem#product-group-}"
        if [ "$name" = "$stem" ]; then
            echo "UNLOADABLE: $art — the node loads only product-group-<name>.wasm; delete it and run 'just build-plugins'"
            bad=1
            continue
        fi
        dir="$CORE_DIR/plugins/product-group-${name}"
        if [ ! -d "$dir" ]; then
            echo "NO SOURCE: $art has no $dir to compare against — delete it, or build it with 'just build-plugins'"
            bad=1
            continue
        fi
        if [ -n "$(find "$dir/src" "$dir/Cargo.toml" -newer "$art" | head -n1)" ]; then
            echo "STALE: $art is older than $dir/src — run 'just build-plugins ${name}'"
            bad=1
        fi
        checked=$((checked + 1))
    done
    if [ "$bad" -ne 0 ]; then exit 1; fi
    if [ "$checked" -eq 0 ]; then
        echo "check-plugins: no plugin binaries installed."
    else
        echo "check-plugins: all $checked installed plugin binaries are newer than their sources."
    fi

# ---------------------------------------------------------------------------
# Cleanup
# ---------------------------------------------------------------------------

# Clean build artefacts
clean:
    cargo clean

# Refuse a forked copy of shared test scaffolding.
#
# Rust cannot share `#[cfg(test)]` code across crates, so copying is the path of
# least resistance and nothing signals when it happens: the Postgres harness
# reached eight copies and six divergent implementations before anyone counted.
# Both it and the in-memory PassportRepository double now live behind dpp-dal's
# `test-harness` feature; this is the signal that was missing.
harness-check:
    bash scripts/harness-check.sh

# Keep the OpenAPI contract test's fixtures exhaustive.
#
# That test is what stops api/ drifting from the code, and its first line of
# defence is a compile error: a new field on a checked struct fails to build
# until the fixture sets it, and then fails the schema check until the spec
# documents it. `..Default::default()` deletes that first stage in one keystroke
# — it is the natural way to silence the very E0063 error that is the gate
# working. Nothing in the test suite can detect it afterwards, because a fixture
# omitting a field is indistinguishable from a field that does not exist.
contract-fixture-check:
    bash scripts/contract-fixture-check.sh

# Prove the gate above still rejects what it claims to reject. A grep gate with
# a broken anchor exits 0 forever and looks exactly like a passing one.
contract-fixture-check-self-test:
    bash scripts/contract-fixture-check.test.sh

# Run only the tests a change can affect.
#
# Maps changed files to their crates and hands nextest an `rdeps()` filterset.
# Measured against the 1,041-test workspace: a dpp-resolver edit selects 67
# tests, dpp-integrator 247, dpp-vault 471, dpp-dal 511.
#
# An iteration aid, not a gate. It reasons about crate boundaries, not
# behaviour, and falls back to the full suite whenever a change is not
# attributable to one crate. Run `just check` before pushing regardless.
test-changed BASE="origin/main":
    bash scripts/test-changed.sh {{ BASE }}

# The integration tiers with a container per test — the pre-sharing behaviour.
#
# Kept because it is the only arrangement that proves the fallback path still
# works, and because a suspected cross-test interaction is worth re-running
# under full isolation before believing it.
test-integration-isolated:
    just _test-integration-tiers

# About 25 minutes, and it builds the workspace instrumented into
# `target/llvm-cov-target` (tens of GB). Needs `cargo install cargo-llvm-cov
# --version 0.9.1 --locked` and `rustup component add llvm-tools-preview`. Not
# part of `just check` or CI: it is a measurement, not a gate. The script's header
# says what it cannot see.
#
# Measure what the tests execute (unit tests and Docker tiers, one report in OUT)
coverage OUT='target/coverage':
    COV_OUT={{ OUT }} bash scripts/shared-test-pg.sh bash scripts/coverage.sh

# Reads the report `just coverage` wrote; a TSV on stdout, and it needs `jq`.
#
# List the handler error sites that no test tier executed
coverage-gaps OUT='target/coverage':
    bash scripts/coverage-gaps.sh {{ OUT }}/coverage.lcov . {{ OUT }}/coverage.json
