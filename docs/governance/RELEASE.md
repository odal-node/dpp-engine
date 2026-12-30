# Release process

How a `dpp-engine` release is prepared, tagged and checked.

## What a release produces

| Artefact | Where |
|---|---|
| Container images `dpp-node` and `dpp-resolver` | `ghcr.io/odal-node/…`, tagged `X.Y.Z`, `X.Y` and `latest` (no `v` prefix) for a git tag `vX.Y.Z` |
| SBOM and SLSA provenance attestations | Attached to each image |
| GitHub Release `vX.Y.Z` | This repository's Releases page: the notes and the image digests, no assets |
| Source | This repository, under BSL-1.1 |

`dpp-engine` is not published to crates.io, and no standalone binary is produced: the
images are the distribution, and the GitHub Release says what is in them. Releases have
no fixed schedule, and a security fix is released as soon as it is verified.

> [!NOTE]
> The GHCR packages are not public yet, so pulling the images needs access to the
> organisation.

## Before tagging

1. **Gates green.** `just check` and `just test-integration` (Docker) pass locally, and
   CI is green on the commit to be tagged. The integration tier includes
   `crates/dpp-node/tests/operator_paths.rs`, which runs the real `dpp-node` and `odal`
   binaries through the two paths an operator takes: onboarding a fresh node, and
   upgrading a node that holds passports from every captured release.
2. **Changelog.** Rename `[Unreleased]` to `[X.Y.Z] - <date>` (Keep a Changelog format).
   Move any breaking-change wording found under *Added*, *Changed* or *Fixed* to
   *Breaking*: a break listed elsewhere is one nobody migrates for.
3. **Migrations.** Every schema change is a new file in `ops/pg/`, and
   `just migrations-check` passes.
4. **Onboarding and upgrade.** Both are tested by step 1, not by hand: `odal bootstrap`
   provisions the first API key against a fresh node, and the previous release's database
   upgrades to this one with every published passport still serving its signed view and
   still able to change status. The upgrade is only tested from releases that have a
   fixture, so `upgrade_fixture_coverage.rs` fails this release's pull request if the
   release before it has none (see *After tagging*).
5. **README.** The crate table matches `crates/`, the `dpp-core` references match
   `[workspace.dependencies]`, and the resolver routes match
   `crates/dpp-resolver/src/router.rs`.
6. **Dependencies.** `just audit` passes, and every `dpp-core` crate is pinned to a
   published release, never a local path or an unreleased commit.
7. **Standards re-read.** Read each row of
   [`docs/architecture/STANDARDS.md`](../architecture/STANDARDS.md) at its source
   (`https://www.rfc-editor.org/info/rfcNNNN`), correct `Status as read`, and set `Read`
   to today. The gate proves every citation has a dated status, and the weekly
   `standards-status` job proves each IETF row still matches the RFC Editor's index.
   This step confirms that match and reads what the index cannot show, such as a
   specification's text. The GS1 row is read at
   `https://ref.gs1.org/standards/resolver/`: a newer release than the one recorded
   there means [`GS1_RESOLVER_CONFORMANCE.md`](../architecture/GS1_RESOLVER_CONFORMANCE.md)
   is assessed against it again before the release says anything about the resolver.
8. **Verification record.** Write `docs/governance/releases/vX.Y.Z.md` and merge it, with
   any CHANGELOG corrections it makes, before the release pull request. It traces every
   pull request merged since the last tag to the entry that describes it, or says why it
   needs none; checks each entry's claims against the code at the release commit, citing
   the source or the test that pins it; and checks every issue those pull requests closed
   against what it asked for. The changelog check proves an entry was written; only this
   step proves it is still true at release. [`v0.15.0.md`](releases/v0.15.0.md) is the
   shape to copy.
9. **Documents.** Read the READMEs, `CLAUDE.md`, `SECURITY.md`, `CONTRIBUTING.md` and
   `docs/` against what the release changes, and correct them with the record or in a
   pull request beside it, before the release pull request. The gates hold the API
   description, the standards register and the grants to the code; nothing holds the prose.

## Bumping the version

The version is in four places, changed in one pull request:

1. `Cargo.toml`, `[workspace.package] version`.
2. `api/openapi.yaml`, `info.version`. `just spec-version-check` compares it with (1).
3. `api/openapi.bundled.yaml` and `.json`: regenerate with `just openapi-bundle`.
   `just openapi-check` fails if they drift.
4. `Cargo.lock`: build once after the bump and commit it. Only the image builds use
   `--locked`, so a stale lock surfaces when the release images refuse it.

## Tagging

Merge the release pull request, wait for CI on the merge commit (including both
**Container image** checks), then tag that commit **by its hash**. `git tag` without a
commit tags whatever is checked out, and a checkout on a feature branch tags that branch.

Replace `<version>` below with the release number from `Cargo.toml`, without the `v`,
and `<merge-commit-sha>` with the merge commit's full hash:

```bash
git fetch origin
git tag -a v<version> <merge-commit-sha> -m "v<version>"
git push origin v<version>
```

> [!WARNING]
> Pushing the tag publishes. `release.yml` builds both images and pushes them with their
> attestations. There is no dry run on a tag; CI's image job, which builds the same
> Dockerfiles without pushing, is the rehearsal.

Before anything is built, `release.yml` refuses a tag whose commit is not on `main`, or
whose name is not `v` followed by the version that commit's `Cargo.toml` states
(`scripts/release-tag-check.sh`). A refused tag publishes nothing: delete it in your
checkout and on `origin` with `git tag -d v<version>` and
`git push origin :refs/tags/v<version>`, then tag the merge commit.

To build an image locally (the build context is the directory containing
`dpp-engine/`, and `dpp-core/` for local-core builds):

```bash
docker build -t ghcr.io/odal-node/dpp-node:<version> -f dpp-engine/docker/node.Dockerfile .
docker build -t ghcr.io/odal-node/dpp-resolver:<version> -f dpp-engine/docker/resolver.Dockerfile .
```

## Supply-chain attestations

Each image pushed by `release.yml` carries two attestations beside it:

```bash
docker buildx imagetools inspect ghcr.io/odal-node/dpp-node:<version> --format '{{ json .SBOM }}'
docker buildx imagetools inspect ghcr.io/odal-node/dpp-node:<version> --format '{{ json .Provenance }}'
```

- **SBOM:** the Debian runtime packages from BuildKit's filesystem scan, and the Rust
  crates from the dependency list `cargo auditable` embeds in the binary at build time.
  A plain `cargo build` embeds nothing, and the SBOM would then list only the base
  layer.
- **Provenance:** SLSA `mode=max`: source commit, workflow, base images and build
  arguments.

The crate list can also be read from a pulled image directly:

```bash
docker create --name tmp ghcr.io/odal-node/dpp-node:<version>
docker cp tmp:/usr/local/bin/dpp-node ./dpp-node && docker rm tmp
cargo audit bin ./dpp-node
```

`dpp-seal`'s certificate verifier uses `x509-verify` 0.4.10 and `rsa` 0.10.0, so
the Marvin Attack advisory (RUSTSEC-2023-0071) is fixed rather than suppressed.
The audit register contains only the remaining advisories that still need an explicit,
checked rationale.

If an image were built without `cargo auditable`, it would still build, push and get an
SBOM, and the SBOM would be missing every crate with nothing failing. Treat a change to
the Dockerfiles' build command as a supply-chain change.

## After tagging

1. The tag's `release.yml` run pushed both images under all three tags.
2. The image starts against a fresh PostgreSQL and passes `odal status`.
3. The attestations are present, and the SBOM lists crates, not only Debian packages.
4. `odal bootstrap` works against the released images.
5. **The upgrade fixture is captured**, so the next release is tested upgrading from this
   one: `just capture-upgrade-fixture <version>`, then commit
   `crates/dpp-node/tests/fixtures/upgrade/v<version>/` in a pull request, with its own
   test in `crates/dpp-node/tests/operator_paths.rs`
   (`v<X>_<Y>_<Z>_upgrades_to_this_build`, like the others), which
   `upgrade_fixture_coverage.rs` requires. It builds the
   tag's own binaries, because a fixture written by later code would agree with that code
   by construction. Skipping it fails the next release's pull request.
6. **The GitHub Release is published**, on the tag and marked a pre-release while the
   node is alpha, pre-production. Its notes link `CHANGELOG.md` and
   `docs/governance/releases/v<version>.md` at the tag, list the entry titles under
   **Breaking**, **Added** and **Changed** and point to the changelog for the fixes,
   and give each image's digest under its three tags. While the GHCR packages are
   private, the notes say so. [v0.17.0](https://github.com/odal-node/dpp-engine/releases/tag/v0.17.0)
   is the shape to copy. Create it as a draft and publish it once it reads right.
   `--verify-tag` aborts unless the tag already exists on `origin`, so the release
   attaches to the tag that was pushed and never creates one of its own:

   ```bash
   gh release create v<version> --verify-tag --draft --prerelease --title v<version> --notes-file <notes.md>
   gh release edit v<version> --draft=false
   ```

7. The release is announced.

## Repinning dpp-core

A dpp-core release is published to crates.io, and a published crate cannot be taken
back: a yank only stops new lockfiles resolving to it. So the engine's verdict on a core
release comes **before** core publishes, not after, and only the engine can give it.
dpp-core has no node, no database and no passports an earlier release stored. The
0.15.0 upgrade defect came in exactly this way: core 0.22.0's lens read a stored `gtin`
as a `productIdentifier`, every core suite passed, and a node upgraded over passports
published before the repin could no longer change their status.

1. **The previous engine release is captured.** Its upgrade fixture is committed (see
   *After tagging*), so the repin is tested upgrading from what operators actually run.
2. **The repin branch builds against the core release commit.** It moves the pins in
   `Cargo.toml`, `fuzz/Cargo.toml` and the plugin SDK ABI guest
   (`crates/dpp-plugin-host/tests/fixtures/abi-echo/Cargo.toml`), adapts to every break
   core's CHANGELOG lists, and is developed with `just core-local`.
3. **The candidate run is green.** Push the repin branch to
   `core-candidate/<commit>`, where `<commit>` is the full hash of the core release
   commit: `git push origin HEAD:core-candidate/<commit>`. That starts
   `.github/workflows/core-candidate.yml`, and the branch is deleted afterwards. It
   refuses a commit that is on no branch of core. It runs `just lint`,
   `just test` and `just test-integration` against that commit, including
   `operator_paths.rs`, which upgrades every captured release's database, and the plugin
   SDK ABI test against a guest built with the candidate's SDK. A red run
   stops the core release; the fix goes into core before it publishes.
4. **Core publishes**, on the maintainer's word.
5. **The repin drops the patch.** It relocks from crates.io, `just check` and CI pass with
   `--locked`, and it merges like any other pull request.

## Hotfixes

1. Branch `fix/<description>` from the release tag.
2. Fix it, with a test.
3. Merge to `main` through a pull request.
4. Tag the next patch version; its `release.yml` run publishes the images.

## Refreshing the trust anchor

The node verifies the EU list of trusted lists against certificates named in an Official
Journal notice, whose digests are compiled in. When the Commission changes those
certificates, the fix is a release, and it is urgent: they normally change in a *pivot*
list of trusted lists, with no new notice, and the former ones are kept usable for 15
days after it. A new notice is the exceptional route.

`supersededBy` on `GET /vault/api/v1/seal` names the pivot or the notice on any node that
refreshes trusted lists. A test in `dpp-seal` also starts failing 90 days before the
certificate now signing the list expires (17 November 2027), so that the change is
expected.

1. Get the new digests.
   - **From a notice:** save it from the browser, as PDF, HTML or text, and run
     `just lotl-anchor <file>`. It prints the digests only if the certificates in the
     notice match the digests the notice prints.
   - **From a pivot:** it prints no digests, so its signature is what vouches for it.
     Check that `verify_lotl` accepts the pivot against the anchor now pinned, and only
     then take the certificates it lists in its pointer to itself (territory `EU`).
2. In `crates/dpp-seal/src/trustlist/anchor.rs`, replace these together:
   - the digests and the date;
   - `publication_uri`, with what the digests came from: the notice's ELI, or the pivot's
     URL exactly as the list of trusted lists gives it. The node compares the list with
     this, so a pin taken from a pivot that still names the notice reads as superseded;
   - `notice_celex`, only if there is a new notice. After a pivot it stays;
   - `location`, if the publication moves the list. The node fetches from it.
3. Refresh `eu-lotl.xml` and `eu-lotl-signing-cert.der` in
   `crates/dpp-seal/tests/fixtures/`, and the digest `scripts/lotl-anchor.test.sh` expects.
4. Say in the changelog what is pinned now and by when operators have to upgrade.

## Wasm plugins

Plugins are not distributed yet: no release carries plugin artefacts, and the images
ship none, so a product group without a plugin takes the passthrough path. Build a
plugin from `dpp-core`'s `plugins/`, sign it, and install it with `odal plugin install`.
Plugin versions are independent of the engine version.

## References

- [Versioning](VERSIONING.md)
- [Git workflow](GIT-STRATEGY.md)
- [Changelog](../../CHANGELOG.md)
