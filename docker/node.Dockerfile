# ── node.Dockerfile — the dpp-node image, published or local-core in ONE file ───
# Two build modes, selected by the BUILD_MODE build-arg:
#   • published (default) — resolve dpp-* from crates.io. Used by
#     `docker compose up --build`, `just docker-node`, and CI (release.yml).
#   • local               — compile against the sibling ../dpp-core working tree
#     (pre-publish dev, when engine source uses core API not yet on crates.io).
#     Selected with `--build-arg BUILD_MODE=local` — see docker-compose.local.yml
#     / `just up-local` / `just docker-node-local`.
#
# Build context is the parent dir holding dpp-engine/ (and, for local mode,
# dpp-core/) as siblings. The published path never COPYs dpp-core, so CI can
# check out dpp-engine alone. The runtime stage is shared by both modes — edit
# it once and both images stay in lockstep.
#
# Builder is pinned to bookworm so the binary's glibc matches the bookworm-slim
# runtime below (rust:1.100-slim tracks newer Debian and would link glibc 2.38+).
#
# 🚨 The tag's Rust version MUST equal `rust-toolchain.toml`'s channel — the
# toolchain CI tests with; `scripts/toolchain-pin-check.sh` fails when they
# differ. The toolchain file is kept OUT of the build context (see
# node.Dockerfile.dockerignore), so the compiler is this digest-recorded base
# image's and nothing else: when the file was in the context, rustup quietly
# fetched the channel it names over the base image, and the images were built by
# a compiler neither the tag nor the provenance attestation named.
#
# Both base images are pinned by digest as well as tag: a tag can be moved to
# other content, a digest cannot, so the release's provenance names exactly
# what it was built from. Dependabot refreshes the debian digest in a reviewed
# PR. It ignores `rust`, which moves by hand with `rust-toolchain.toml`: take
# the new digest from the registry with the new tag.
ARG BUILD_MODE=published

# ── Build deps shared by both modes ─────────────────────────────────────────────
FROM rust:1.100.1-slim-bookworm@sha256:e7e97f5b70b6b2ddad4aa07a235d2cf56863618ea254483aebf9e93fbac6f3bc AS builder-base
WORKDIR /build
ENV RUSTC_WRAPPER=""
# The shipped binary carries no symbol table. It names every internal function
# and module, which is no use to an operator and a map to anyone else, and it is
# about a quarter of the file. Panics still print their message and source
# location; a backtrace loses the function names. The `.dep-v0` section that
# `cargo auditable` adds below is not a symbol and survives, which CI checks.
ENV CARGO_PROFILE_RELEASE_STRIP=symbols

# A Rust binary carries no record of what went into it. Scanning this image
# with syft or trivy finds the Debian packages in the runtime stage and **zero**
# of the crates the binary was built from — so an image SBOM would be accurate
# about the base layer and silent about the application, which is the half that
# matters. `cargo auditable` embeds the dependency graph from Cargo.lock into
# the binary itself, so the scanner recovers it and `cargo audit bin` can read
# it straight out of a shipped image. It changes no code: the crate list lands
# in its own section and the program is byte-for-byte the same otherwise.
RUN cargo install cargo-auditable --locked --version 0.7.8

# The image ships statically linked crates under MIT, Apache-2.0, BSD and
# similar licences, whose notices must travel with the binary. `cargo about`
# writes them all into one file from the graph the binary is built from; see
# docker/about.toml. Pinned, because its config format and install flags have
# changed between releases, and a moved default would break every image build.
RUN cargo install cargo-about --locked --version 0.9.2 --features cli

# Splits the dependency build from the workspace-crate build (see the planner
# and cacher stages below): any change to source that leaves every Cargo.toml
# and Cargo.lock untouched then invalidates only the final stage's layer, not
# the one that recompiles every dependency in release mode. Pinned for the same
# reason as cargo-about: a new release can change what `prepare` writes or what
# `cook` accepts, and the image build should move only when this line does.
RUN cargo install cargo-chef --locked --version 0.1.78

# ── published: dpp-* from crates.io; strip any local [patch.crates-io] override ──
# Never honour a developer's local dpp-core override — it points at a sibling
# ../dpp-core that isn't in this context. (.dockerignore already strips it; the
# rm is belt-and-suspenders.)
FROM builder-base AS planner-published
COPY dpp-engine/ dpp-engine/
WORKDIR /build/dpp-engine
RUN rm -f .cargo/config.toml
# `prepare` reads the workspace's manifests and lockfile and writes the
# minimal skeleton (Cargo.toml/Cargo.lock plus dummy source) that reproduces
# the same dependency graph without the actual crate source — the thing the
# next stage's layer key is allowed to depend on.
RUN cargo chef prepare --recipe-path recipe.json

FROM builder-base AS cacher-published
WORKDIR /build/dpp-engine
COPY --from=planner-published /build/dpp-engine/recipe.json recipe.json
# Builds every dependency this feature set needs, release profile, from the
# recipe alone. This layer's cache key is the recipe's content — a manifest or
# Cargo.lock change — not the source tree, so an ordinary source change below
# reuses it instead of recompiling every dependency.
#
# Same package, features and lockfile as the real build below, so the two
# resolve to one dependency graph and the second build's `cargo auditable`
# step relinks only the workspace crates, not the dependencies this already
# compiled.
RUN cargo chef cook --release --locked -p dpp-node --features s3 --recipe-path recipe.json

FROM cacher-published AS builder-published
# The commit `build_info` reports on `/metrics`. `.git` is not in the build context,
# so whoever builds passes it, and without it the binary says `unknown`.
ARG GIT_SHA
# An absolute destination, here and in builder-local. This stage inherits the
# cacher's WORKDIR, /build/dpp-engine, so `COPY dpp-engine/ dpp-engine/` would
# land the source in /build/dpp-engine/dpp-engine, where cargo never looks. The
# build below would then compile the recipe's stand-in crates, which are empty
# and versioned 0.0.1, into a binary that does nothing.
COPY dpp-engine/ /build/dpp-engine/
WORKDIR /build/dpp-engine
RUN rm -f .cargo/config.toml
# `s3` is off by default (object storage is an optional deployment
# dependency); the image opts in so the ESPR Art. 10(4) back-up copy and continuity snapshots
# work out of the box. This is the artefact operators run — any claim about
# what the shipped binary contains must be checked against *this* feature
# set, not against a bare `cargo build`.
#
# `--locked`: the graph `cargo auditable` embeds is the SBOM's crate list, so
# it must be the committed Cargo.lock — never one cargo quietly re-resolved in
# the builder. (Not in the local stage below: its [patch] onto ../dpp-core
# changes the lock by design.)
RUN cargo auditable build --locked --release -p dpp-node --features s3
# The notice covers the same package, features and lockfile as the build above.
#
# `cargo about` reads `cargo metadata`, which resolves the graph for every
# platform and so needs crates the build above never downloaded (Android- and
# Windows-only ones). `cargo fetch --locked` downloads exactly what Cargo.lock
# names, checksummed; after it, `--frozen` keeps the notice to those sources
# with no further network and no re-resolution. `--target` is the builder's own
# triple, so the notice lists the crates compiled into this image and not the
# ones another platform would link. `--fail` stops the build on a licence it
# cannot read rather than leaving that crate out.
RUN cargo fetch --locked \
    && cargo about generate --frozen --fail -c docker/about.toml \
       --target "$(rustc -vV | sed -n 's/^host: //p')" \
       -m crates/dpp-node/Cargo.toml --features s3 \
       -o /build/THIRD-PARTY-NOTICES docker/third-party-notices.hbs

# ── local: patch dpp-* to the sibling ../dpp-core source ─────────────────────────
FROM builder-base AS planner-local
# Sibling core checkout — the [patch.crates-io] paths below resolve into this.
# `cargo metadata`, which `prepare` runs internally, must resolve the patched
# graph too, so the sibling has to be present here as well as in the cacher.
COPY dpp-core/   dpp-core/
COPY dpp-engine/ dpp-engine/
# The committed example carries the [patch.crates-io] paths (../dpp-core/crates/*);
# placing it at Cargo's discovery location makes the deps resolve to /build/dpp-core
# regardless of host dev state (the host's own .cargo/config.toml is excluded from
# the context via .dockerignore, so this is deterministic).
COPY dpp-engine/.cargo/config.toml.example /build/dpp-engine/.cargo/config.toml
WORKDIR /build/dpp-engine
RUN cargo chef prepare --recipe-path recipe.json

FROM builder-base AS cacher-local
# The recipe's manifests still carry the [patch] paths, so `cook` needs the
# same sibling tree the planner read them against.
COPY dpp-core/ dpp-core/
WORKDIR /build/dpp-engine
COPY --from=planner-local /build/dpp-engine/recipe.json recipe.json
# As below, without `--locked`: the [patch] changes the lock by design.
RUN cargo chef cook --release -p dpp-node --features s3 --recipe-path recipe.json

FROM cacher-local AS builder-local
# The commit `build_info` reports on `/metrics`. `.git` is not in the build context,
# so whoever builds passes it, and without it the binary says `unknown`.
ARG GIT_SHA
COPY dpp-core/   /build/dpp-core/
COPY dpp-engine/ /build/dpp-engine/
COPY dpp-engine/.cargo/config.toml.example /build/dpp-engine/.cargo/config.toml
WORKDIR /build/dpp-engine
RUN cargo auditable build --release -p dpp-node --features s3
# As above, without `--locked`: the [patch] changes the lock by design.
RUN cargo fetch \
    && cargo about generate --offline --fail -c docker/about.toml \
       --target "$(rustc -vV | sed -n 's/^host: //p')" \
       -m crates/dpp-node/Cargo.toml --features s3 \
       -o /build/THIRD-PARTY-NOTICES docker/third-party-notices.hbs

# Select the active builder from BUILD_MODE; only the chosen stage is built.
FROM builder-${BUILD_MODE} AS builder

# ── Runtime stage (shared by both build modes) ──────────────────────────────────
FROM debian:bookworm-slim@sha256:8fc23199a66929a35c183c2592c022cd5a99f07fd512fc0e1b9cee4b7329fe2c AS runtime

# `upgrade` pulls whatever Debian security patches exist for bookworm-slim's
# packages as of build time, ahead of the base tag's next upstream rebuild —
# this is what actually moves the vulnerability-scan needle on the published
# image (the builder stage's CVEs never ship; only this runtime stage does).
RUN apt-get update && apt-get upgrade -y && apt-get install -y --no-install-recommends \
    ca-certificates curl \
    && rm -rf /var/lib/apt/lists/*

# Nothing in the running image installs software or changes user, so the tools
# for both go once the packages are in. No file keeps a setuid or setgid bit, so
# code running as the service user cannot become anyone else through one, and
# apt and dpkg are removed. `/var/lib/dpkg/status` stays: vulnerability scanners
# read it to list this layer's Debian packages, and without it they would report
# none. CI's image job checks all three.
RUN find / -xdev -perm /6000 -type f -exec chmod a-s {} + \
    && rm -f /usr/bin/apt /usr/bin/apt-get /usr/bin/apt-cache /usr/bin/apt-cdrom \
             /usr/bin/apt-config /usr/bin/apt-key /usr/bin/apt-mark /usr/bin/dpkg /usr/bin/dpkg-* \
    && rm -rf /etc/apt /usr/lib/apt /var/cache/apt

# Fixed, non-zero uid/gid — no host user correspondence needed since the
# published deployment path only ever binds named Docker volumes, never a host
# bind-mount. The home is `/nonexistent`: the service needs none, and `useradd`'s
# default would name a home directory that is not there.
RUN groupadd --system --gid 1000 odal \
    && useradd --system --uid 1000 --gid odal --no-create-home --home-dir /nonexistent \
       --shell /usr/sbin/nologin odal

COPY --from=builder --chmod=755 /build/dpp-engine/target/release/dpp-node /usr/local/bin/dpp-node

# The engine's own licence, Additional Use Grant included, and the notices of
# every third-party crate in the binary. CI's image job fails without either.
COPY dpp-engine/LICENSE /usr/share/licenses/odal-node/LICENSE
COPY --from=builder /build/THIRD-PARTY-NOTICES /usr/share/licenses/odal-node/THIRD-PARTY-NOTICES

# /data holds the encrypted signing key store (KEY_STORE_PATH is set relative,
# so it resolves against WORKDIR below) on the `node-data` volume; /plugins
# holds Wasm plugins on `node-plugins`. Both are chowned *before* VOLUME so
# Docker seeds each named volume's first-creation content with the right
# ownership instead of root:root.
RUN mkdir -p /data /plugins && chown -R odal:odal /data /plugins
VOLUME ["/data", "/plugins"]
WORKDIR /data

USER odal

ENV PORT=8000 \
    LOG_LEVEL=info \
    PLUGINS_DIR=/plugins

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD curl -f http://localhost:8000/health || exit 1

ENTRYPOINT ["dpp-node"]
