# ── resolver.Dockerfile — the dpp-resolver image, published or local-core in ONE ─
# Two build modes, selected by the BUILD_MODE build-arg:
#   • published (default) — resolve dpp-* from crates.io. Used by
#     `docker compose up --build`, `just docker-resolver`, and CI (release.yml).
#   • local               — compile against the sibling ../dpp-core working tree
#     (pre-publish dev, when engine source uses core API not yet on crates.io).
#     Selected with `--build-arg BUILD_MODE=local` — see docker-compose.local.yml
#     / `just up-local` / `just docker-resolver-local`.
#
# Build context is the parent dir holding dpp-engine/ (and, for local mode,
# dpp-core/) as siblings. The published path never COPYs dpp-core, so CI can
# check out dpp-engine alone. The runtime stage is shared by both modes — edit
# it once and both images stay in lockstep.
#
# Builder is pinned to bookworm so the binary's glibc matches the bookworm-slim
# runtime below (rust:1.100-slim tracks newer Debian and would link glibc 2.38+).
#
# 🚨 The tag's Rust version MUST equal `rust-toolchain.toml`'s channel — see
# node.Dockerfile for why, for why the toolchain file is kept out of the build
# context, and for why both bases are pinned by digest.
# `scripts/toolchain-pin-check.sh` fails when they differ.
ARG BUILD_MODE=published

# ── Build deps shared by both modes ─────────────────────────────────────────────
FROM rust:1.100.1-slim-bookworm@sha256:e7e97f5b70b6b2ddad4aa07a235d2cf56863618ea254483aebf9e93fbac6f3bc AS builder-base
RUN apt-get update && apt-get install -y --no-install-recommends \
    pkg-config libssl-dev \
    && rm -rf /var/lib/apt/lists/*

# See node.Dockerfile for why: a plain Rust binary records nothing about its
# own dependencies, so a filesystem scan of this image would report the Debian
# base and none of the crates. `cargo auditable` embeds the Cargo.lock graph
# into the binary so scanners and `cargo audit bin` can recover it.
RUN cargo install cargo-auditable --locked --version 0.7.8
# See node.Dockerfile: the third-party notices shipped beside the binary.
RUN cargo install cargo-about --locked --version 0.9.2 --features cli
# See node.Dockerfile: splits the dependency build (cacher stage below) from
# the workspace-crate build, so a source-only change reuses the dependency
# layer instead of recompiling every dependency in release mode.
RUN cargo install cargo-chef --locked --version 0.1.78
WORKDIR /build
ENV RUSTC_WRAPPER=""
# See node.Dockerfile: the shipped binary carries no symbol table, and the
# `.dep-v0` section survives the strip.
ENV CARGO_PROFILE_RELEASE_STRIP=symbols

# ── published: dpp-* from crates.io; strip any local [patch.crates-io] override ──
# Never honour a developer's local dpp-core override — the sibling ../dpp-core
# isn't in this context. (.dockerignore already strips it; the rm is defensive.)
FROM builder-base AS planner-published
COPY dpp-engine/ dpp-engine/
WORKDIR /build/dpp-engine
RUN rm -f .cargo/config.toml
# See node.Dockerfile: the minimal skeleton that reproduces this dependency
# graph without the crate source, so the cacher stage's layer key is the
# recipe's content, not the source tree.
RUN cargo chef prepare --recipe-path recipe.json

FROM builder-base AS cacher-published
WORKDIR /build/dpp-engine
COPY --from=planner-published /build/dpp-engine/recipe.json recipe.json
# Same package and lockfile as the real build below, release profile, built
# from the recipe alone.
RUN cargo chef cook --release --locked -p dpp-resolver --recipe-path recipe.json

FROM cacher-published AS builder-published
# The commit `build_info` reports on `/metrics`. `.git` is not in the build context,
# so whoever builds passes it, and without it the binary says `unknown`.
ARG GIT_SHA
# Absolute, here and in builder-local: see node.Dockerfile. This stage inherits
# the cacher's WORKDIR, and a relative destination builds the stand-in crates.
COPY dpp-engine/ /build/dpp-engine/
WORKDIR /build/dpp-engine
RUN rm -f .cargo/config.toml
# `--locked`: the graph this embeds is the SBOM's crate list, so it must be the
# committed Cargo.lock — never one cargo quietly re-resolved in the builder.
RUN cargo auditable build --locked --release -p dpp-resolver
# Same package and lockfile as the build above; see node.Dockerfile for why the
# fetch comes first and for the flags.
RUN cargo fetch --locked \
    && cargo about generate --frozen --fail -c docker/about.toml \
       --target "$(rustc -vV | sed -n 's/^host: //p')" \
       -m crates/dpp-resolver/Cargo.toml \
       -o /build/THIRD-PARTY-NOTICES docker/third-party-notices.hbs

# ── local: patch dpp-* to the sibling ../dpp-core source ─────────────────────────
FROM builder-base AS planner-local
# Sibling core checkout — the [patch.crates-io] paths below resolve into this.
# `prepare` runs `cargo metadata` internally, which must resolve the patched
# graph too, so the sibling has to be present here as well as in the cacher.
COPY dpp-core/   dpp-core/
COPY dpp-engine/ dpp-engine/
# The committed example carries the [patch.crates-io] paths (../dpp-core/crates/*),
# which resolve to /build/dpp-core. Placing it at Cargo's discovery location makes
# Cargo pick it up regardless of host dev state (host config.toml is .dockerignore'd).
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
RUN cargo chef cook --release -p dpp-resolver --recipe-path recipe.json

FROM cacher-local AS builder-local
# The commit `build_info` reports on `/metrics`. `.git` is not in the build context,
# so whoever builds passes it, and without it the binary says `unknown`.
ARG GIT_SHA
COPY dpp-core/   /build/dpp-core/
COPY dpp-engine/ /build/dpp-engine/
COPY dpp-engine/.cargo/config.toml.example /build/dpp-engine/.cargo/config.toml
WORKDIR /build/dpp-engine
RUN cargo auditable build --release -p dpp-resolver
RUN cargo fetch \
    && cargo about generate --offline --fail -c docker/about.toml \
       --target "$(rustc -vV | sed -n 's/^host: //p')" \
       -m crates/dpp-resolver/Cargo.toml \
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
    ca-certificates libssl3 curl \
    && rm -rf /var/lib/apt/lists/*

# See node.Dockerfile: no setuid or setgid bit survives, apt and dpkg go, and
# `/var/lib/dpkg/status` stays for vulnerability scanners.
RUN find / -xdev -perm /6000 -type f -exec chmod a-s {} + \
    && rm -f /usr/bin/apt /usr/bin/apt-get /usr/bin/apt-cache /usr/bin/apt-cdrom \
             /usr/bin/apt-config /usr/bin/apt-key /usr/bin/apt-mark /usr/bin/dpkg /usr/bin/dpkg-* \
    && rm -rf /etc/apt /usr/lib/apt /var/cache/apt

# Fixed, non-zero uid/gid — and for the resolver this number is part of the
# deployment contract, not an implementation detail. The shipped compose mounts
# no volumes here, but a deployment that enables scan telemetry over mTLS
# bind-mounts a host PEM (SCAN_FLUSH_CLIENT_IDENTITY); that file is
# mode-restricted because it holds a private key, so its host owner must match
# this uid for the resolver to read it. A mismatch fails the resolver at boot,
# in build_scan_flush_client. Treat a change to 1000 as a breaking change for
# any deployment that mounts a credential in.
RUN groupadd --system --gid 1000 odal \
    && useradd --system --uid 1000 --gid odal --no-create-home --home-dir /nonexistent \
       --shell /usr/sbin/nologin odal

COPY --from=builder --chmod=755 /build/dpp-engine/target/release/dpp-resolver /usr/local/bin/dpp-resolver

# See node.Dockerfile. CI's image job fails without either file.
COPY dpp-engine/LICENSE /usr/share/licenses/odal-node/LICENSE
COPY --from=builder /build/THIRD-PARTY-NOTICES /usr/share/licenses/odal-node/THIRD-PARTY-NOTICES

USER odal

EXPOSE 8003

HEALTHCHECK --interval=10s --timeout=3s --retries=3 \
    CMD curl -sf http://localhost:8003/health || exit 1

ENTRYPOINT ["dpp-resolver"]
