#!/usr/bin/env bash
# Fail when anything names a Rust compiler other than the one
# `rust-toolchain.toml` pins, or names a base image by tag alone.
#
# # What it checks
#
# 1. Every `docker/*.Dockerfile` builder (`FROM rust:<version>-slim-bookworm`)
#    uses exactly the channel `rust-toolchain.toml` pins. The toolchain file is
#    kept out of the image build context, so that FROM line is the whole truth
#    about the shipped compiler: the images once named `rust:1.98` while
#    compiling with 1.96, and the provenance attestation recorded a base image
#    whose compiler built nothing.
# 2. Every `FROM` that pulls an image (one with a `:` in it, as opposed to an
#    earlier stage) is pinned by digest, `@sha256:<64 hex>`. A tag can be moved
#    to other content; a digest cannot, so the provenance names what was built.
# 3. Every `toolchain:` input in `.github/workflows/*.yml` is the pinned channel
#    or `nightly` (the jobs that need nightly-only features: rustdoc JSON,
#    cargo-fuzz). `stable` is refused. It installs a compiler the workspace
#    never uses, since the toolchain file overrides it, and rust-cache keys its
#    cache on that unused compiler, so every new stable release would throw
#    away every cache for nothing.
#
# The channel is the newest patch of the series the workspace stays on; see the
# comment in `rust-toolchain.toml`.
set -euo pipefail

ROOT="${TOOLCHAIN_PIN_ROOT:-$(cd "$(dirname "$0")/.." && pwd)}"
cd "$ROOT"

status=0
fail() {
  echo "ERROR: $*" >&2
  status=1
}

pinned="$(sed -n 's/^channel *= *"\([^"]*\)".*/\1/p' rust-toolchain.toml)"
if [ -z "$pinned" ]; then
  echo "ERROR: could not read the channel from rust-toolchain.toml; the pattern in this script no longer matches the file" >&2
  exit 1
fi

shopt -s nullglob
dockerfiles=(docker/*.Dockerfile)
if [ "${#dockerfiles[@]}" -eq 0 ]; then
  fail "no docker/*.Dockerfile found; the pattern in this script no longer matches the tree"
fi

for dockerfile in "${dockerfiles[@]}"; do
  builder="$(sed -n 's/^FROM rust:\([^@ ]*\)-slim-bookworm\(@sha256:[0-9a-f]\{64\}\)\{0,1\} AS builder-base$/\1/p' "$dockerfile")"
  if [ -z "$builder" ]; then
    fail "$dockerfile: no 'FROM rust:<version>-slim-bookworm AS builder-base' line; the pattern in this script no longer matches the file"
  elif [ "$builder" != "$pinned" ]; then
    fail "$dockerfile: the builder is rust:$builder but rust-toolchain.toml pins $pinned. Move both together."
  fi

  while IFS= read -r line; do
    image="$(printf '%s\n' "$line" | awk '{print $2}')"
    case "$image" in
      *:*) ;;
      *) continue ;;
    esac
    if ! printf '%s\n' "$image" | grep -qE '@sha256:[0-9a-f]{64}$'; then
      fail "$dockerfile: '$image' is pinned by tag alone. Add its digest: FROM $image@sha256:<digest>"
    fi
  done < <(grep -E '^FROM ' "$dockerfile")
done

workflows=(.github/workflows/*.yml)
for workflow in "${workflows[@]}"; do
  while IFS=: read -r lineno value; do
    value="$(printf '%s' "$value" | sed -E 's/^[[:space:]]*toolchain:[[:space:]]*//; s/[[:space:]]*(#.*)?$//; s/^"(.*)"$/\1/')"
    case "$value" in
      "$pinned" | nightly) ;;
      *) fail "$workflow:$lineno: toolchain '$value' is neither rust-toolchain.toml's $pinned nor nightly" ;;
    esac
  done < <(grep -nE '^[[:space:]]+toolchain:' "$workflow" || true)
done

if [ "$status" -eq 0 ]; then
  echo "toolchain-pin-check: every Dockerfile and workflow names $pinned, and every base image is pinned by digest"
fi
exit "$status"
