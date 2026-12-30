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
# 2. Every `FROM` that pulls an image is pinned by digest, `@sha256:<64 hex>`.
#    A tag can be moved to other content; a digest cannot, so the provenance
#    names what was built. A `FROM` pulls an image unless it names `scratch` or
#    an earlier stage, and an untagged name (`FROM debian`) pulls `latest`, so
#    it is an image too. Flags such as `--platform=` are read past, the keyword
#    is matched in any case, and a name built from a build argument
#    (`builder-${BUILD_MODE}`) must match an earlier stage or it is refused: the
#    script cannot tell which image it would pull. Any `rust` image names the
#    pinned channel, not only the builder.
# 3. Every `toolchain:` input in `.github/workflows/*.yml` is the pinned channel
#    or `nightly` (the jobs that need nightly-only features: rustdoc JSON,
#    cargo-fuzz). `stable` is refused. It installs a compiler the workspace
#    never uses, since the toolchain file overrides it, and rust-cache keys its
#    cache on that unused compiler, so every new stable release would throw
#    away every cache for nothing.
# 4. Every `cargo install` in a Dockerfile or a workflow names a `--version`.
#    `cargo auditable` wraps the release build, so without one the shipped binary
#    is built with whatever release was newest that day.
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

  # Stage names declared so far, lowercased: Docker matches them in any case.
  stages=()
  while IFS= read -r line; do
    # FROM [--flag=value ...] <image> [AS <name>]
    read -r -a words <<< "$line"
    i=1
    while [ "$i" -lt "${#words[@]}" ] && [[ "${words[$i]}" == --* ]]; do
      i=$((i + 1))
    done
    image="${words[$i]:-}"
    lower="${image,,}"
    keyword="${words[$((i + 1))]:-}"
    stage=""
    if [ "${keyword,,}" = "as" ]; then
      stage="${words[$((i + 2))]:-}"
      stage="${stage,,}"
    fi

    is_stage=false
    if [ "$lower" = "scratch" ]; then
      is_stage=true
    elif [[ "$lower" == *'$'* ]]; then
      # Every `${VAR}` or `$VAR` becomes a wildcard, then it has to match a stage.
      # A name that is nothing but arguments (`${BASE_IMAGE}`) matches every
      # stage as a wildcard and names nothing, so it never counts as one.
      pattern="$(printf '%s' "$lower" | sed -E 's/\$\{[^}]*\}|\$[a-z_][a-z0-9_]*/*/g')"
      [ -z "${pattern//\*/}" ] && pattern=""
      for known in ${pattern:+${stages[@]+"${stages[@]}"}}; do
        # shellcheck disable=SC2053 # the right side is a glob on purpose
        if [[ "$known" == $pattern ]]; then
          is_stage=true
          break
        fi
      done
      if [ "$is_stage" = false ]; then
        fail "$dockerfile: '$image' is built from a build argument and matches no earlier stage, so which image it pulls cannot be checked. Name the image, pinned by digest."
        is_stage=true
      fi
    else
      for known in ${stages[@]+"${stages[@]}"}; do
        if [ "$lower" = "$known" ]; then
          is_stage=true
          break
        fi
      done
    fi

    if [ "$is_stage" = false ]; then
      if [ -z "$image" ]; then
        fail "$dockerfile: cannot read the image in '$line'"
      elif ! printf '%s\n' "$image" | grep -qE '@sha256:[0-9a-f]{64}$'; then
        fail "$dockerfile: '$image' is not pinned by digest. Name a tag and its digest: FROM <image>:<tag>@sha256:<digest>"
      fi
      if [[ "$lower" =~ ^(docker\.io/)?(library/)?rust(:([^@]*))?(@|$) ]]; then
        tag="${BASH_REMATCH[4]}"
        if [ -z "$tag" ] || [ "${tag%%-*}" != "$pinned" ]; then
          fail "$dockerfile: '$image' names rust:$tag, but rust-toolchain.toml pins $pinned"
        fi
      fi
    fi

    [ -n "$stage" ] && stages+=("$stage")
  done < <(grep -iE '^[[:space:]]*FROM[[:space:]]' "$dockerfile")
done

workflows=(.github/workflows/*.yml)
for workflow in "${workflows[@]}"; do
  while IFS=: read -r lineno value; do
    # Quotes are YAML's delimiters, not part of the value: '1.100.1' is 1.100.1.
    value="$(printf '%s' "$value" | sed -E "s/^[[:space:]]*toolchain:[[:space:]]*//; s/[[:space:]]*(#.*)?\$//; s/^\"(.*)\"\$/\\1/; s/^'(.*)'\$/\\1/")"
    case "$value" in
      "$pinned" | nightly) ;;
      *) fail "$workflow:$lineno: toolchain '$value' is neither rust-toolchain.toml's $pinned nor nightly" ;;
    esac
  done < <(grep -nE '^[[:space:]]+toolchain:' "$workflow" || true)
done

for file in "${dockerfiles[@]}" "${workflows[@]}"; do
  while IFS=: read -r lineno line; do
    # A comment installs nothing, and a version named only in one pins nothing.
    code="$(printf '%s' "$line" | sed -E 's/(^|[[:space:]]+)#.*$//')"
    [[ "$code" == *"cargo install "* ]] || continue
    if ! grep -qE -- '--version[= ][0-9]+\.[0-9]+\.[0-9]+' <<< "$code"; then
      fail "$file:$lineno: 'cargo install' names no --version"
    fi
  done < <(grep -n 'cargo install ' "$file" || true)
done

if [ "$status" -eq 0 ]; then
  echo "toolchain-pin-check: every Dockerfile and workflow names $pinned, every base image is pinned by digest, and every cargo install names a version"
fi
exit "$status"
