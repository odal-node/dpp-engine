#!/usr/bin/env bash
# Self-test for scripts/toolchain-pin-check.sh.
#
# A gate nobody has watched fail is a gate nobody knows works. Each case builds
# a synthetic tree (the gate reads `rust-toolchain.toml`, `docker/` and
# `.github/workflows/` relative to TOOLCHAIN_PIN_ROOT) and asserts what it says.
# No network, no cargo.
#
# Each case's mutation is single-quoted on purpose: run_case evals it inside
# that case's own tree, where $DIGEST_A and $DIGEST_B expand.
# shellcheck disable=SC2016
set -euo pipefail

GATE="$(cd "$(dirname "$0")" && pwd)/toolchain-pin-check.sh"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

pass=0
fail=0

DIGEST_A="sha256:$(printf 'a%.0s' $(seq 1 64))"
DIGEST_B="sha256:$(printf 'b%.0s' $(seq 1 64))"

# A tree the gate must accept: the pinned channel everywhere, both bases pinned
# by digest, a nightly job, and stages that are not images.
scaffold() {
    local root="$1"
    mkdir -p "$root/docker" "$root/.github/workflows"
    printf '%s\n' '[toolchain]' 'channel = "1.100.1"' > "$root/rust-toolchain.toml"
    cat > "$root/docker/node.Dockerfile" <<EOF
ARG BUILD_MODE=published
FROM rust:1.100.1-slim-bookworm@$DIGEST_A AS builder-base
FROM builder-base AS builder-published
FROM builder-\${BUILD_MODE} AS builder
FROM debian:bookworm-slim@$DIGEST_B AS runtime
EOF
    cat > "$root/.github/workflows/ci.yml" <<'EOF'
jobs:
  a:
    steps:
      - uses: dtolnay/rust-toolchain@0000000000000000000000000000000000000000
        with:
          toolchain: 1.100.1
          components: clippy
  b:
    steps:
      - uses: dtolnay/rust-toolchain@0000000000000000000000000000000000000000
        with:
          toolchain: nightly
EOF
}

run_case() {
    local name="$1" expect="$2" mutate="$3"
    local root="$TMP/$name"
    scaffold "$root"
    ( cd "$root" && eval "$mutate" )
    if TOOLCHAIN_PIN_ROOT="$root" bash "$GATE" >/dev/null 2>&1; then
        got="accept"
    else
        got="reject"
    fi
    if [ "$got" = "$expect" ]; then
        echo "ok:   $name ($got)"
        pass=$((pass + 1))
    else
        echo "FAIL: $name — gate said $got, expected $expect"
        fail=$((fail + 1))
    fi
}

# The clean tree is accepted. Without this case the others would pass against a
# gate that rejects everything.
run_case "a_tree_that_names_one_compiler_is_accepted" accept "true"

# 1. The failure that happened once: the builder names another compiler.
run_case "a_builder_on_another_patch_is_refused" reject \
    'sed -i "s/rust:1.100.1-/rust:1.100.0-/" docker/node.Dockerfile'

# 2. The toolchain moves and the Dockerfile does not.
run_case "a_toolchain_bump_without_the_builder_is_refused" reject \
    'sed -i "s/1.100.1/1.100.2/" rust-toolchain.toml'

# 3. A base image by tag alone, builder or runtime.
run_case "a_builder_by_tag_alone_is_refused" reject \
    'sed -i "s/@$DIGEST_A//" docker/node.Dockerfile'
run_case "a_runtime_by_tag_alone_is_refused" reject \
    'sed -i "s/@$DIGEST_B//" docker/node.Dockerfile'

# 4. A truncated digest is not a digest.
run_case "a_short_digest_is_refused" reject \
    'sed -i "s/@$DIGEST_B/@sha256:bbbb/" docker/node.Dockerfile'

# 5. A workflow on `stable`, or on a different version.
run_case "a_workflow_on_stable_is_refused" reject \
    'sed -i "s/toolchain: 1.100.1/toolchain: stable/" .github/workflows/ci.yml'
run_case "a_workflow_on_another_version_is_refused" reject \
    'sed -i "s/toolchain: 1.100.1/toolchain: 1.99.0/" .github/workflows/ci.yml'

# 6. A quoted or commented pin is still the pin, in either YAML quote.
run_case "a_quoted_pin_with_a_comment_is_accepted" accept \
    "sed -i 's/toolchain: 1.100.1/toolchain: \"1.100.1\" # the pin/' .github/workflows/ci.yml"
run_case "a_single_quoted_pin_is_accepted" accept \
    "sed -i \"s/toolchain: 1.100.1/toolchain: '1.100.1'/\" .github/workflows/ci.yml"
run_case "a_single_quoted_pin_with_a_comment_is_accepted" accept \
    "sed -i \"s/toolchain: 1.100.1/toolchain: '1.100.1' # the pin/\" .github/workflows/ci.yml"
run_case "a_quoted_nightly_with_a_comment_is_accepted" accept \
    "sed -i \"s/toolchain: nightly/toolchain: 'nightly' # rustdoc JSON/\" .github/workflows/ci.yml"
run_case "a_single_quoted_other_version_is_refused" reject \
    "sed -i \"s/toolchain: 1.100.1/toolchain: '1.99.0'/\" .github/workflows/ci.yml"

# 7. A Dockerfile the pattern cannot read is refused, not skipped.
run_case "an_unreadable_builder_line_is_refused" reject \
    'sed -i "s/ AS builder-base/ AS base/" docker/node.Dockerfile'

# 8. An untagged image is an image (`latest`), not a stage, with or without a
#    flag before it, and in either case of the keyword.
run_case "an_untagged_image_is_refused" reject \
    'sed -i "s/^FROM debian:bookworm-slim@$DIGEST_B/FROM debian/" docker/node.Dockerfile'
run_case "a_flagged_image_by_tag_alone_is_refused" reject \
    'sed -i "s/^FROM debian:bookworm-slim@$DIGEST_B/FROM --platform=linux\/amd64 debian:bookworm-slim/" docker/node.Dockerfile'
run_case "a_flagged_untagged_image_is_refused" reject \
    'sed -i "s/^FROM debian:bookworm-slim@$DIGEST_B/FROM --platform=linux\/amd64 debian/" docker/node.Dockerfile'
run_case "a_flagged_image_by_digest_is_accepted" accept \
    'sed -i "s/^FROM debian:/FROM --platform=linux\/amd64 debian:/" docker/node.Dockerfile'
run_case "a_lowercase_from_by_tag_alone_is_refused" reject \
    'sed -i "s/^FROM debian:bookworm-slim@$DIGEST_B/from debian:bookworm-slim/" docker/node.Dockerfile'

# 9. A stage is not an image, however it is spelled; a build argument that
#    matches no stage could be any image, so it is refused.
run_case "scratch_and_a_stage_in_another_case_are_accepted" accept \
    'printf "%s\n" "FROM scratch AS empty" "FROM Builder-Base AS again" >> docker/node.Dockerfile'
run_case "an_image_named_by_a_build_argument_is_refused" reject \
    'printf "%s\n" "FROM \${BASE_IMAGE} AS extra" >> docker/node.Dockerfile'

# 10. A second rust image on another compiler, even pinned by digest.
run_case "a_second_rust_image_on_another_compiler_is_refused" reject \
    'printf "%s\n" "FROM rust:1.99.0-slim-bookworm@$DIGEST_A AS tools" >> docker/node.Dockerfile'
run_case "a_rust_image_without_a_tag_is_refused" reject \
    'printf "%s\n" "FROM rust@$DIGEST_A AS tools" >> docker/node.Dockerfile'

# 11. A tool installed without a version is whatever was newest that day.
run_case "an_image_tool_without_a_version_is_refused" reject \
    'printf "%s\n" "RUN cargo install cargo-auditable --locked" >> docker/node.Dockerfile'
run_case "an_image_tool_with_a_version_is_accepted" accept \
    'printf "%s\n" "RUN cargo install cargo-auditable --locked --version 0.7.8" >> docker/node.Dockerfile'
run_case "a_workflow_tool_without_a_version_is_refused" reject \
    'printf "%s\n" "      - run: cargo install cargo-fuzz --locked" >> .github/workflows/ci.yml'
run_case "a_version_only_in_a_comment_is_refused" reject \
    'printf "%s\n" "      - run: cargo install cargo-fuzz # --version 0.13.2" >> .github/workflows/ci.yml'
run_case "an_install_in_a_comment_is_accepted" accept \
    'printf "%s\n" "      # \`cargo install cargo-audit\` built the newest" >> .github/workflows/ci.yml'

echo
echo "$pass passed, $fail failed"
[ "$fail" -eq 0 ]
