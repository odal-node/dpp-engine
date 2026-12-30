#!/usr/bin/env bash
# No API key, webhook secret, signed token or private key is written into a file.
#
# A written one looks the same whether it was made up or leaked, to a reader and to
# a secret scanner. So a test makes its own when it runs: `cli/tests/helpers` and
# `cli/src/test_support.rs` for the CLI, the function that mints the real ones in
# `dpp-vault`, and a random value elsewhere. A test that needs a token only for its
# shape says so in the value.
#
# # What counts, in every file git tracks
#
# 1. An API key or a webhook secret: `odal_sk_`, `odal_ab_` or `whsec_` and four
#    characters more. A lookup prefix counts, since it is the start of a key.
# 2. A signed token: a base64url JSON header and a dot.
# 3. A private key: a PEM block, or the `d` member of a JWK.
#
# What it cannot see is a password: nothing about its shape says it is one. The
# key-store passphrases have a check of their own
# (`no-hardcoded-keystore-passphrases.sh`), and CodeQL reports a literal that
# reaches a key or a password.
#
# # What is exempt
#
# Only recorded output that no test can make again. Do not add a folder here to make
# a new test pass.
set -euo pipefail

ROOT="${WRITTEN_SECRETS_ROOT:-$(cd "$(dirname "$0")/.." && pwd)}"
cd "$ROOT"

# "<folder>|<why it cannot be made at run time>"
exempt=(
  "crates/dpp-node/tests/fixtures/upgrade/|databases and key stores as each release wrote them, for the upgrade tests; that release is what made them, and their keys belong to a node at 127.0.0.1"
  "crates/dpp-dal/tests/fixtures/passport_docs/|passports as the node stored them under each schema version, for the test that they still read; a mock signed them"
  "ops/demo/dossiers/|signed example dossiers, published with their issuer's public key to be verified as they are"
)

patterns=(
  '(odal_(sk|ab)_|whsec_)[A-Za-z0-9]{4,}'
  'eyJ[A-Za-z0-9_-]{8,}\.'
  '-----BEGIN [A-Z ]*PRIVATE KEY-----'
  '"d" *: *"[A-Za-z0-9_-]{20,}"'
)

arguments=()
for pattern in "${patterns[@]}"; do arguments+=(-e "$pattern"); done

excluded=()
for entry in "${exempt[@]}"; do
  folder="${entry%%|*}"
  if [ -z "$(git ls-files -- "$folder" | head -n 1)" ]; then
    echo "ERROR: '$folder' is exempt but holds no tracked file; remove the entry" >&2
    exit 1
  fi
  excluded+=(":(exclude)$folder")
done

# `git grep` answers 0 for a match, 1 for none, and anything else when it did not run.
found=0
git grep -nIoE "${arguments[@]}" -- . "${excluded[@]}" || found=$?
case "$found" in
  0)
    echo "ERROR: the lines above write a key or a token into a file. Make it when the test runs." >&2
    exit 1
    ;;
  1) echo "no-written-secrets: no key or token is written into a file" ;;
  *)
    echo "ERROR: the search did not run (git grep exited $found)" >&2
    exit 1
    ;;
esac
