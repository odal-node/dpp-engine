#!/usr/bin/env bash
# No API key, webhook secret, signed token or private key is written into a file.
#
# A written one looks the same whether it was made up or leaked, to a reader and to
# a secret scanner. So a test makes its own when it runs: `cli/tests/helpers` and
# `cli/src/test_support.rs` for the CLI, the function that mints the real ones in
# `dpp-vault`, and a random value elsewhere. A test that needs a token only for its
# shape says so in the value.
#
# # What counts, in every file git tracks, a binary one too
#
# 1. An API key or a webhook secret: `odal_sk_`, `odal_ab_` or `whsec_` and four
#    characters more. A lookup prefix counts, since it is the start of a key.
# 2. A signed token: a base64url JSON header and a dot. White space after the brace of
#    the header changes its first letters, and it is a header all the same.
# 3. A private key: a PEM block, or the `d` member of a JWK. Its quotes may be escaped,
#    as in a string, and its value may be on a later line.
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

# What a JSON header begins with in base64url: `{"` and a letter, or `{`, white space, and
# then white space or a quote.
header='(?:eyJ|(?:eyA|ew[ko0])[giJKN])'
patterns=(
  # A key is random bytes in base64url, so `-` and `_` can be in it from the first character.
  '(?:odal_(?:sk|ab)_|whsec_)[A-Za-z0-9_-]{4,}'
  "$header"'[A-Za-z0-9_-]{8,}\.'
  '-----BEGIN [A-Z ]*PRIVATE KEY-----'
  '\\*"d\\*"\s*:\s*\\*"[A-Za-z0-9_-]{20,}\\*"'
)

excluded=()
for entry in "${exempt[@]}"; do
  folder="${entry%%|*}"
  if [ -z "$(git ls-files -- "$folder" | head -n 1)" ]; then
    echo "ERROR: '$folder' is exempt but holds no tracked file; remove the entry" >&2
    exit 1
  fi
  excluded+=(":(exclude)$folder")
done

# Each file is read whole, since a key may be on another line than its name, and as bytes,
# since it may be in a binary file. A file deleted and not yet staged is passed over.
files=()
while IFS= read -r -d '' file; do
  if [ -f "$file" ]; then files+=("$file"); fi
done < <(git ls-files -z -- . "${excluded[@]}")
if [ "${#files[@]}" -eq 0 ]; then
  echo "ERROR: no file to search" >&2
  exit 1
fi

# grep answers 0 for a match, 1 for none, and anything else when it did not run.
found=0
LC_ALL=C grep -PzoaH -e "$(IFS='|' && echo "${patterns[*]}")" -- "${files[@]}" | tr '\0' '\n' || found=$?
case "$found" in
  0)
    echo "ERROR: the lines above write a key or a token into a file. Make it when the test runs." >&2
    exit 1
    ;;
  1) echo "no-written-secrets: no key or token is written into a file" ;;
  *)
    echo "ERROR: the search did not run (grep exited $found)" >&2
    exit 1
    ;;
esac
