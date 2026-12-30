#!/usr/bin/env bash
# Self-test for scripts/no-written-secrets.sh.
#
# Each case plants one thing in a small repository and asserts what the check says.
# The planted values are put together here from parts, or this file would hold what
# the check refuses.
set -euo pipefail

CHECK="$(cd "$(dirname "$0")" && pwd)/no-written-secrets.sh"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

pass=0
fail=0

UPGRADE=crates/dpp-node/tests/fixtures/upgrade
DOSSIERS=ops/demo/dossiers
PASSPORTS=crates/dpp-dal/tests/fixtures/passport_docs

b64url() { base64 -w0 | tr '+/' '-_' | tr -d '='; }

random="$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n')"
api_key="odal_sk""_$random"
webhook_secret="whsec""_$random"
token="$(printf '{"alg":"EdDSA"}' | b64url).$(printf '{}' | b64url).$random"
pem="-----BEGIN ""PRIVATE KEY-----"
jwk="$(printf '{ "%s": "%s" }' d "$random$random")"

# A repository in which every exempt folder holds a file, and one file is not exempt, at $1.
repository() {
  mkdir -p "$1/$UPGRADE" "$1/$DOSSIERS" "$1/$PASSPORTS"
  echo recorded > "$1/$UPGRADE/dump.sql"
  echo recorded > "$1/$DOSSIERS/one.json"
  echo recorded > "$1/$PASSPORTS/one.json"
  echo "# A project" > "$1/README.md"
  git -C "$1" init -q
}

# report <name> <accept|reject> <root>
report() {
  local got
  if WRITTEN_SECRETS_ROOT="$3" bash "$CHECK" > /dev/null 2>&1; then got=accept; else got=reject; fi
  if [ "$got" = "$2" ]; then
    echo "ok:   $1 ($got)"
    pass=$((pass + 1))
  else
    echo "FAIL: $1: the check said $got, expected $2"
    fail=$((fail + 1))
  fi
}

# run_case <name> <accept|reject> <file> <content>
run_case() {
  local root="$TMP/$1"
  repository "$root"
  mkdir -p "$root/$(dirname "$3")"
  printf '%s\n' "$4" > "$root/$3"
  git -C "$root" add -A
  report "$1" "$2" "$root"
}

# Without these the others would pass against a check that refuses everything.
run_case "a_generated_key_is_accepted" accept cli/tests/a.rs 'format!("odal_sk_{}", id.simple())'
run_case "a_key_cut_short_in_a_document_is_accepted" accept docs/a.md 'It shows `odal_sk_ab…`, or `odal_sk_...`.'
run_case "a_word_that_begins_like_a_header_is_accepted" accept docs/a.md 'Taken at the framework-level.'

run_case "an_api_key_is_refused" reject cli/tests/a.rs "let key = \"$api_key\";"
run_case "a_short_made_up_key_is_refused" reject cli/tests/a.rs "let key = \"odal_sk""_test\";"
run_case "a_key_that_begins_with_a_dash_is_refused" reject cli/tests/a.rs "let key = \"odal_sk""_-$random\";"
run_case "a_key_with_an_underscore_near_its_start_is_refused" reject cli/tests/a.rs "let key = \"odal_sk""_ab_$random\";"
run_case "a_webhook_secret_is_refused" reject crates/a/src/lib.rs "secret: \"$webhook_secret\","
run_case "a_signed_token_is_refused" reject crates/a/src/lib.rs "let jws = \"$token\";"
run_case "a_header_with_a_made_up_signature_is_refused" reject crates/a/src/lib.rs "\"${token%%.*}..sig\""
for space in ' ' $'\t' $'\n  ' $'\r\n'; do
  name="a_header_with_$(printf '%s' "$space" | od -An -tx1 | tr -d ' \n')_after_its_brace_is_refused"
  run_case "$name" reject crates/a/src/lib.rs "\"$(printf '{%s"alg":"EdDSA"}' "$space" | b64url).e30.$random\""
done
run_case "a_pem_private_key_is_refused" reject docker/key.pem "$pem"
run_case "a_jwk_private_key_is_refused" reject crates/a/tests/key.json "$jwk"
run_case "a_jwk_private_key_in_a_string_is_refused" reject crates/a/src/lib.rs "let jwk = \"${jwk//\"/\\\"}\";"
run_case "a_jwk_private_key_on_a_later_line_is_refused" reject crates/a/tests/key.json "${jwk/: /:$'\n\t'}"
run_case "a_key_in_a_document_is_refused" reject docs/a.md "Use $api_key."

run_case "a_recorded_database_is_accepted" accept "$UPGRADE/v1/dump.sql" "$api_key $token"
run_case "a_recorded_passport_is_accepted" accept "$PASSPORTS/two.json" "$token"
run_case "a_signed_example_dossier_is_accepted" accept "$DOSSIERS/two.json" "$token"

# A file that is not text is read as well.
root="$TMP/a_key_in_a_binary_file_is_refused"
repository "$root"
printf '\0%s\0' "$api_key" > "$root/key.bin"
git -C "$root" add -A
report "a_key_in_a_binary_file_is_refused" reject "$root"

# A file may be gone from the folder before its removal is staged.
root="$TMP/a_file_that_is_gone_is_passed_over"
repository "$root"
echo 'fn a() {}' > "$root/a.rs"
git -C "$root" add -A
rm "$root/a.rs"
report "a_file_that_is_gone_is_passed_over" accept "$root"

# An exemption for a folder that is gone is refused.
root="$TMP/an_exemption_for_nothing_is_refused"
repository "$root"
rm -r "${root:?}/$UPGRADE"
git -C "$root" add -A
report "an_exemption_for_nothing_is_refused" reject "$root"

echo
echo "$pass passed, $fail failed"
[ "$fail" -eq 0 ]
