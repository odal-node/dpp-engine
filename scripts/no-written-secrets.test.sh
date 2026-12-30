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

# run_case <name> <accept|reject> <file> <content>
run_case() {
  local name="$1" expect="$2" file="$3" content="$4"
  local root="$TMP/$name" got
  mkdir -p "$root/$UPGRADE" "$root/$DOSSIERS" "$root/$PASSPORTS" "$root/$(dirname "$file")"
  echo recorded > "$root/$UPGRADE/dump.sql"
  echo recorded > "$root/$DOSSIERS/one.json"
  echo recorded > "$root/$PASSPORTS/one.json"
  printf '%s\n' "$content" > "$root/$file"
  git -C "$root" init -q
  git -C "$root" add -A
  if WRITTEN_SECRETS_ROOT="$root" bash "$CHECK" > /dev/null 2>&1; then got=accept; else got=reject; fi
  if [ "$got" = "$expect" ]; then
    echo "ok:   $name ($got)"
    pass=$((pass + 1))
  else
    echo "FAIL: $name: the check said $got, expected $expect"
    fail=$((fail + 1))
  fi
}

# Without these two the others would pass against a check that refuses everything.
run_case "a_generated_key_is_accepted" accept cli/tests/a.rs 'format!("odal_sk_{}", id.simple())'
run_case "a_key_cut_short_in_a_document_is_accepted" accept docs/a.md 'It shows `odal_sk_ab…`, or `odal_sk_...`.'

run_case "an_api_key_is_refused" reject cli/tests/a.rs "let key = \"$api_key\";"
run_case "a_short_made_up_key_is_refused" reject cli/tests/a.rs "let key = \"odal_sk""_test\";"
run_case "a_webhook_secret_is_refused" reject crates/a/src/lib.rs "secret: \"$webhook_secret\","
run_case "a_signed_token_is_refused" reject crates/a/src/lib.rs "let jws = \"$token\";"
run_case "a_header_with_a_made_up_signature_is_refused" reject crates/a/src/lib.rs "\"${token%%.*}..sig\""
run_case "a_pem_private_key_is_refused" reject docker/key.pem "$pem"
run_case "a_jwk_private_key_is_refused" reject crates/a/tests/key.json "$jwk"
run_case "a_key_in_a_document_is_refused" reject docs/a.md "Use $api_key."

run_case "a_recorded_database_is_accepted" accept "$UPGRADE/v1/dump.sql" "$api_key $token"
run_case "a_recorded_passport_is_accepted" accept "$PASSPORTS/two.json" "$token"
run_case "a_signed_example_dossier_is_accepted" accept "$DOSSIERS/two.json" "$token"

# An exemption for a folder that is gone is refused.
root="$TMP/an_exemption_for_nothing_is_refused"
mkdir -p "$root/$DOSSIERS"
echo recorded > "$root/$DOSSIERS/one.json"
git -C "$root" init -q
git -C "$root" add -A
if WRITTEN_SECRETS_ROOT="$root" bash "$CHECK" > /dev/null 2>&1; then
  echo "FAIL: an_exemption_for_nothing_is_refused"
  fail=$((fail + 1))
else
  echo "ok:   an_exemption_for_nothing_is_refused (reject)"
  pass=$((pass + 1))
fi

echo
echo "$pass passed, $fail failed"
[ "$fail" -eq 0 ]
