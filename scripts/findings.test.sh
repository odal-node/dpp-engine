#!/usr/bin/env bash
# Self-test for scripts/findings.sh.
#
# It runs on red nights only, so a mistake in it would show when a finding is
# published or lost. What has to hold: a failing command's output stays out of the
# log, the holder of the private key gets all of it back, nobody else does, and the
# committed key can be encrypted for.
set -euo pipefail

FINDINGS="$(cd "$(dirname "$0")" && pwd)/findings.sh"
TMP="$(mktemp -d)"
home="$TMP/gpg"
cleanup() {
  gpgconf --homedir "$home" --kill all 2>/dev/null || true
  rm -rf "$TMP"
}
trap cleanup EXIT

fail() {
  echo "FAIL: $1" >&2
  exit 1
}

# A key for this test, whose private half is here.
mkdir -m 700 "$home"
gpg --homedir "$home" --batch --quiet --passphrase '' \
  --quick-generate-key 'findings self-test' default default never 2>/dev/null
gpg --homedir "$home" --armor --export > "$TMP/key.asc"

# A command that passes is shown.
shown="$(bash "$FINDINGS" run "$TMP/passed" echo 'all well')"
[ "$shown" = 'all well' ] || fail "a passing command's output is not shown: $shown"

# One that fails is not, on either stream, and its exit status is kept.
status=0
shown="$(bash "$FINDINGS" run "$TMP/found" \
  bash -c 'echo the-input; echo the-place >&2; exit 77' 2>&1)" || status=$?
[ "$status" -eq 77 ] || fail "exit status 77 became $status"
case "$shown" in
  *the-input* | *the-place*) fail "a failing command's output is in the log: $shown" ;;
  *'exit 77'*) ;;
  *) fail "the log does not say that the command failed: $shown" ;;
esac

# The holder of the key gets it back, with the files beside it.
mkdir "$TMP/found/artifacts"
printf '\000\377' > "$TMP/found/artifacts/crash-1"
FINDINGS_KEY="$TMP/key.asc" bash "$FINDINGS" seal "$TMP/found" "$TMP/sealed"
if grep -qa 'the-input' "$TMP/sealed"; then fail "the packed file can be read without the key"; fi
mkdir "$TMP/read"
gpg --homedir "$home" --batch --quiet --decrypt "$TMP/sealed" 2>/dev/null | tar -C "$TMP/read" -xz
diff -r "$TMP/found" "$TMP/read" || fail "what comes back is not what was packed"
grep -q 'the-input' "$TMP/read/run.log" || fail "the output was not kept"

# Nothing is left to upload when it cannot be encrypted.
for key in "$TMP/no-such-key" /dev/null; do
  if FINDINGS_KEY="$key" bash "$FINDINGS" seal "$TMP/found" "$TMP/unsealed" 2>/dev/null; then
    fail "packed without a key ($key)"
  fi
  [ ! -e "$TMP/unsealed" ] || fail "a file is left that was not encrypted ($key)"
done
if FINDINGS_KEY="$TMP/key.asc" bash "$FINDINGS" seal "$TMP/none" "$TMP/unsealed" 2>/dev/null; then
  fail "packed a directory that does not exist"
fi

# The committed key, as the nightly runs use it.
bash "$FINDINGS" seal "$TMP/found" "$TMP/for-the-maintainer" ||
  fail ".github/findings-key.asc cannot be encrypted for"
[ -s "$TMP/for-the-maintainer" ] || fail "nothing was encrypted for the committed key"

echo "findings.sh: every case holds"
