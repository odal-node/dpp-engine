#!/usr/bin/env bash
# Self-test for scripts/no-hardcoded-keystore-passphrases.sh.

set -euo pipefail

GATE="$(dirname "$0")/no-hardcoded-keystore-passphrases.sh"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

pass=0
fail=0

ok() {
    echo "ok:   $1"
    pass=$((pass + 1))
}

bad() {
    echo "FAIL: $1"
    fail=$((fail + 1))
}

if bash "$GATE" > /dev/null 2>&1; then
    ok "the committed workspace passes the gate"
else
    bad "the committed workspace is rejected by its own gate"
fi

if grep -Eq '(^|[[:space:]])python([0-9.]*)?([[:space:]]|$)' "$GATE"; then
    bad "the gate still invokes Python"
else
    ok "the gate has no Python runtime dependency"
fi

# Exercise the exact script copied into a minimal workspace, not a separate
# approximation of its scanning logic.
mkdir -p "$TMP/repo/scripts" "$TMP/repo/crates/dpp-test/src" "$TMP/repo/crates/dpp-test/tests" "$TMP/repo/cli/src"
cp "$GATE" "$TMP/repo/scripts/"
printf '%s\n' \
    'use dpp_crypto::keystore::KeyStore;' \
    'fn fixture(path: &std::path::Path, passphrase: &str) {' \
    '    let _ = KeyStore::create(path.join("keystore.json"), passphrase);' \
    '}' \
    '// KeyStore::open(path, "not-a-passphrase");' \
    > "$TMP/repo/crates/dpp-test/src/lib.rs"
printf '%s\n' \
    'use dpp_crypto::keystore::KeyStore;' \
    'fn fixture(path: &std::path::Path, passphrase: &str) {' \
    '    let _ = KeyStore::open(path, passphrase);' \
    '    let _ = KeyStore::open(path, &std::env::var("KEY_STORE_PASSPHRASE")?);' \
    '}' \
    > "$TMP/repo/cli/src/main.rs"

if bash "$TMP/repo/scripts/no-hardcoded-keystore-passphrases.sh" > /dev/null 2>&1; then
    ok "dynamic passphrases and commented examples are accepted"
else
    bad "a clean workspace with dynamic passphrases was rejected"
fi

# These are deliberately fake scanner inputs; none of the calls are executed.
printf '%s\n' 'let _ = KeyStore::create(path, "fixture-literal");' \
    > "$TMP/repo/crates/dpp-test/tests/literal.rs"
printf '%s\n' 'let _ = KeyStore::open(path, r#"fixture-literal"#);' \
    > "$TMP/repo/cli/literal.rs"
printf '%s\n' 'let _ = KeyStore::open(test_path::<u8, u16>(), "generic-literal");' \
    > "$TMP/repo/crates/dpp-test/tests/generic.rs"
printf '%b\n' \
    'fn fixture<\047a>(path: &\047a std::path::Path) {' \
    '    let _ = KeyStore::open(path, "fixture\047s-literal");' \
    '}' \
    > "$TMP/repo/crates/dpp-test/tests/lifetime.rs"
output=""
rc=0
output="$(bash "$TMP/repo/scripts/no-hardcoded-keystore-passphrases.sh" 2>&1)" || rc=$?
if [ "$rc" -eq 1 ] && [[ "$output" == *"KeyStore::create"* && "$output" == *"cli/literal.rs"* && "$output" == *"generic.rs"* && "$output" == *"lifetime.rs"* ]]; then
    ok "literal passphrases are caught across raw strings, lifetimes, and turbofish calls"
else
    bad "planted literal passphrases exited $rc or a raw-string, lifetime, or turbofish case was missed"
fi

rm -f "$TMP/repo/crates/dpp-test/tests/literal.rs" \
    "$TMP/repo/crates/dpp-test/tests/generic.rs" \
    "$TMP/repo/crates/dpp-test/tests/lifetime.rs" \
    "$TMP/repo/cli/literal.rs"
if bash "$TMP/repo/scripts/no-hardcoded-keystore-passphrases.sh" > /dev/null 2>&1; then
    ok "removing the planted calls makes the gate green again"
else
    bad "the gate stays red after the planted calls are removed"
fi

rm -rf "$TMP/repo/crates" "$TMP/repo/cli"
rc=0
bash "$TMP/repo/scripts/no-hardcoded-keystore-passphrases.sh" > /dev/null 2>&1 || rc=$?
if [ "$rc" -eq 2 ]; then
    ok "a missing scan scope exits 2 rather than passing"
else
    bad "a missing scan scope exited $rc, not 2"
fi

echo
echo "$pass passed, $fail failed"
[ "$fail" -eq 0 ]