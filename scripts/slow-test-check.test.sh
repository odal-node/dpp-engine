#!/usr/bin/env bash
# Self-test for scripts/slow-test-check.sh.
#
# Each case writes a JUnit file as a first run would leave it, and a stand-in for
# the command that runs tests again, then asserts what the gate says. No cargo:
# the stand-in records what it was asked for and writes the second run's JUnit.
#
# The two that matter: a test that was over only because the machine was busy
# passes, and a test that is really slow still fails.
set -euo pipefail

GATE="$(cd "$(dirname "$0")" && pwd)/slow-test-check.sh"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

pass=0
fail=0

ok() {
    echo "ok:   $1"
    pass=$((pass + 1))
}

not_ok() {
    echo "FAIL: $1"
    printf '%s\n' "$out" | sed 's/^/        /'
    fail=$((fail + 1))
}

# junit <file> <"suite name seconds">...
junit() {
    local file="$1" row suite name secs
    shift
    mkdir -p "$(dirname "$file")"
    {
        echo '<testsuites>'
        for row in "$@"; do
            read -r suite name secs <<< "$row"
            echo "<testcase name=\"$name\" classname=\"$suite\" time=\"$secs\">"
            echo '</testcase>'
        done
        echo '</testsuites>'
    } > "$file"
}

# new_case <name> <"suite name seconds">... — a directory holding a first run.
new_case() {
    dir="$TMP/$1"
    shift
    junit "$dir/results/run.xml" "$@"
    cat > "$dir/again.sh" << 'EOF'
printf '%s\n' "$@" > asked
[ -f second.xml ] && mkdir -p target/nextest/default && cp second.xml target/nextest/default/junit.xml
exit "$(cat status 2> /dev/null || echo 0)"
EOF
}

# second_run <"suite name seconds">... — what running them again will report.
second_run() {
    junit "$dir/second.xml" "$@"
}

# run_gate [-- <command>...] — leaves $out and $code.
run_gate() {
    rm -f "$dir/asked"
    code=0
    out="$(cd "$dir" && bash "$GATE" 10 results/run.xml "$@" 2>&1)" || code=$?
}

# expect <name> <exit-code> [<text the output must contain>]
expect() {
    if [ "$code" = "$2" ] && { [ -z "${3:-}" ] || grep -qF -- "${3:-}" <<< "$out"; }; then
        ok "$1"
    else
        not_ok "$1 — exit $code, wanted $2${3:+, with: $3}"
    fi
}

# check <name> <command...> — the command must succeed.
check() {
    local name="$1"
    shift
    if "$@"; then
        ok "$name"
    else
        not_ok "$name"
    fi
}

# ── A busy machine ───────────────────────────────────────────────────────────

new_case busy "node::flow a_person_looks_after_the_node 11.615" "node::flow quick 0.200"
second_run "node::flow a_person_looks_after_the_node 5.645"
run_gate -- bash again.sh
expect a_test_over_only_beside_others_passes 0 \
    "::warning::slow-test-check: node::flow::a_person_looks_after_the_node took 11.615s, and 5.645s when run again"

# ── A slow test ──────────────────────────────────────────────────────────────

new_case slow "node::flow drifted 50.100"
second_run "node::flow drifted 49.800"
run_gate -- bash again.sh
expect a_really_slow_test_fails 1 "50.100s  node::flow::drifted  (49.800s when run again)"

new_case mixed "node::flow busy 11.000" "node::flow drifted 50.100"
second_run "node::flow busy 6.000" "node::flow drifted 49.800"
run_gate -- bash again.sh
expect one_slow_test_fails_beside_one_that_was_only_unlucky 1 "node::flow::drifted  (49.800s"
errors="$(sed -n '/^ERROR/,$p' <<< "$out")"
check and_the_unlucky_one_is_not_listed_as_over test "${errors/node::flow::busy/}" = "$errors"

# ── What is asked for the second time ────────────────────────────────────────

new_case asked \
    "node::flow first 11.000" \
    "dal::pg inner::second 12.000" \
    "node::flow quick 0.200" \
    "dpp-dal::pg_retired_status_migration migration_0041_rewrites_the_document_not_only_the_column 14.000"
second_run "node::flow first 1.000" "dal::pg inner::second 1.000"
run_gate -- bash again.sh
expect both_over_the_budget_pass 0
check each_over_the_budget_is_asked_for_and_nothing_else grep -qxF \
    '(binary_id(=node::flow) & test(=first)) | (binary_id(=dal::pg) & test(=inner::second))' \
    "$dir/asked"
check they_run_one_at_a_time \
    test "$(grep -xF -A 1 -e '--test-threads' "$dir/asked" | tail -n 1)" = 1

new_case within "node::flow quick 9.999"
run_gate -- bash again.sh
expect nothing_over_the_budget_passes 0 "1 tests, none over 10s."
check and_nothing_is_run_again test ! -e "$dir/asked"

# ── A second run that proves nothing ─────────────────────────────────────────

new_case broken "node::flow first 11.000"
second_run "node::flow first 1.000"
echo 100 > "$dir/status"
run_gate -- bash again.sh
expect a_second_run_that_fails_clears_nothing 1 \
    "node::flow::first  (no successful result when run again)"

new_case absent "node::flow first 11.000"
second_run "node::flow another 1.000"
run_gate -- bash again.sh
expect a_test_missing_from_the_second_run_fails 1 \
    "node::flow::first  (no successful result when run again)"

# The first run's own JUnit is where the second one is written, so a command that
# wrote nothing must not be read as having answered.
new_case stale "node::flow first 11.000"
junit "$dir/target/nextest/default/junit.xml" "node::flow first 1.000"
run_gate -- bash again.sh
expect a_report_left_from_before_is_not_read 1 \
    "node::flow::first  (no successful result when run again)"

new_case no_command "node::flow first 11.000"
run_gate
expect without_a_command_a_test_over_the_budget_fails 1 "11.000s  node::flow::first"

# ── The allowlist ────────────────────────────────────────────────────────────

new_case exempt \
    "dpp-dal::pg_retired_status_migration migration_0041_rewrites_the_document_not_only_the_column 14.000"
run_gate -- bash again.sh
expect an_exempted_test_passes 0 "allowed over the 10s budget"
check and_is_not_run_again test ! -e "$dir/asked"

# Its crate ran and the test is not there.
new_case stale_entry "dpp-dal::pg_integration some_other_test 1.000"
run_gate -- bash again.sh
expect a_stale_exemption_is_still_reported 0 \
    "renamed or removed? dpp-dal::pg_retired_status_migration::migration_0041_rewrites_the_document_not_only_the_column"

echo
echo "slow-test-check self-test: $pass passed, $fail failed."
[ "$fail" -eq 0 ]
