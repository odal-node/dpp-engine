#!/usr/bin/env bash
# Fail when a test exceeds the time budget.
#
# A test fails the budget when it is over it twice: in the run that was measured,
# and again when it is run by itself. The first time is read from the JUnit XML
# nextest already writes. Only a test that was over is run a second time.
#
# # Why this exists
#
# A resolver test drifted to **50 seconds** — a debug-build loop asserting a
# bound that holds at any size — and nothing objected. It was the slowest test
# in the workspace by roughly 500x and was found only by a deliberate hunt for
# where CI time went. `slow-timeout` in `.config/nextest.toml` prints SLOW for
# the same case, but a warning in a log nobody reads is not a budget.
#
# # Why it runs on CI and not locally
#
# The budget is calibrated against CI, where the slowest single test is ~5s.
# The same suite on a dev machine behind Docker Desktop reaches 17s for tests
# that take 3.8s on a Linux runner, because container startup there goes through
# a VM. Enforcing that locally would fail honest work on the wrong machine;
# locally `slow-timeout` warns and that is the right strength.
#
# # Why a test gets a second run
#
# The number in the XML is fixture setup *plus* the test body, on a shared runner
# that is running other tests beside it. A test that only took long because the
# machine was busy fails a flat budget on one run and not the next, with a
# different test over the line each time: on one commit, one of them took 11.6s
# and then 5.6s. Scaling the budget by how slow the whole run was does not catch
# this, because one test can be held up far more than the rest.
#
# Run again by itself, such a test comes in under the budget and passes, with a
# warning that shows both times. A test that is slow on its own is over again and
# fails. What this gives up: a test that is over only when other tests run beside
# it now passes, with that warning.
#
# The allowlist below is for a test whose time is not its own on *any* run, and
# every entry says why. A test that is over only now and then needs no entry.
#
# Usage: bash scripts/slow-test-check.sh <budget-seconds> <junit.xml...> [-- <command...>]
#
# The command is the `cargo nextest run …` that can run the measured tests. Which
# tests to run, and that they run one at a time, is added here; the second run's
# JUnit is read from target/nextest/default/junit.xml. Without a command there is
# no second run, and a test over the budget fails.
set -euo pipefail

usage="usage: slow-test-check.sh <budget-seconds> <junit.xml...> [-- <command...>]"
budget="${1:?$usage}"
shift

files=()
while [ "$#" -gt 0 ]; do
    if [ "$1" = "--" ]; then
        shift
        break
    fi
    files+=("$1")
    shift
done
again=("$@")

if [ "${#files[@]}" -eq 0 ]; then
    echo "slow-test-check: no JUnit files given" >&2
    exit 1
fi

# Slow by design. Each entry is "suite::test|reason". "It got slow" is not a
# reason — fix the test. Kept here rather than inferred so growth is a reviewed
# decision.
#
# Matched on the full `suite::test` id, not the bare test name: two suites may
# name a test the same thing, and a bare name would exempt both.
#
# Every entry today is a test that boots its own container. The comment that
# used to sit here said the list was empty because "every test that starts its
# own container still lands under the budget on a Linux runner". That stopped
# being true — these came in between 0.2s and 2.0s over, in a different
# combination on each run, while the same commit passed on its sibling run.
allowlist=(
    "dpp-node::nats_event_bus::connect_creates_dpp_events_stream|boots a NATS container and waits for JetStream; the four tests in this suite cannot share one server because NatsEventBus::connect hard-codes the DPP_EVENTS stream over dpp.>, so they would consume each other's messages"
    "dpp-node::nats_event_bus::publish_event_is_persisted_in_jetstream|as above — boots its own NATS container"
    "dpp-node::nats_event_bus::multiple_event_types_route_to_correct_subjects|as above — boots its own NATS container"
    "dpp-node::nats_event_bus::event_envelope_uses_camel_case_on_wire|as above — boots its own NATS container"
    "dpp-node::registry_outbox::migration_0024_restores_registrations_lost_before_the_fix|start_pg_before boots a server the migration has not been applied to, which is the point of the test and cannot use the shared template"
    "dpp-dal::pg_retired_status_migration::migration_0041_rewrites_the_document_not_only_the_column|as above — start_pg_before boots a server without 0041, so an 'archived' row can be written before the migration runs"
    "dpp-dal::pg_unsold_goods_disclosure::the_old_disclosure_lines_survive_the_upgrade|as above — start_pg_before boots a server without 0057, so the table can hold a line of an earlier release when the migration runs"
    "dpp-dal::pg_evidence_file_migration::migration_0058_moves_existing_bytes_and_limits_the_delete_grant|as above — start_pg_before boots a server without 0058, so a document can be stored before the migration moves its bytes; it took 8.550s on a shared runner"
    "dpp-node::operator_paths::v0_14_0_upgrades_to_this_build|loads the dump a tagged release left into an empty database, then boots the node, which applies every migration since that release; that replay is the test, so it cannot start from the shared migrated template, and it takes longer with each migration"
    "dpp-node::operator_paths::v0_15_0_upgrades_to_this_build|as above — the same upgrade path from the v0.15.0 fixture; it was 10.068s on the run that put it 68ms over the budget, on a shared runner"
    "dpp-node::operator_paths::v0_16_0_upgrades_to_this_build|as above — the same upgrade path from the v0.16.0 fixture; it was 10.037s on the run that put it 37ms over the budget, on a shared runner"
    "dpp-node::operator_paths::v0_17_0_upgrades_to_this_build|as above — the same upgrade path from the v0.17.0 fixture; it was 10.707s on the run that put it 707ms over the budget, and 8.508s on the main run it was checked against, on a shared runner"
    "dpp-node::operator_paths::v0_18_0_upgrades_to_this_build|as above — the same upgrade path from the v0.18.0 fixture; each of the three before it went over the budget once on a shared runner"
    "dpp-node::node_move::a_node_moved_to_other_machines_serves_the_same_public_reads|moves a node between two PostgreSQL servers of its own, starts five nodes and two that must not start; the move is the test. It took 20.9s to 22.1s against a running S3 server and 27.1s to 33.2s with an S3 container of its own, on 3 cores at low priority; the two servers and that container alone took 3.9s"
    "dpp-node::obligations_through_the_node::a_node_with_the_switch_off_announces_nothing|starts two real nodes and waits for the first notice pass, 5s after boot; that wait is the test, since it is how long a node that must stay silent is given"
)

# One line per testcase of a JUnit file, as "<seconds> <suite> <name>", from the
# attributes nextest writes. `time` always follows `name` and `classname`.
testcases() {
    local line name class secs
    while IFS= read -r line; do
        # Anchored: a greedy `.*name="` matches inside `classname="` instead,
        # which reported every test as its own suite name.
        name=$(expr "$line" : '<testcase name="\([^"]*\)"' || true)
        class=$(expr "$line" : '.*classname="\([^"]*\)"' || true)
        secs=$(expr "$line" : '.*time="\([0-9.]*\)"' || true)
        [ -z "$secs" ] && continue
        echo "$secs $class $name"
    done < <(grep -oE '<testcase [^>]*/?>' "$1")
}

# Integer compare on whole seconds: the budget is a round number and bash cannot
# compare decimals without a subprocess per test.
within_budget() {
    local whole=${1%%.*}
    [ "${whole:-0}" -lt "$budget" ]
}

# Tests over the budget and not exempt, each as `testcases` printed it.
over=()
exemptions=""
# Newline-delimited, and starting with one, so a lookup can anchor both ends.
seen_ids=$'\n'
seen_crates=$'\n'
checked=0

for file in "${files[@]}"; do
    [ -f "$file" ] || continue

    while read -r secs class name; do
        checked=$((checked + 1))

        id="${class}::${name}"
        # Recorded for every test, not only the slow ones: an allowlist entry is
        # stale when its test no longer *exists*, which is a different fact from
        # its test being fast on this run. These tests sit within a second of the
        # budget, so they are routinely under it — warning on that would fire
        # most runs and teach everyone to ignore the warning.
        seen_ids="${seen_ids}${id}
"
        seen_crates="${seen_crates}${class%%::*}
"

        within_budget "$secs" && continue

        skip=false
        for entry in ${allowlist[@]+"${allowlist[@]}"}; do
            if [ "$id" = "${entry%%|*}" ]; then
                skip=true
                exemptions="$exemptions
  ${secs}s  ${id}
          ${entry#*|}"
                break
            fi
        done
        [ "$skip" = true ] && continue

        over+=("$secs $class $name")
    done < <(testcases "$file")
done

# An exemption is a hole in the budget, so it is printed rather than applied
# silently — the log should show what was let through and on what grounds.
if [ -n "$exemptions" ]; then
    echo "slow-test-check: allowed over the ${budget}s budget:"
    printf '%s\n\n' "$exemptions"
fi

# Run every test that was over once more, all in one command and one at a time.
# What it reports stays empty unless the command succeeded, so a run that broke
# clears nothing.
second=""
if [ "${#over[@]}" -gt 0 ] && [ "${#again[@]}" -gt 0 ]; then
    filter=""
    for entry in "${over[@]}"; do
        read -r secs class name <<< "$entry"
        filter="${filter:+$filter | }(binary_id(=$class) & test(=$name))"
    done

    # Removed first: the measured run wrote here too, and what it left must not
    # be read as the answer.
    report=target/nextest/default/junit.xml
    rm -f "$report"
    echo "slow-test-check: ${#over[@]} over the ${budget}s budget, running again one at a time."
    if "${again[@]}" --no-tests=fail --test-threads 1 -E "$filter"; then
        [ -f "$report" ] && second=$(testcases "$report")
    else
        echo "slow-test-check: the second run failed, so it clears nothing."
    fi
    echo
fi

violations=""
cleared=0
for entry in ${over[@]+"${over[@]}"}; do
    read -r secs class name <<< "$entry"
    id="${class}::${name}"

    secs_again=""
    while read -r s c n; do
        if [ "$c" = "$class" ] && [ "$n" = "$name" ]; then
            secs_again=$s
        fi
    done <<< "$second"

    if [ -n "$secs_again" ] && within_budget "$secs_again"; then
        cleared=$((cleared + 1))
        echo "::warning::slow-test-check: ${id} took ${secs}s, and ${secs_again}s when run again"
        continue
    fi

    note=""
    if [ -n "$secs_again" ]; then
        note="  (${secs_again}s when run again)"
    elif [ "${#again[@]}" -gt 0 ]; then
        note="  (no successful result when run again)"
    fi
    violations="$violations
  ${secs}s  ${id}${note}"
done

if [ -n "$violations" ]; then
    echo "ERROR: tests over the ${budget}s budget:"
    while IFS= read -r v; do
        [ -n "$v" ] && echo "$v"
    done <<< "$violations"
    echo
    echo "Make the test faster, or — if it is slow for a reason that survives"
    echo "review — add it to the allowlist in scripts/slow-test-check.sh with that"
    echo "reason. Raising the budget is not the fix."
    exit 1
fi

# An entry naming a test that no longer exists protects nothing and reads as
# though it does. Renaming or deleting an allowlisted test should shrink this
# list, and neither does unless something says so.
#
# An entry is judged only where its crate ran. Each CI job runs some crates and
# not others (`test-postgres` runs dpp-dal, `test-integration` the rest), so an
# entry for a crate this job never ran is not stale, only checked elsewhere.
for entry in ${allowlist[@]+"${allowlist[@]}"}; do
    allowed="${entry%%|*}"
    case "$seen_crates" in
        *$'\n'"${allowed%%::*}"$'\n'*) ;;
        *) continue ;;
    esac
    case "$seen_ids" in
        *$'\n'"${allowed}"$'\n'*) ;;
        *) echo "::warning::slow-test-check: allowlist entry names a test that did not run — renamed or removed? ${allowed}" ;;
    esac
done

if [ "$cleared" -gt 0 ]; then
    echo "slow-test-check: $checked tests, $cleared over ${budget}s once and none twice."
else
    echo "slow-test-check: $checked tests, none over ${budget}s."
fi
