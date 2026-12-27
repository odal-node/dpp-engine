#!/usr/bin/env bash
# Prove api-breaking-report.sh lists what oasdiff finds, and that a comparison which
# could not be made is a failure and not an empty report.
#
# oasdiff is a stand-in here: what is under test is what this repository does with its
# answer, and `just check` should not need the tool installed.
set -euo pipefail

script="$(cd "$(dirname "$0")" && pwd)/api-breaking-report.sh"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

mkdir -p "$work/repo/api"
cd "$work/repo"
git init -q
echo 'openapi: 3.1.0' > api/openapi.bundled.yaml
git add -A
git -c user.name=test -c user.email=test@example.invalid -c commit.gpgsign=false \
  -c core.hooksPath=/dev/null commit -q -m base
base="$(git rev-parse HEAD)"

# oasdiff <what it prints> <its exit code>
oasdiff() {
  printf '%s' "$1" > "$work/answer.json"
  printf '#!/usr/bin/env bash\ncat "%s"\nexit %s\n' "$work/answer.json" "$2" > "$work/oasdiff"
  chmod +x "$work/oasdiff"
}
report() { API_REPORT_ROOT="$work/repo" OASDIFF="$work/oasdiff" bash "$script" "$1"; }
fail() { echo "FAIL: $1" >&2; exit 1; }

change() { printf '{"id":"%s","level":%s,"operation":"GET","path":"/%s","text":"changed"}' "$1" "$2" "$3"; }

oasdiff '[]' 0
report "$base" | grep -qx 'None found.' || fail "no change was not reported as none"

oasdiff "[$(change removed 3 a),$(change removed 3 b),$(change removed 3 c),$(change removed 3 d),$(change removed 3 e),$(change removed 3 f),$(change widened 2 a)]" 0
report "$base" > "$work/out"
grep -qx '### Breaking (6)' "$work/out" || fail "breaking changes were not counted"
grep -qx '### May break (1)' "$work/out" || fail "a possible break was not listed apart"
# shellcheck disable=SC2016 # the backticks are Markdown
grep -qF -- '- `GET /a`: changed' "$work/out" || fail "a change does not name its route"
grep -qx '  - and 1 more' "$work/out" || fail "a long list was cut without saying so"

oasdiff '' 1
if report "$base" > "$work/out" 2> /dev/null; then fail "a failed comparison passed"; fi
oasdiff '' 0
if report "$base" > "$work/out" 2> /dev/null; then fail "an empty answer passed"; fi
oasdiff '[]' 0
if report 0000000000000000000000000000000000000000 > "$work/out" 2> /dev/null; then
  fail "a base that is not in the checkout passed"
fi

echo "api-breaking-report self-test passed"
