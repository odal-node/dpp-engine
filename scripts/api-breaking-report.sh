#!/usr/bin/env bash
# List what a pull request changes in the API description that a client could break on.
#
# `changelog-check.sh` proves an entry exists, not that it is under **Breaking**. This
# has oasdiff compare the bundle at the base commit with the one in the checkout, edits
# not committed yet included, and prints Markdown for the author and the reviewer to
# hold against the entry.
#
# It reports and never refuses. A tighter pattern is a break when the server used to
# accept what it now refuses, and a correction when the server always refused it. The
# description cannot tell the two apart, and a person can. It fails only when it could
# not compare, so that "nothing found" is never what a broken run says.
#
# It sees the description and nothing else: a change of behaviour that leaves the
# description alone is not here.
#
# Usage: api-breaking-report.sh <base commit>. Needs oasdiff (or OASDIFF=<path>) and jq.
set -euo pipefail

cd "${API_REPORT_ROOT:-$(cd "$(dirname "$0")/.." && pwd)}"
base="${1:?usage: api-breaking-report.sh <base commit>}"
bundle=api/openapi.bundled.yaml
examples=5

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

git cat-file -e "$base^{commit}" 2> /dev/null \
  || { echo "api-breaking-report: $base is not a commit in this checkout" >&2; exit 1; }
git show "$base:$bundle" > "$work/base.yaml" \
  || { echo "api-breaking-report: $base has no $bundle" >&2; exit 1; }

# `--flatten-allof` compares what a schema means, not how it is split into parts.
"${OASDIFF:-oasdiff}" breaking "$work/base.yaml" "$bundle" --flatten-allof --format json \
  > "$work/changes.json" \
  || { echo "api-breaking-report: oasdiff could not compare the two bundles" >&2; exit 1; }

# Level 3 is oasdiff's "breaking"; level 2 is "may break". One schema used by many
# routes gives one line per route, so lines are grouped by the kind of change.
jq -re --argjson examples "$examples" '
  def kinds: group_by(.id) | sort_by(-length);
  def lines: map("  - `\(.operation) \(.path)`: \(.text)") | unique;
  def section: kinds[] | lines as $lines
    | "- **\(.[0].id)**: \(length)",
      $lines[:$examples][],
      (if ($lines | length) > $examples then "  - and \(($lines | length) - $examples) more" else empty end);
  (map(select(.level == 3))) as $breaking | (map(select(.level == 2))) as $maybe
  | "## Changes to the API description a client could break on",
    "",
    if ($breaking + $maybe) == [] then "None found."
    else
      "Each one that changes what the server does belongs under **Breaking** in the changelog, with a migration note. One that only corrects the description does not.",
      (if $breaking != [] then "", "### Breaking (\($breaking | length))", "", ($breaking | section) else empty end),
      (if $maybe != [] then "", "### May break (\($maybe | length))", "", ($maybe | section) else empty end)
    end
' "$work/changes.json"
