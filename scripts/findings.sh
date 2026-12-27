#!/usr/bin/env bash
# Keep what a nightly run finds out of the public log.
#
#   scripts/findings.sh run DIR COMMAND...   run COMMAND, and show its output only if it passes
#   scripts/findings.sh seal DIR OUT         pack DIR into OUT, encrypted for the maintainer
#
# The logs and artifacts of this repository's workflows are public. The fuzz targets
# and Schemathesis print the exact input that broke something, so a red night told
# everyone about a fault before it was fixed. SECURITY.md asks others to report a fault
# privately, and this holds the nightly runs to the same.
#
# It does not keep a fault secret: the code is public, and anyone can run the same
# checks. It leaves time to fix one first.
#
# The key is the public half, in .github/findings-key.asc. fuzz/README.md says how the
# holder of the other half reads what was found.
set -euo pipefail

KEY="${FINDINGS_KEY:-$(cd "$(dirname "$0")/.." && pwd)/.github/findings-key.asc}"

usage() {
  sed -n '4,5p' "$0" | sed 's/^# *//' >&2
  exit 2
}

run() {
  [ $# -ge 2 ] || usage
  local dir="$1" status=0
  shift
  mkdir -p "$dir"
  "$@" >"$dir/run.log" 2>&1 || status=$?
  if [ "$status" -eq 0 ]; then
    cat "$dir/run.log"
    return
  fi
  echo "::error::The run failed (exit $status). Its output can show a fault that is not fixed yet, so it is only in this run's encrypted artifact. See fuzz/README.md."
  return "$status"
}

seal() {
  [ $# -eq 2 ] || usage
  local dir="$1" out="$2" home status=0
  if [ ! -d "$dir" ]; then
    echo "ERROR: there is no $dir to encrypt." >&2
    exit 1
  fi
  # A home of its own: nothing but the committed key decides who can read it.
  home="$(mktemp -d)"
  tar -C "$dir" -cz . |
    gpg --homedir "$home" --batch --quiet --no-autostart \
      --recipient-file "$KEY" --output "$out" --encrypt || status=$?
  rm -rf "$home"
  if [ "$status" -ne 0 ]; then
    rm -f "$out"
    echo "ERROR: $dir was not encrypted, so nothing of it may be uploaded." >&2
    exit 1
  fi
}

case "${1:-}" in
  run) shift; run "$@" ;;
  seal) shift; seal "$@" ;;
  *) usage ;;
esac
