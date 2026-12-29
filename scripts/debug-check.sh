#!/usr/bin/env bash
# Forbid println!/eprintln!/dbg! in service-crate src (use tracing:: instead),
# and a logger of its own in any program (dpp_common::telemetry starts the log).
set -euo pipefail
if grep -rn --include="*.rs" \
     -e '\bprintln!' -e '\beprintln!' -e '\bdbg!' \
     --exclude-dir=tests --exclude-dir=benches \
     crates/*/src; then
    echo "ERROR: println!/eprintln!/dbg! in service crate src — use tracing:: instead"
    exit 1
fi
if grep -n 'tracing_subscriber' crates/*/src/main.rs; then
    echo "ERROR: a logger of its own in a main.rs: start the log with dpp_common::telemetry::run"
    exit 1
fi
