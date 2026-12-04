#!/usr/bin/env bash
# The nightly Schemathesis run, in one place for the workflow and for a local run.
#
#   scripts/schemathesis.sh seed URL KEY_PREFIX      seed what a passport needs to publish
#   scripts/schemathesis.sh run URL SEED REPORT_DIR  run Schemathesis against the node at URL
#   scripts/schemathesis.sh local [SEED]             both, against a node it starts itself
#
# `seed` and `run` read the admin API key from SCHEMATHESIS_API_KEY, never from
# their arguments. `.github/workflows/schemathesis-nightly.yml` calls them against
# the stack it built with `just up`, and `local` (what `just schemathesis` runs)
# calls them against a node it starts, so a local run checks what the nightly
# checks, with the same flags. Change the scope here, not in the workflow.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
IMAGE=schemathesis/schemathesis:4.34.4

usage() {
  sed -n '4,6p' "$0" | sed 's/^# *//' >&2
  exit 2
}

need_key() {
  if [ -z "${SCHEMATHESIS_API_KEY:-}" ]; then
    echo "ERROR: SCHEMATHESIS_API_KEY must hold an admin API key for the node." >&2
    exit 2
  fi
}

# The registry values a passport needs before it can publish: the operator's
# responsibility, a default facility and a primary operator identifier.
seed() {
  [ $# -eq 2 ] || usage
  local vault="$1/vault/api/v1" prefix="$2"
  need_key
  curl --fail-with-body --silent --show-error \
    -X PATCH "$vault/operator" \
    -H "Authorization: Bearer $SCHEMATHESIS_API_KEY" \
    -H 'Content-Type: application/json' \
    --data '{"responsibility":{"role":"manufacturer","basis":"marketSurveillanceArt4"}}' \
    >/dev/null
  curl --fail-with-body --silent --show-error \
    -X POST "$vault/facilities" \
    -H "Authorization: Bearer $SCHEMATHESIS_API_KEY" \
    -H "Idempotency-Key: $prefix-facility" \
    -H 'Content-Type: application/json' \
    --data '{"name":"Schemathesis CI plant","identifierScheme":"gln","identifierValue":"4012345000009","country":"DE","isDefault":true}' \
    >/dev/null
  curl --fail-with-body --silent --show-error \
    -X POST "$vault/operator-identifiers" \
    -H "Authorization: Bearer $SCHEMATHESIS_API_KEY" \
    -H "Idempotency-Key: $prefix-operator-id" \
    -H 'Content-Type: application/json' \
    --data '{"scheme":"lei","value":"984500ODALEXAMPLE069","isPrimary":true}' \
    >/dev/null
}

run() {
  [ $# -eq 3 ] || usage
  local url="$1" seed="$2" reports="$3"
  need_key
  mkdir -p "$reports"
  reports="$(cd "$reports" && pwd)"
  # The image runs as UID 1000, and the caller may not, so a directory the caller
  # just made is one the container cannot write its reports to: the run would
  # fail, and the nightly's upload would only warn about an empty path. The
  # reports it writes stay readable by the caller.
  chmod 0777 "$reports"
  # One `--exclude-*` flag only. Schemathesis combines every exclude flag given
  # into a single filter that must match ALL of them, so a second one (a path as
  # well as an operation id) turns the exclusion into a filter that matches
  # nothing, and the excluded routes run.
  #
  # Excluded: the credential read, which resolves a caller-supplied did:web;
  # webhook creation and test delivery, which make the node post to a generated
  # URL; the mTLS-only scan sink; and the ruleset reload, which answers 501 by
  # design on a node with no signed ruleset channel, and a 501 is a 5xx to the
  # server-error check.
  #
  # `--network host` is how the container reaches a node on the host's loopback.
  # That holds on Linux; Docker Desktop on macOS or Windows needs its host
  # networking turned on for it.
  docker run --rm --network host \
    -v "$ROOT/api:/api:ro" \
    -v "$reports:/reports" \
    "$IMAGE" run /api/openapi.bundled.yaml \
    --url "$url" \
    --header "Authorization: Bearer $SCHEMATHESIS_API_KEY" \
    --include-path-regex '^/(vault/|identity/(health|ready|\.well-known/did\.json)|integrator/|\.well-known/did\.json)' \
    --exclude-operation-id-regex '^(readDppByCredential|createWebhook|testWebhook|ingestScanBatch|reloadRuleset)$' \
    --checks all \
    --workers 1 \
    --max-time 120 \
    --seed "$seed" \
    --report junit,ndjson \
    --report-junit-path /reports/results.xml \
    --report-ndjson-path /reports/events.ndjson
}

# One run at a time on this machine, whichever checkout starts it: the
# container's name and the node's port belong to the machine, not to a checkout.
# The lock is a directory, since `mkdir` either makes it or fails, and it holds
# what its run started, so the next run clears what a killed one left.
LOCK_DIR=/tmp/odal-schemathesis.lock
PG_CONTAINER=odal-schemathesis-pg

# Stop what the run whose state is in $1 started: its node, its container and
# its node directory.
stop_local() {
  local state="$1" pid dir
  pid="$(cat "$state/node.pid" 2>/dev/null || true)"
  # Only a dpp-node: the command check covers a pid reused since.
  if [ -n "$pid" ] && ps -o args= -p "$pid" 2>/dev/null | grep -q 'dpp-node'; then
    kill "$pid" 2>/dev/null || true
  fi
  docker rm -f "$PG_CONTAINER" >/dev/null 2>&1 || true
  dir="$(cat "$state/node.dir" 2>/dev/null || true)"
  case "$dir" in
    /tmp/odal-schemathesis-node.*) rm -rf "$dir" ;;
  esac
}

take_lock() {
  if mkdir "$LOCK_DIR" 2>/dev/null; then
    echo $$ >"$LOCK_DIR/run.pid"
    return
  fi
  local holder stale="$LOCK_DIR.stale.$$"
  holder="$(cat "$LOCK_DIR/run.pid" 2>/dev/null || true)"
  if [ -z "$holder" ] || ps -o args= -p "$holder" 2>/dev/null | grep -q 'schemathesis\.sh'; then
    echo "ERROR: another run is in progress (pid ${holder:-not written yet})." >&2
    echo "       Wait for it to end, or stop it. If none is running, remove $LOCK_DIR." >&2
    exit 1
  fi
  # Its run was killed before its trap ran. `mv` renames or fails, so only one
  # run moves the lock aside and clears what the killed run left.
  rm -rf "$stale"
  if ! mv "$LOCK_DIR" "$stale" 2>/dev/null; then
    echo "ERROR: another run is clearing a killed run's lock; try again." >&2
    exit 1
  fi
  stop_local "$stale"
  rm -rf "$stale"
  if ! mkdir "$LOCK_DIR" 2>/dev/null; then
    echo "ERROR: another run started at the same moment." >&2
    exit 1
  fi
  echo $$ >"$LOCK_DIR/run.pid"
}

release_lock() {
  stop_local "$LOCK_DIR"
  rm -rf "$LOCK_DIR"
}

# A debug build of the node on a throwaway PostgreSQL, bootstrapped and seeded as
# the nightly's is, then `run`. Everything it needs is generated here. The node
# and the CLI start with an empty environment, and the node from a directory
# outside the checkout: it loads a `.env` from its working directory or any
# directory above it, which would hand it the dev node's optional settings (its
# seal provider, its NATS, its back-up bucket). So neither can reach the dev
# database, keystore, services or `~/.config/odal`. The node listens on 18001,
# so a dev node on 8001 can stay up.
local_run() {
  [ $# -le 1 ] || usage
  local seed="${1:-3}" port=18001
  if ! [[ "$seed" =~ ^[0-9]+$ ]]; then
    echo "ERROR: SEED must be a whole number, not '$seed'." >&2
    exit 2
  fi

  # A second run's clean-up would otherwise stop the first's node mid-run, which
  # Schemathesis reports as "Server Unavailable".
  take_lock
  trap release_lock EXIT
  trap 'exit 130' INT
  trap 'exit 143' TERM
  if (exec 3<>"/dev/tcp/127.0.0.1/$port") 2>/dev/null; then
    echo "ERROR: something already listens on port $port, which this run's node needs." >&2
    exit 1
  fi

  # The logs and reports are kept; the node's working directory, its keystore
  # and the CLI's HOME, which holds the API key, are removed when the run ends.
  local dir bin node_dir d
  dir="$ROOT/target/schemathesis/$(date -u +%Y%m%dT%H%M%SZ)-seed$seed"
  mkdir -p "$dir"
  # Under /tmp whatever TMPDIR says, since a TMPDIR inside the checkout would
  # put the checkout's `.env` above the node. A `.env` above /tmp is refused too.
  node_dir="$(mktemp -d /tmp/odal-schemathesis-node.XXXXXX)"
  echo "$node_dir" >"$LOCK_DIR/node.dir"
  d="$(cd "$node_dir" && pwd -P)"
  while [ "$d" != / ]; do
    d="$(dirname "$d")"
    if [ -e "${d%/}/.env" ]; then
      echo "ERROR: ${d%/}/.env is above the node's directory, and the node would load it." >&2
      exit 1
    fi
  done
  mkdir -p "$node_dir/plugins" "$node_dir/home"

  # Where cargo puts the binaries, as cargo says it: a CARGO_TARGET_DIR, relative
  # or not, or a target-dir in its config. The node starts from another directory.
  bin="$(cd "$ROOT" && cargo metadata --format-version 1 --no-deps |
    sed -n 's/.*"target_directory":"\([^"]*\)".*/\1/p')/debug"
  (cd "$ROOT" && cargo build -p dpp-node -p dpp-cli)
  if [ ! -x "$bin/dpp-node" ] || [ ! -x "$bin/odal" ]; then
    echo "ERROR: the build left no dpp-node or odal in $bin." >&2
    exit 1
  fi

  local pg_pass app_pass keystore_pass admin_pass pg_port
  pg_pass="$(openssl rand -hex 32)"
  app_pass="$(openssl rand -hex 32)"
  keystore_pass="$(openssl rand -hex 32)"
  admin_pass="$(openssl rand -hex 32)"

  # The passwords reach the container by name from this environment, so they
  # are not on the docker command line. The host port is whichever one is free.
  POSTGRES_PASSWORD="$pg_pass" DATABASE_APP_PASS="$app_pass" docker run -d \
    --name "$PG_CONTAINER" \
    -e POSTGRES_USER=postgres -e POSTGRES_PASSWORD -e POSTGRES_DB=odal -e DATABASE_APP_PASS \
    -v "$ROOT/ops/bootstrap/pg-init.sh:/docker-entrypoint-initdb.d/10-roles.sh:ro" \
    -v "$ROOT/ops/bootstrap/bootstrap.sql:/opt/odal/bootstrap.sql:ro" \
    -p 127.0.0.1::5432 postgres:17 >/dev/null
  # Over TCP: the image's init scripts run against a server that listens only on
  # its socket, so a socket check reports ready before the roles exist.
  for _ in $(seq 1 60); do
    docker exec "$PG_CONTAINER" pg_isready -q -h 127.0.0.1 -U postgres -d odal && break
    sleep 1
  done
  docker exec "$PG_CONTAINER" pg_isready -q -h 127.0.0.1 -U postgres -d odal
  pg_port="$(docker port "$PG_CONTAINER" 5432/tcp | head -n1 | sed 's/.*://')"

  (
    cd "$node_dir"
    exec env -i PATH="$PATH" HOME="$node_dir/home" \
      DATABASE_URL="postgres://odal_app:$app_pass@127.0.0.1:$pg_port/odal" \
      DATABASE_MIGRATE_URL="postgres://postgres:$pg_pass@127.0.0.1:$pg_port/odal" \
      KEY_STORE_PATH="$node_dir/keystore.enc" KEY_STORE_PASSPHRASE="$keystore_pass" \
      DID_WEB_BASE_URL="http://localhost:$port" RESOLVER_BASE_URL=http://localhost:8003 \
      ADMIN_USERNAME=schemathesis ADMIN_PASSWORD="$admin_pass" \
      NODE_PORT="$port" PLUGINS_DIR="$node_dir/plugins" METRICS_ADDR= LOG_LEVEL=warn \
      "$bin/dpp-node"
  ) >"$dir/node.log" 2>&1 &
  echo $! >"$LOCK_DIR/node.pid"
  for _ in $(seq 1 90); do
    curl --fail --silent --max-time 2 "http://127.0.0.1:$port/health" >/dev/null && break
    if ! kill -0 "$(cat "$LOCK_DIR/node.pid")" 2>/dev/null; then
      echo "ERROR: the node exited. The end of $dir/node.log:" >&2
      tail -n 20 "$dir/node.log" >&2
      exit 1
    fi
    sleep 1
  done
  curl --fail --silent --show-error --max-time 2 "http://127.0.0.1:$port/health" >/dev/null

  # HOME is replaced for the binary, never for cargo, so the key lands in the
  # run's temporary directory and cargo keeps its toolchain.
  local output
  output="$(env -i PATH="$PATH" HOME="$node_dir/home" \
    ODAL_VAULT_URL="http://127.0.0.1:$port/vault" \
    ADMIN_USERNAME=schemathesis ADMIN_PASSWORD="$admin_pass" \
    "$bin/odal" bootstrap --legal-name 'Schemathesis CI' --country DE \
    --address 'CI-only address' --contact-email 'ci@example.invalid')"
  SCHEMATHESIS_API_KEY="$(printf '%s\n' "$output" | awk '/API key minted and saved to .*credentials.toml:/ { getline; sub(/^[[:space:]]+/, ""); print; exit }')"
  if [[ ! "$SCHEMATHESIS_API_KEY" =~ ^odal_sk_[A-Za-z0-9._-]+$ ]]; then
    echo 'ERROR: bootstrap did not return an API key.' >&2
    exit 1
  fi
  export SCHEMATHESIS_API_KEY

  seed "http://127.0.0.1:$port" schemathesis-local

  local status=0
  run "http://127.0.0.1:$port" "$seed" "$dir/reports" 2>&1 | tee "$dir/run.log" || status=$?
  echo
  echo "Reports, run log and node log: $dir"
  if [ "$status" -ne 0 ]; then
    echo "Schemathesis reported failures (exit $status). The open ones are listed in docs/guides/SCHEMATHESIS.md."
  fi
  return "$status"
}

case "${1:-}" in
  seed) shift; seed "$@" ;;
  run) shift; run "$@" ;;
  local) shift; local_run "$@" ;;
  *) usage ;;
esac
