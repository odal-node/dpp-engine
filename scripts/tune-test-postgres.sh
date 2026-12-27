#!/usr/bin/env bash
# Turn off durability on the throwaway Postgres a CI job's tests share.
#
#   PG_CONTAINER=<container id> bash scripts/tune-test-postgres.sh
#
# CI only: the jobs that run a `postgres` service pass
# `${{ job.services.postgres.id }}`. Every setting here trades crash safety for
# speed, which is the right trade for a database that is deleted with the runner
# and never anywhere else.
#
# # Why
#
# The tests clone a database per test from a migrated template
# (`CREATE DATABASE ... TEMPLATE`, in `dpp-dal`'s test harness). Since
# Postgres 15 that copy is WAL-logged block by block, so a run writes gigabytes
# of WAL: the server logged "checkpoints are occurring too frequently" and spent
# over a minute in checkpoint writes and fsyncs, while the tests waited on the
# same disk. None of that durability is wanted here.
#
# All four settings take effect on reload, so the service needs no restart.
set -euo pipefail

: "${PG_CONTAINER:?set PG_CONTAINER to the postgres service container id}"

docker exec "$PG_CONTAINER" psql -U postgres -v ON_ERROR_STOP=1 \
  -c "ALTER SYSTEM SET fsync = off" \
  -c "ALTER SYSTEM SET synchronous_commit = off" \
  -c "ALTER SYSTEM SET full_page_writes = off" \
  -c "ALTER SYSTEM SET max_wal_size = '4GB'" \
  -c "SELECT pg_reload_conf()"

docker exec "$PG_CONTAINER" psql -U postgres -At \
  -c "SELECT name || ' = ' || setting FROM pg_settings WHERE name IN ('fsync', 'synchronous_commit', 'full_page_writes', 'max_wal_size') ORDER BY name"
