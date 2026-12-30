#!/usr/bin/env bash
# Start the S3 server the integration tests share, and hand them its address and
# a fresh key pair through `$GITHUB_ENV`.
#
# CI only: `ci.yml`'s integration job and `core-candidate.yml` both run it. Run
# without `ODAL_TEST_S3_ENDPOINT`, the S3 tests start a container of their own,
# so a bare `cargo nextest run` keeps working without this.
#
# # Why one server
#
# The four `s3_backup` tests each booted their own and spent about ten seconds
# doing it, which put them on the wrong side of the slow-test budget whenever
# the runner was busy. One server for the job, like the Postgres service, and
# `ODAL_TEST_S3_ENDPOINT` points the tests at it.
#
# # The image
#
# RustFS, not MinIO: `docker.io/minio/minio` was removed, and on 2026-09-24
# `quay.io/minio/minio` stopped granting anonymous pulls. RustFS takes the same
# shape (port 9000, an access key pair, `/data`) and enforces bucket policies,
# which the snapshot suite depends on. The tag is the one the suites pin for
# their own containers, in `crates/dpp-node/tests/s3_server/mod.rs`; the two
# move together.
#
# RustFS fetches `version.rustfs.com` at every start, and
# `RUSTFS_CHECK_UPDATES=false` does not stop that in 1.0.0, so the host resolves
# to loopback instead: a test double has no business reaching the network.
#
# # The credentials
#
# Generated per run and masked, so no credential is written into the
# repository. The readiness probe (not liveness: the first thing every test does
# is create a bucket) carries its own `--max-time`, so a server that accepts and
# never answers cannot hold one probe past the deadline.
set -euo pipefail

: "${GITHUB_ENV:?GITHUB_ENV is unset: this script hands the key pair to later CI steps and runs only in a workflow}"

image="rustfs/rustfs:1.0.0"

access_key=$(openssl rand -hex 16)
secret_key=$(openssl rand -hex 16)
echo "::add-mask::$access_key"
echo "::add-mask::$secret_key"
echo "ODAL_TEST_S3_ACCESS_KEY=$access_key" >> "$GITHUB_ENV"
echo "ODAL_TEST_S3_SECRET_KEY=$secret_key" >> "$GITHUB_ENV"

docker run -d --name s3 \
  -p 9000:9000 \
  --add-host version.rustfs.com:127.0.0.1 \
  -e RUSTFS_ACCESS_KEY="$access_key" \
  -e RUSTFS_SECRET_KEY="$secret_key" \
  "$image"

for _ in $(seq 1 30); do
  if curl -fsS --max-time 2 http://127.0.0.1:9000/health/ready > /dev/null 2>&1; then
    echo "s3 server ready"
    exit 0
  fi
  sleep 1
done

echo "s3 server did not become ready in 30s" >&2
docker logs s3
docker exec s3 sh -c 'tail -n 50 /logs/*' || true
exit 1
