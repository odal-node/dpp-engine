# Production runbook

Running an Odal Node for a real operator: topology, hardening, configuration, go-live
checks, backups, monitoring and upgrades. It assumes the
[operator setup](../guides/OPERATOR-SETUP.md) is understood.

> [!NOTE]
> Pre-production. No node runs against real product data yet, and the schema and API
> still change between minor versions. Treat this as the intended production shape.

## What "production" means today

The node runs under one of three profiles (`NODE_PROFILE`):

| Profile | Starts when | Use it for |
|---|---|---|
| `development` (default) | Always. Stub trust ports are allowed and reported | Pilots and any deployment without a qualified seal provider and EU registry access |
| `sandbox` | No required trust port is a stub; sandbox adapters are accepted | A full rehearsal environment against test authorities |
| `production` | Every required port (compliance, seal, registry sync) is live | Passports that are sealed and registered for real |

`production` refuses to start while the seal or registry adapter is a stub, and the EU
registry is not yet available to connect to. Until it is, every deployment runs the
`development` profile, reports its stubs on `GET /vault/api/v1/node/state` and the
`trust_mode` gauge, and should make no claim of sealed or registered passports. Do not
weaken the start-up check to get to `production`.

Keep `sandbox` as a separate environment, never a mode a production node switches into,
so a test certificate can never seal a passport presented as real.

## Reference topology: one VM per operator

```mermaid
flowchart TB
    I((Internet)) -->|443| P[TLS proxy: Caddy or Nginx]
    P -->|api.operator.example| N[dpp-node 127.0.0.1:8001]
    P -->|dpp.operator.example| R[dpp-resolver 127.0.0.1:8003]
    N --- DB[(PostgreSQL 17)]
    N --- Q[NATS]
    R --- C[(Redis)]
    R -->|cache miss| N
    subgraph VM["One VM per operator (Docker Compose)"]
        P
        N
        R
        DB
        Q
        C
    end
```

- **The node is single-tenant.** One VM per operator puts the isolation boundary at the
  machine, with no shared data path. A second operator is a second VM with the same
  Compose file.
- **The stack is the shipped `docker/docker-compose.yml`:** PostgreSQL 17, Redis, NATS,
  node and resolver, with volumes `pg-data`, `node-data` (the signing key),
  `node-plugins`, `redis-data` and `nats-data`.
- **Sizing:** a small VM (2 vCPU, 4 GB RAM, 40 GB disk) is a reasonable starting
  point for one operator. Measure before you scale.
- **Region:** place the VM and its backups in the EU if data residency matters to the
  operator.

An orchestrator such as Kubernetes adds little here: its value is packing tenants onto
shared machines, which this design rules out.

## Bring-up

### 1. Names

Use two hostnames on the operator's domain:

| Host | Serves | Public |
|---|---|---|
| `api.operator.example` | The node: the operator API and `/.well-known/did.json` | The DID document must be public; restrict the API by network if you can |
| `dpp.operator.example` | The resolver, which QR codes point at | Yes |

`DID_WEB_BASE_URL` is the origin that serves `/.well-known/did.json`, and
`RESOLVER_BASE_URL` is the QR code origin. Both are effectively permanent: the DID
identifies the signer, and the resolver URL is signed into every passport. Decide them
before the first publish. The DID is made of the host and the port alone, so
`DID_WEB_BASE_URL` takes no path, and each node needs a host name of its own, or a public
port of its own.

### 2. Harden the VM

- SSH keys only (`PasswordAuthentication no`), a non-root user in the `docker` group.
- Firewall: allow 22, 80 (ACME) and 443; deny the rest.
- `fail2ban` and unattended security upgrades.
- **Bind the containers to loopback**, so only the proxy reaches them. The shipped
  Compose file publishes on all interfaces; change the node's mapping and the
  resolver's first one, and keep the resolver's second, which publishes its metrics
  listener on loopback only. The resolver's per-address limit relies on this too (see
  [Limiting request rates](#limiting-request-rates)):

  ```yaml
  node:
    ports: ["127.0.0.1:${NODE_PORT:-8001}:8000"]
  resolver:
    ports: ["127.0.0.1:${RESOLVER_PORT:-8003}:8003", "127.0.0.1:9101:9101"]
  ```

### 3. TLS proxy

```caddyfile
api.operator.example {
    reverse_proxy 127.0.0.1:8001
}
dpp.operator.example {
    reverse_proxy 127.0.0.1:8003
}
```

Caddy obtains and renews the certificates.

#### Limiting request rates

The node limits one thing itself: how many bulk imports run at once.
`IMPORT_MAX_CONCURRENT` (default 2) is checked after the caller is authenticated and
before the upload is read. An import that finds no free slot gets `429` with a
`Retry-After`, and `import_rejections_total{reason="busy"}` counts it. An import over
100 rows keeps its slot while its background job runs, so the `202` does not free it,
and an upload that has not arrived after 120 seconds is refused with `400` and gives
its slot back. An upload over 5 MiB is refused with `400` as it is read. A request
that carries an `Idempotency-Key` is admitted the same way, ahead of the idempotency
layer, so a keyed upload is held to the same cap, deadline and size limit as an
unkeyed one. `BATCH_CONCURRENCY` bounds the rows one import writes at a time.

**The node does not limit request rates.** The public passport reads, the credential
read (which is unauthenticated and fetches the issuer's DID document) and the
authenticated API accept whatever reaches them. Set per-address and per-credential
rates in front of the node, at the proxy or a network service. The node does not read
`X-Forwarded-For`, so a limit inside it would see one address, the proxy's.

**The resolver does limit per address.** It allows `RATE_LIMIT_RPM` requests a minute
from one address (default 120, in a fixed one-minute window), answers the rest with
`429` and `Retry-After: 60`, and counts them in `rate_limit_rejections_total`. Health
and readiness probes are exempt. Compose passes `RATE_LIMIT_RPM` and
`TRUST_FORWARDED_FOR` from `.env` to the resolver container, with those defaults.

Which address it counts is the decision to make. With `TRUST_FORWARDED_FOR` unset or
`false` it counts the TCP peer, which behind the proxy is the proxy: every visitor
shares one `RATE_LIMIT_RPM` budget, so the whole public gets 120 requests a minute.
**Set `TRUST_FORWARDED_FOR=true` in `.env` for this topology.** The resolver then counts
the last address in `X-Forwarded-For`, the one the proxy put there. That is safe only
when both of these hold:

- **The proxy is the only way in.** With the resolver port bound to loopback (step 2)
  it is. A client that can reach the resolver directly can send any `X-Forwarded-For`
  and take a fresh budget on every request.
- **The proxy sets the header.** It may replace what the client sent or add to it:
  either way its own entry is the last, and that is the one counted. Caddy's
  `reverse_proxy` replaces it by default and adds to it when the connecting address is
  in `trusted_proxies` (checked on Caddy 2.11). nginx does either, with
  `proxy_set_header X-Forwarded-For $remote_addr;` or `$proxy_add_x_forwarded_for`. A
  proxy that passes the client's header through untouched makes the count the
  client's choice. If a proxy adds its entry as a separate header line, the last line
  is the one read.

Behind a CDN or another proxy in front of yours, the last entry is that proxy's
address, not the visitor's, so visitors who arrive through the same address share one
budget. Limit at that layer instead.

To check it behind your proxy, send ten more requests than the limit from one machine,
inside one minute, then one request from a second machine. Set `LIMIT` to your
`RATE_LIMIT_RPM` and `URL` to a published passport's address:

```bash
LIMIT=120
URL='https://dpp.operator.example/dpp/<a-published-id>'
for i in $(seq $((LIMIT + 10))); do
  curl -s -o /dev/null -w '%{http_code}\n' "$URL"
done | sort | uniq -c
```

The first machine sees `429` for the requests past `LIMIT`, and the second machine's
request must not. If it does, the resolver is counting the proxy's address.

For the limits you set in front of the node:

- **Caddy** has no rate-limiting handler in its standard build. The usual one is a
  third-party module compiled in with `xcaddy`, which is not part of the Caddy
  project and keeps its counters in memory only. A custom build is also not updated by
  the distribution's package, so you take on patching Caddy yourself.
- **nginx** limits requests with `limit_req_zone` and `limit_req`, and `limit_conn`
  bounds open connections. Return `429` with `limit_req_status`.

Whichever you use, test it: send more than the limit and confirm the extra requests are
refused, since a limit that was never exceeded is untested.

### 4. Configuration

`.env` is the contract between you and the node. Set `chmod 600 .env`.

| Variable | Required | Guidance |
|---|---|---|
| `DATABASE_POSTGRES_PASS`, `DATABASE_APP_PASS` | Yes | 32+ random characters each |
| `KEY_STORE_PASSPHRASE_FILE` | Yes, or the value itself in `KEY_STORE_PASSPHRASE` | The passphrase is generated and kept in the secret store and in a sealed offline copy. Losing it loses the signing identity. See [Where the secrets come from](#where-the-secrets-come-from) |
| `SECRETS_DIR` | With any `..._FILE` | The folder on the host that the secret store fills. The node sees it as `/run/secrets` |
| `DID_WEB_BASE_URL` | Yes | `https://api.operator.example` |
| `RESOLVER_BASE_URL` | Yes | `https://dpp.operator.example` |
| `SIGNING_KEY_ALGORITHM` | No | `EdDSA` (default), `ES256`, `ES384` or `ES512`: the algorithm of the key the node generates the first time its key store has none. It never changes an existing key; use a rotation. A key store that holds an EC key does not open in a build from before dpp-core 0.25.0, so choosing any ES algorithm ends the option of rolling the node back past that release |
| `KEY_STORE_PATH` | Set by Compose | Leave it on the `node-data` volume; anywhere else, a container recreate loses the key |
| `LOST_SIGNING_KEY` | No | Only when a signing key is lost for good: the name the refused start gave it. See [When the signing key is missing](#when-the-signing-key-is-missing) |
| `ADMIN_USERNAME`, `ADMIN_PASSWORD_FILE` (or `ADMIN_PASSWORD`) | For onboarding | Remove them once API keys exist, unless you want the recovery path available |
| `ODAL_VERSION` | Yes | A release number without the tag's `v` (tag `v0.14.0` is image `0.14.0`). Never `latest`. Record the image digest you deploy, and pin the PostgreSQL image digest too |
| `NODE_PROFILE` | No | Leave unset (`development`) until every required trust port can be live. A value that is not exactly `development`, `sandbox` or `production` stops the node at boot |
| `TRUST_FORWARDED_FOR` | For the reference proxy | `true`, so the resolver rate-limits each visitor and not the proxy. Only with the resolver bound to loopback and a proxy that sets `X-Forwarded-For`; see [Limiting request rates](#limiting-request-rates) |
| `RATE_LIMIT_RPM` | No | Requests a minute per address at the resolver. Default 120 |
| `CACHE_TTL_SECS` | No | The resolver's cache lifetime in seconds, default 30. It is also the longest the resolver shows a passport as active after a suspension or recall, so raise it only knowing that. A proxy or CDN in front of it may keep an answer for 45 seconds more |
| `METRICS_ADDR` | No | The node's listener only; keep it on loopback. The Compose file fixes the resolver's own. See [METRICS-PLAN.md](METRICS-PLAN.md) |
| `PLUGINS_DIR` | Set by Compose (`/plugins`) | Put the signed product group `.wasm` files and their `.sig` files on the `node-plugins` volume, and set `PLUGIN_SIGNING_KEY` |
| `RULESET_BUNDLE_PATH`, `RULESET_PUBLISHER_PUBKEY` | No | Both or neither. The key is bare base64url for an Ed25519 publisher, or a JWK that carries its algorithm for one that signs under ES256; a bundle signed under another algorithm than the pinned key's is refused. A bad bundle keeps the last good one and increments `ruleset_load_failures_total`. A new bundle is taken within `RULESET_POLL_INTERVAL_SECS` (default 300), or at once with `odal ruleset reload` |
| `DATABASE_MIGRATE_URL` | Set by Compose | For the `migrate` service only, which applies the migrations and exits before the node starts. The node is given neither this nor `DATABASE_POSTGRES_PASS`, so it holds only the application role. For a database outside this Compose file, run `dpp-node migrate` with it set |
| `CORS_ALLOWED_ORIGINS` | No | Only a browser front end's origin |
| `SEAL_*` | No | Sealing is experimental. Leave it unset, or use `SEAL_PROVIDER=local` to exercise the seal paths with clearly unqualified seals |
| `EU_REGISTRY_*`, `BACKUP_S3_*`, `SNAPSHOT_*` | No | Leave unset until the service exists; see `.env.example`. Give their secrets as files too |

#### Where the secrets come from

In production the secrets come from a secret store, a system of its own that keeps them,
controls who reads them and records it. `.env` then holds no secret but the two passwords
of the bundled database. Values in `.env`, or plain files on the VM's disk, are for a
test or one small machine: whoever copies the disk has the passphrase and the key store
it protects.

The store hands a secret to the node as a file. Every secret setting can name one:
`KEY_STORE_PASSPHRASE_FILE` in place of `KEY_STORE_PASSPHRASE`, and so on for each
setting that [`.env.example`](../../.env.example) lists.

```bash
# .env
SECRETS_DIR=/run/odal-secrets
KEY_STORE_PASSPHRASE_FILE=/run/secrets/key_store_passphrase
ADMIN_PASSWORD_FILE=/run/secrets/admin_password
```

`SECRETS_DIR` is the folder on the host, and the node sees it as `/run/secrets`,
read-only. No other container gets it. What the folder needs:

- **It is in memory.** `/run` is on a systemd distribution, so the folder is gone after a
  reboot. Let systemd make it at every boot, before Docker starts:

  ```bash
  echo 'd /run/odal-secrets 0700 1000 1000' | sudo tee /etc/tmpfiles.d/odal-secrets.conf
  sudo systemd-tmpfiles --create odal-secrets.conf
  ```

  Until the store has filled it, the node stops with a message and Docker starts it again.
- **The node's user can read it, and nobody else.** In the container the node runs as user
  and group 1000, so each file belongs to user 1000 and has mode `0400`. A store that runs
  as a user of its own can keep the files its own, with group 1000 and mode `0440`; the
  folder then belongs to that user with mode `0750`. Nobody but the owner may be able to
  write to the folder: who can do that can replace a file they may not change.

  On the host, user 1000 is often the first account that was made, and that account can
  read these files too. See who it is with `getent passwd 1000`: it has to be the account
  that runs `odal`, or one that nobody uses.
- **It is outside the install directory**, so that a copy of the install holds no secret.

What can fill it: the agent of a secret store such as OpenBao or HashiCorp Vault, which
writes files and renews them, or a systemd unit that decrypts credentials with
`systemd-creds`. On Kubernetes the Secrets Store CSI driver mounts the files into the pod,
and there you set the `..._FILE` paths yourself and need no `SECRETS_DIR`.

`odal` never writes a secret. `odal up` on a `prod` profile checks the files before it
starts anything: that they exist, are not empty, are closed to other users and hold no
sample value. What the user who runs `odal` may not read is left for the node to refuse.
The node reads the files once, as it starts. After changing one, restart the node.

`odal bootstrap` reads the admin password from the same folder. An account that may not
read it hands the password over on standard input:

```bash
sudo cat /run/odal-secrets/admin_password | odal --profile prod bootstrap --admin-pass -
```

A node does not start when a setting is given both ways or its file cannot be used, and
the message names the setting. It never runs on without the secret.

**A database, NATS or Redis outside this Compose file:** the file sets `DATABASE_URL`,
`NATS_URL` and `REDIS_URL` itself, so the file form in `.env` would be the second one and
stop the start. Replace the line in the Compose file instead, for example by
`DATABASE_URL_FILE: /run/secrets/database_url`, and remove `DATABASE_URL` and `NATS_URL`
from `.env`: the sample file sets both, and the node is given all of `.env`. Give the
`migrate` service its own login, which the node must not have. The resolver needs its own
secrets folder for `REDIS_URL_FILE`, mounted as the node's is. Between two machines use
`tls://` for NATS: with `nats://` the login may cross the network unencrypted, and the node
warns about it at each start.

**What this does not solve:** once the node runs, the unlocked signing key is in its
memory. See [Key custody](#key-custody).

### 5. First start

```bash
docker compose --env-file .env -f docker/docker-compose.yml up -d
```

With `ODAL_VERSION` pinned this runs the published images; add `--build` to compile the
same Dockerfiles from the checked-out source. On first start PostgreSQL runs
`ops/bootstrap/` (which creates the `odal_app` role), the `migrate` service applies the
migrations and exits, and then the node starts. When its health checks are green,
onboard as in the [operator setup](../guides/OPERATOR-SETUP.md#3-onboard).

### 6. Go-live checks

Do all seven and record the results. They are also the baseline for later incidents.

1. Call the authenticated `GET /vault/api/v1/node/state` and confirm `profile`, each
   port's `trustMode`, and `rulesetVersion`. The public `/health` only answers
   `{"status":"ok"}`, so a probe there checks nothing else.
2. Create and publish a test passport with an API key.
3. Resolve it on the resolver host as JSON-LD and as HTML; the signature must verify.
4. Scan its QR code with a phone on mobile data, not the VM's network.
5. Tamper test, on the passport from step 2. Set `ID` to its id, and read what the
   resolver answers with:

   ```bash
   curl -s -o /dev/null -w '%{http_code}\n' -H 'accept: application/ld+json' "https://dpp.operator.example/dpp/$ID"
   ```

   1. Change its content. The **database** must refuse, with `ODAL_RETENTION`: a
      published passport is locked, for the superuser too.

      ```bash
      docker compose --env-file .env -f docker/docker-compose.yml exec -T postgres psql -U postgres -d odal -c \
        "UPDATE odal.passport SET doc = jsonb_set(doc, '{productName}', '\"changed\"') WHERE id = '$ID'"
      ```

   2. Break its signature, which the lock does not cover, by reversing the last 20
      characters. The **resolver** must answer `409` once its cached copy has expired
      (`CACHE_TTL_SECS`, 30 seconds by default).

      ```bash
      docker compose --env-file .env -f docker/docker-compose.yml exec -T postgres psql -U postgres -d odal -c \
        "UPDATE odal.passport SET doc = jsonb_set(doc, '{publicJwsSignature}', to_jsonb(left(doc->>'publicJwsSignature', -20) || reverse(right(doc->>'publicJwsSignature', 20)))) WHERE id = '$ID'"
      ```

   3. Run the second statement again. It undoes itself, and the resolver answers `200`.

   A changed field would not give a `409` even if the lock were bypassed. The resolver
   serves what was signed and not what is stored, so a reader would go on getting the
   original.
6. Verify the audit trail is intact (generate a dossier and `odal verify` it).
7. Stop the node during a publish and restart it. The registry outbox row must still be
   there.

## Day-2 operations

### Backups

Back up these together, and off the VM:

- `pg_dump -Fc` of the `odal` database, nightly.
- `keystore.enc` from the `node-data` volume, and again after every key rotation. A node
  whose published passports were signed with a key that is not in it does not start.
- The `node-plugins` volume, if plugins are installed: each plugin with its `.sig` file.
  A node restored without them still starts, and those product groups then run with no
  compliance check. The command is under
  [Upgrading with plugins installed](#upgrading-with-plugins-installed).
- The bucket of the back-up copies, if `BACKUP_S3_BUCKET` is set. The node writes a copy
  once, when it publishes, and never again. Versioning on the bucket, or a copy with
  another provider, does this.

The snapshot bucket can be rebuilt: a running node writes each snapshot again once it is a
day old, for up to 48,000 passports a day. Snapshots are what a reader gets when the node is
down, so back the bucket up if they must survive losing the node and the bucket together.

Send them to versioned object storage with a retention period. Never store
the key-store passphrase, or anything from `SECRETS_DIR`, beside them: the secret store has
its own backup. Redis and NATS hold caches and replayable events; leave them out.

**Restore monthly** on a scratch VM: restore the dump, the key store and any
plugins, start the node, and check that an old passport still resolves and verifies. Aim
for under an hour. An untested backup is not a backup. A real restore can bring erased
evidence back: see [below](#erasing-evidence-past-its-retention).

### Erasing evidence past its retention

Evidence bytes are kept separately from their hashes, citations and delivery figures.
The node does not erase them automatically. Review the admin-only
`GET /vault/api/v1/evidence-files/erasable` response or run
`odal unsold-goods erasable`; it reports the basis and every citation considered.
To erase files on that list, name them: `odal unsold-goods erase <sha256>... --yes`. Only
the files you name are erased. Each is checked again first, and the answer says which were
kept. If the answer is lost, send the same command again: it also lists what the first one
erased.

The operation removes only eligible content bytes and appends an immutable erasure
record. Hashes, record links and `missing-evidence` results remain; a later export
keeps the citation in `manifest.json` with `erasedOn` and omits the corresponding
`files/<sha256>` entry. Reattaching an erased hash is refused with `409`.

A backup made before an erasure still holds the bytes, until its own retention ends.
Restoring it brings them back, and the record of their erasure is gone. After such a
restore, start the node and run `odal unsold-goods erasable` before anyone else uses it: the
files are on the list once more, unless something new cites them, and can be erased again.

### Monitoring

| Probe | Where it runs | What it can check |
|---|---|---|
| External uptime check on `https://dpp.operator.example/health` and one known passport | Any uptime service | Liveness only. Do not give an external service an API key: even a `read` key reads every passport |
| `trust_mode` and the other series on the metrics listener | The resolver's: on the VM (Prometheus, or a cron job reading `/metrics`). The node's: only inside its own container, until the Compose file publishes it | Trust mode per port, signing failures, outbox backlogs, ruleset failures. Needs no credential |

The Compose file publishes the resolver's metrics listener on the VM's
`127.0.0.1:9101`, which is where `rate_limit_rejections_total` and the resolver's
other series are read. It does not publish the node's listener; see
[METRICS-PLAN.md](METRICS-PLAN.md#where-metrics-are-served).

Alert at least on: `trust_mode` below its expected value for any port,
`signing_failures_total` increasing, `registry_outbox_stalled > 0`,
`ruleset_load_failures_total` increasing, and disk above 80%. Rules are in
[METRICS-PLAN.md](METRICS-PLAN.md#starter-alert-rules).

`KEYSTORE_INTEGRITY_FAIL` at start means the key store failed its integrity check
(tampering, or a wrong passphrase) or could not be read: page. `KEYSTORE_LOCKED` means
another process holds the store, typically an overlapping restart or a second node on
the same volume: it does not page. Make sure only one node runs on the volume.
`SIGNING_KEY_MISSING` means the node did not start because its key store is not the one
its passports were signed with: page, and see
[When the signing key is missing](#when-the-signing-key-is-missing).

#### A stalled registry row

A row is stalled once it has been tried eight times without settling. The node keeps
trying it with backoff, so the alert says a person should look, not that anything is
lost. `GET /vault/api/v1/dpp/{dppId}/registry` says where the passport stands.

- A **`pending`** row is one the registry has not taken: it is unreachable or refuses
  the payload, and the row's `message` says which. If the payload is refused every
  time, or the product was withdrawn before it was ever registered, the node would
  retry it for as long as the passport stays published;
  `odal registry abandon <passport-id> --reason "…"`
  (`POST /vault/api/v1/dpp/{dppId}/registry/abandon`, admin scope) ends it. It does
  not take your word that the registry has nothing: the registry's task list is read,
  and it is refused unless **all** of it was read and none of it reports this
  passport's unique product identifier, because a first attempt that got through and
  lost its reply looks exactly like one that never did. A submission the registry
  does hold is a `409` naming its correlation identifier; a list too long to read, or
  a task still being checked, is a `422`. It also refuses a row the node has not yet
  tried, or is about to, so wait for an attempt to fail. The row becomes `abandoned`,
  counted separately on `GET /vault/api/v1/registry` and in the
  `registry_outbox_abandoned` gauge, and no longer counts as stalled; the **passport
  stays published**, so say so wherever you declared it registered. The write is in
  the audit trail as `registry_abandoned` with your reason. Publishing the passport
  again queues it afresh.
- A **`submitted`** row is one the registry holds and has not ruled on, and the node
  polls it by the correlation identifier it was given. If a crash or a failed write
  lost that identifier, the node looks the submission up by the unique product
  identifier the passport was submitted under, and logs *recovered the correlation
  identifier* when it finds it. Nothing more is needed then.

Two cases mean a person is needed, and the row's `message` says which:

- *More than one registry submission reports this passport's unique product
  identifier* names the candidates. A successor can be submitted under its
  predecessor's identifier, so the node does not choose between them.
- *Not found among its tasks* is looked for again on every attempt, and a row that
  never finds it stalls. The message says whether all of the task list was read. When
  it was not, and one submission among the tasks read reports the identifier, the log
  line *one registry submission reports this passport's unique product identifier,
  and not every task was read* names it. It may be a predecessor's, beside this
  passport's own task that is still being checked or was not read, so the node does
  not record it.

Either way, read the right correlation identifier off the registry's own dashboard and
record it: `odal registry handle <passport-id> <correlation-id>`
(`POST /vault/api/v1/dpp/{dppId}/registry/handle`, admin scope). The node reads that
submission back from the registry and **refuses unless it reports this passport's
unique product identifier**, so a typo or a neighbouring passport's handle is not
recorded and the row stays as it was; the refusal names what the registry did show.
Once recorded, the drain polls the submission by it and applies the registry's ruling
on its next pass, and the row stops reading as stalled. The write is in the passport's
audit trail as `registry_handle_recorded`. A row that already holds a handle the
registry gave is refused: that is never overwritten.

A stalled **transfer notification** is one the registry answered with something the
node could not read as accepted or refused: still processing, or a state the row's
`message` quotes. It is sent again under the same idempotency key each time. Whether
the registry's transfer route de-duplicates on that key has not been observed, so a
notification that stalls may have been taken more than once: check the registry's own
record of the handover before treating repeats as harmless, and raise a state that never
settles with the registry. A notification the registry answers as already held (a
`409` naming the replayed key) is closed as notified. That answer says the registry has
it, not that it has applied the handover, and the node has no way to ask, so confirm a
handover that matters in the registry.

### Logs

The node, `dpp-node migrate` and each standalone service write JSON, one object to a
line, or human-readable text with `LOG_FORMAT=pretty`. `LOG_LEVEL` filters what is
written: unset or blank means `info`, and a value that cannot be read stops the start.
A program that cannot start, or that ends on an error, writes the reason as an `ERROR`
line on standard output, at every `LOG_LEVEL`, and exits with a failure code.

Every request the node or the resolver serves has one id:

- the trace id of the caller's `traceparent` header
  ([W3C Trace Context](https://www.w3.org/TR/trace-context/)), when that header is
  valid;
- otherwise the caller's own `x-request-id`, when that is 1 to 128 ASCII characters
  with no space or control character among them;
- otherwise a new UUIDv7.

It is answered in the `x-request-id` header. An error answered as JSON also has it in
the body, as `requestId`, unless the body is over 64 KiB; the header has it either way.
Every log line written while the request is served carries it as `request_id` on the
`request` span, beside the method and the route as it is mounted, at every `LOG_LEVEL`.
That includes the rows of an import, which finish after the upload has been answered.
The same id is on the audit entries the request writes, and each webhook delivery it
causes sends it as `X-Odal-Request-Id`.

To follow a request, take the id from the response and search for it in place of
`REQUEST_ID`:

```bash
docker compose logs node | grep -F -- 'REQUEST_ID'
```

The resolver's read of a passport from the node is a request of its own, with its own
id. A request the resolver's rate limit refuses is answered before it gets one.

#### What never goes into a span or a log field

- A passport's content, or what an uploaded file holds.
- A credential: an `Authorization` value, an `X-DPP-Credential`, an API key, the admin
  password or the key store passphrase.
- Personal data, including what a personal-data record holds.
- A request's path or query as the caller wrote it.

A line may say who acted and on what: the caller's `userId`, the first 12 characters of
one of the node's own API keys (the prefix it is looked up by), and the identifiers of
passports and jobs. This holds for a new log line too, at every level.
`no_passport_body_token_or_credential_reaches_a_log_line` in
`crates/dpp-node/tests/smoke.rs` publishes a passport, stores a personal-data record and
presents API keys, Bearer and Basic credentials and access credentials, and fails if
one of them is written at `LOG_LEVEL=trace`.

### Upgrades

1. Back up. Migrations only go forward, so the backup is the rollback.
2. If plugins are installed, replace every precompiled one first; see
   [Upgrading with plugins installed](#upgrading-with-plugins-installed).
3. Bump `ODAL_VERSION` on a staging VM and run go-live checks 1 to 3. Compose stops the
   old node before the `migrate` service starts, so nothing uses the schema while it
   changes; an orchestrator of your own has to do the same. If `migrate` fails, the node
   is not started, and the log of `migrate` says which migration it was. The way back is
   the backup, with the version **and** the `docker-compose.yml` that ran before: an
   image of 0.17 or earlier does not know `migrate`, and does not start from this file.
4. Repeat on production.
5. Compare `rulesetVersion` on `/vault/api/v1/node/state` before and after.
6. Record the upgrade (version, digest, date, result) for the operator.

#### Upgrading with plugins installed

A product group plugin is stored on the `node-plugins` volume in one of two forms. A
`.wasm` is portable: the node compiles it at every start, so a change of Wasmtime does
not affect it. A `.cwasm` is precompiled for one major version of Wasmtime, the runtime
inside the node. A node built on another major version refuses it and **does not
start**, because without the plugin that product group would have no compliance rules.

Do this before every upgrade, on staging and on production, while the old version is
still running. Once the new version has refused the plugin, `odal plugin install` has
no running node to call; before the upgrade, the old version refuses a `.cwasm` built
for the new one.

1. List what is installed. If no file ends in `.cwasm`, there is nothing to replace.

   ```bash
   docker compose --env-file .env -f docker/docker-compose.yml exec node ls -l /plugins
   ```

2. Copy the volume and keep the copy with the backup.

   ```bash
   docker compose --env-file .env -f docker/docker-compose.yml cp node:/plugins ./plugins-backup
   ```

3. For each `.cwasm`, install the `.wasm` of the same plugin, with its own signature
   beside it as `<file>.sig`. The signature of the `.cwasm` does not cover it. If you
   do not have the signed `.wasm`, get it from the plugin's publisher before upgrading.

   ```bash
   odal plugin install ./product-group-battery.wasm
   ```

   The node verifies it, puts it into service without a restart, and deletes the
   `.cwasm`.
4. List the volume again, confirm no `.cwasm` is left, and upgrade.
5. After the upgrade, confirm the node's log has a `plugin loaded` line for each
   product group.

   ```bash
   docker compose --env-file .env -f docker/docker-compose.yml logs node | grep "plugin loaded"
   ```

A `.cwasm` built for the new version can be installed afterwards. It replaces the
`.wasm`, so the next upgrade starts from step 1 again.

**If the node has already refused to start**, its log says `incompatible precompiled
artifact` and names the file. Setting `ODAL_VERSION` back is not a way out: the
migrations are applied before the node loads its plugins, so the database may already be
ahead of the old version. Replace the file on the volume instead. Both copied files must be readable
by every user (mode `0644`), since the node does not run as root.

```bash
chmod 0644 product-group-battery.wasm product-group-battery.wasm.sig
docker compose --env-file .env -f docker/docker-compose.yml stop node
docker compose --env-file .env -f docker/docker-compose.yml cp ./product-group-battery.wasm node:/plugins/
docker compose --env-file .env -f docker/docker-compose.yml cp ./product-group-battery.wasm.sig node:/plugins/
docker compose --env-file .env -f docker/docker-compose.yml run --rm --no-deps --entrypoint mv node \
  /plugins/product-group-battery.cwasm /plugins/product-group-battery.cwasm.old
docker compose --env-file .env -f docker/docker-compose.yml up -d node
```

The node ignores the renamed file, and checks the signature of the new one at start. Do
not only move the `.cwasm` away: the node would start, and that product group would run
with no compliance check.

### Moving a node to another machine

The new machine serves the same passports under the same names, and nobody who scans a
label notices. Move at the same version, and upgrade before or after, not during.

What moves:

| Piece | Where it is | Left behind |
|---|---|---|
| Database | `odal` in PostgreSQL | No passports. API keys, webhooks and the audit trail are in it too |
| Key store | `/data/keystore.enc`, on `node-data` | The node does not start, once it has published anything |
| Secrets | The secret store, or `.env` | Without the key-store passphrase the node does not start |
| Plugins | `node-plugins` | Those product groups run with no compliance check |
| Back-up copies | The `BACKUP_S3_BUCKET` bucket | Gone: the node writes each one only once |
| Snapshots | The `SNAPSHOT_S3_BUCKET` bucket | Missing until the node has written them again: about a day, up to 48,000 passports |
| Settings | `.env` and `docker/docker-compose.yml` | `DID_WEB_BASE_URL` and `RESOLVER_BASE_URL` are inside every signature, so they stay as they are. So does `PLUGIN_SIGNING_KEY` |

Redis and NATS stay behind. A consumer of the event stream has to have read it to the end
before the old node goes.

From step 2 until the DNS names have changed in step 7, no passport can be read. Lower the
TTL of both names the day before. The commands run in the install folder.

1. **New machine:** prepare it as in [Bring-up](#bring-up), with the proxy and its
   certificates. Copy `.env`, `docker/` and `ops/` from the old one. Let the secret store
   fill `SECRETS_DIR`. The two database passwords may be new ones.

   `docker compose` starts without the checks that `odal up` makes first, so make them
   yourself:

   - `ops/bootstrap/` is beside `docker/`. Without it PostgreSQL never gets the node's role.
   - `.env` holds no value from a template, and `RESOLVER_BASE_URL` is the public address.
   - Your shell exports none of the settings in `.env`: Compose would take the shell's value.
   - The secret files have the owner and the mode that
     [Where the secrets come from](#where-the-secrets-come-from) asks for. None is empty or
     holds a value from a template.
   - `docker compose ls` shows no other install of the node. Both would use the same volumes.

   Then start PostgreSQL and nothing else: a node started now would fill the empty database
   before the old one is in it.

   ```bash
   docker compose --env-file .env -f docker/docker-compose.yml up -d --wait postgres
   docker compose --env-file .env -f docker/docker-compose.yml create node
   ```

2. **Old machine:** while the node still runs, replace every `.cwasm` plugin with its
   `.wasm`, as in steps 1 to 3 of
   [Upgrading with plugins installed](#upgrading-with-plugins-installed), and see that none
   is left. A `.cwasm` is machine code made for one kind of processor, and a node that
   cannot load one does not start.

   Save the DID document, to compare with later. Then stop the node and the resolver, and
   leave PostgreSQL running.

   ```bash
   curl -fsS https://api.operator.example/.well-known/did.json > did-before.json
   docker compose --env-file .env -f docker/docker-compose.yml stop node resolver
   ```

   From here on the old node must not start again. Two nodes with one key would write two
   histories for the same passports, and both would report to the registry.
3. **Database.** On the old machine, then on the new one:

   ```bash
   docker compose --env-file .env -f docker/docker-compose.yml exec -T postgres \
     pg_dump -U postgres -Fc odal > odal.dump
   ```

   ```bash
   docker compose --env-file .env -f docker/docker-compose.yml exec -T postgres \
     pg_restore -U postgres -d odal --exit-on-error < odal.dump
   ```

4. **Key store and plugins.** The archive keeps the files' owner, which is the node's user.
   On the old machine, then on the new one:

   ```bash
   docker run --rm -v odal-node_node-data:/data:ro -v odal-node_node-plugins:/plugins:ro \
     -v "$PWD":/move alpine tar czf /move/node-files.tar.gz -C / data plugins
   ```

   ```bash
   docker run --rm -v odal-node_node-data:/data -v odal-node_node-plugins:/plugins \
     -v "$PWD":/move:ro alpine tar xzf /move/node-files.tar.gz -C /
   ```

   Delete both archives from both machines when the move is done: together with the
   passphrase, `node-files.tar.gz` is the signing identity.
5. **Object stores.** If the buckets stay where they are, there is nothing to do. If they
   move, copy every object under the same name, with its `Content-Type` and
   `Cache-Control`, and make the new snapshot bucket readable for everybody. If the
   snapshots' public address changes, set `SNAPSHOT_PUBLIC_BASE_URL`, and keep the old
   address answering, with a redirect for example: it is in the registration of every
   passport published before, and that is not written again.
6. **Start the new node**, and compare before you change the DNS names. Until then the
   names lead to the old machine, so ask the new one by its address:

   ```bash
   docker compose --env-file .env -f docker/docker-compose.yml up -d
   docker compose --env-file .env -f docker/docker-compose.yml logs migrate node
   curl -fsS --resolve api.operator.example:443:NEW_ADDRESS \
     https://api.operator.example/.well-known/did.json | cmp - did-before.json
   ```

   - `migrate` says that the schema is current. If it applied a migration, the versions
     differ.
   - If the node does not start and its log says `SIGNING_KEY_MISSING`, the key store is not
     where it belongs, or is an old copy. Do not set `LOST_SIGNING_KEY`: repeat step 4.
   - There is a `plugin loaded` line for each plugin.
   - `cmp` prints nothing: the DID document is the old node's, byte for byte.
   - A passport published before the move opens through the new resolver, asked in the same
     way with `--resolve dpp.operator.example:443:NEW_ADDRESS`.

7. **Change the DNS names** to the new machine, and run [go-live checks](#6-go-live-checks)
   1, 3 and 4 with a passport that exists. The API keys moved with the database, but `odal`
   keeps its profile and its key in the home of the user who runs it, so give it both once
   more on the new machine:

   ```bash
   odal profile create prod --node-url https://api.operator.example \
     --resolver-url https://dpp.operator.example --kind prod
   odal --profile prod key use
   ```
8. **Old machine:** keep it stopped until the new one has a backup of its own, then delete
   its volumes and its secrets.

The test `crates/dpp-node/tests/node_move.rs` makes this move in the same order. It compares
every public answer, and checks that a piece left behind is noticed.

### When the signing key is missing

The node does not start when the key that signed its last published passport is not in its
key store, and logs `SIGNING_KEY_MISSING` with the key's name. It would otherwise start with
another key: every passport published before would answer `409`, and every one published
after would do so once the right store is back.

`odal up` reports that the services were started, because it does not wait for them. The
node's container restarts again and again, and its log has the reason:

```bash
docker compose --env-file .env -f docker/docker-compose.yml logs --tail 5 node
```

The refused start changes nothing. Find the store that belongs to the database:

| What happened | What to do |
|---|---|
| The `node-data` volume is not mounted, or is a new one | Mount the right volume and start again |
| The database was restored or moved without the key store | Restore `keystore.enc` from the same backup |
| `keystore.enc` is a copy from before a key rotation | Restore the newest copy |
| The key is lost for good | Set `LOST_SIGNING_KEY` to the name in the log, and start |

The last one gives up everything the lost key signed. The node starts and signs with the key
it has, or makes one, and each earlier passport answers `409` until it is signed again. To
sign one again, suspend it and publish it again:

```bash
odal --profile prod passport suspend "$ID"
odal --profile prod passport publish "$ID"
```

Its content, its id and its printed label stay the same. A passport that is superseded,
retired or deactivated cannot be published again, and nobody can verify it any more. The
setting names one key, so it does not accept the next loss. Remove it once a passport has
been published with the other key.

The node compares the last passport it published and no other. A copy from before a rotation
that nothing was published after is not noticed: if that was a rotation after a compromise,
the copy brings the compromised key back into use, so rotate again.

### Signing key rotation

The identity service rotates keys without breaking old signatures. Each key is named by
its own thumbprint, and a JWS's `kid` is the absolute URL of the verification method that
signed it, so `dpp-crypto` resolves archived keys by `kid` as well as the current one.
The test `signature_signed_before_rotation_still_verifies_after` in `dpp-identity`
covers this. A rotation archives the old key and installs the new one in a single write
to the key store, so no state is saved in which the archive exists and the new key does
not.

The new key keeps the algorithm of the one it replaces, unless the request names one:
`"algorithm": "ES256"`, `"ES384"` or `"ES512"` on `POST /internal/keys/rotate`
(the standalone identity service) or `POST /vault/api/v1/signing-key/rotate` (the
node). The old key stays published under its own algorithm, so the DID document lists
each key in its own JWK shape (`OKP`/`Ed25519`, `EC`/`P-256`, `EC`/`P-384` or
`EC`/`P-521`), and every earlier signature still verifies. An algorithm not offered by
the node is refused with `422`.

#### Which algorithm

ES256 remains the interoperability baseline: the OpenID4VC High Assurance
Interoperability Profile 1.0 expects verifiers to support it. P-384 is useful when
matching qualified certificates issued on that curve. P-521 is not verified
everywhere, so choose ES512 when deployment policy requires it and the intended
verifiers support it.

Two things to know before choosing an EC algorithm:

- A key store that holds an EC key does not open in a build from before dpp-core 0.25.0.
  Once one exists, the node cannot be rolled back past the release that introduced it;
  take a backup of the key store first.
- ECDSA signatures are malleable: the same message has more than one valid signature.
  Two things pin a signature's bytes, and both pin the JWS as the node stored it: a
  component reference's `publicJwsHash` is the SHA-256 of the component's compact JWS,
  and a seal covers the SHA-256 of the passport's `jwsSignature`. Another valid
  signature over the same payload matches neither, so it cannot stand in for the stored
  one there. A verifier you build that does not pin bytes should compare what was
  signed, not the signature.

#### Rotating the key of a running node

An operator with an admin API key rotates the key a node signs with from the CLI:

```bash
odal key rotate                    # a new key under the current key's algorithm
odal key rotate --algorithm es256  # a new ES256 key
odal key rotate --algorithm es384  # a new ES384 key
odal key rotate --algorithm es512  # a new ES512 key
odal key rotate --algorithm eddsa  # a new Ed25519 key
```

`odal key` otherwise manages API keys. This command rotates the key the node signs
passports and credentials with, and touches no API key. It calls
`POST /vault/api/v1/signing-key/rotate`, which rotates in the node's own process, so
the node still serves no signing endpoint: the identity service's `/internal/keys/rotate`
is not mounted on it. Only an admin-scoped key may call the route.

Without `--algorithm` the command names no algorithm, and the new key keeps the
current key's: a node that never chose stays on Ed25519, and a node that moved to
ES256, ES384 or ES512 stays on that algorithm when it rotates for hygiene. The
algorithm changes only when the flag names one.

Before:

1. Back up the key store file, and the passphrase separately. This is the one step you
   cannot take afterwards.
2. If you are choosing an EC algorithm, accept that it is one-way for this release.
   Once the key store holds an EC key, even an archived one, a build from before
   dpp-core 0.25.0 refuses to open it, and rotating back to Ed25519 does not remove
   the archived key. The command prints this when the store holds an EC key.

After:

1. Fetch `/.well-known/did.json`. It lists the new key first and the replaced one after
   it, each in its own JWK shape. Record both thumbprints (see below).
2. Read a passport published before the rotation: its proof names the replaced key and
   still verifies. Publish one now: its proof names the new key.
3. The node logs the rotation with the event code `SIGNING_KEY_ROTATED`, naming who
   asked and the old and new key ids. A rotation nobody asked for is the one to alert
   on.

A rotation cannot be undone, and running the command again rotates again. Give the
first run a key: `odal key rotate --idempotency-key <value>`, with the flag you need.
If its answer is lost (a timeout, a dropped connection), run the same command with the
same value and the same arguments within 24 hours: the node replays the first answer
and does not rotate twice. Past 24 hours the node no longer holds the key, and a key
added only on the retry is a new request, so either retry rotates again: check the DID
document before running the command again. The replay also needs the node to have
recorded its first answer. If the node logs "the write committed but its idempotency
record did not; a retry may duplicate" for the rotation, the key is free again a minute
later and a retry under it rotates again: check the DID document there too.

If the node logs that the key store's directory could not be synced, the rotation is in
effect and was answered as one, but a crash before the store is next written may bring
back the store as it was before it. Find out why the directory could not be synced, and
check the DID document after any restart.

A passport being signed while the rotation lands is signed by the old key and names it,
or by the new key and names that. Either way the key is listed in the DID document, so
no passport is left naming a key the document omits.

#### Responding to a compromised signing key

Do not use routine rotation for a suspected key compromise. The compromise operation
revokes the current key and installs its replacement in one key-store write; there is
no separate revoke command to run first. It keeps the current algorithm, so do not
pass `--algorithm`.

1. Record the incident time and the operator taking action. Pause ordinary passport
   creation, publishing, amendment and import workers at the ingress and job queue;
   wait for in-flight requests and jobs to drain. Keep the authenticated key-rotation
   and read routes available. Configure an incident-only exception for amendments:
   allow only the amendment endpoint, called with the designated operator credential
   with write scope from the known operator source, to issue successors. Keep every
   other write route, writer and import worker paused; do not reopen ordinary write
   traffic. Keep this restricted gate in place through inventory, successor issuance
   and reconciliation: a request signed before rotation could otherwise persist
   afterwards and escape the first inventory.

2. Rotate with the compromise flag and a stable idempotency key:

   ```bash
   odal key rotate --compromised --idempotency-key <incident-rotation-id>
   ```

   Save the returned `previousKeyId` and `keyId`. If the response is lost, retry the
   exact command with the same idempotency key and arguments within 24 hours. If that
   replay window is gone, fetch the DID document before deciding whether another
   rotation is needed; do not blindly run it again.

3. Fetch `https://<node-host>/.well-known/did.json` directly and save the response.
   Confirm the new `keyId` is the current authentication method and
   `previousKeyId` is absent from both `authentication` and `verificationMethod`.
   Record the document and its fetch time. A resolver may cache the old document for
   five minutes, so tell verifiers to refresh it before making a current-trust decision.

4. Inventory every passport before changing passport state. Export without a status
   filter so the inventory includes active and inactive records, then match the `kid`
   in each `jwsSignature` or `publicJwsSignature` protected header to `previousKeyId`:

   ```bash
   odal passport export --format json --output ./incident-all-statuses.json
   ```

   Keep the export and any pre-incident evidence dossiers as incident records. Do not
   edit or re-sign a published passport in place.

5. Record what readers and verifiers see before issuing successors. For an affected
   active passport, a public read still returns its frozen signed view and old proof;
   it does not add a `revoked` marker, and the authenticated read still says `active`.
   A bare old JWS checked against the current DID cannot resolve its revoked `kid`,
   so it fails. A pre-compromise evidence file fails its `issuer_key` check: it
   brings the old key along and every signature in it fits, and the current DID
   document does not list that key any more. The node compares with its own document.
   Offline, give the current document yourself. An offline check against a DID
   document saved before the incident still says `VERIFIED`, so tell everyone who
   keeps a copy to fetch it again.

   ```bash
   curl -fsS https://<node-host>/.well-known/did.json -o did-current.json
   odal verify ./<passport-id>-before-compromise.json
   odal verify --offline --did-file did-current.json ./<passport-id>-before-compromise.json
   ```

6. For each affected active passport, generate a fresh dossier and verify it in the
   node. The fresh dossier includes the current DID document, which omits the old key,
   so its old passport proofs must fail the `full_view_signature`,
   `public_view_signature` and `issuer_key` checks. Run the same file through the
   offline dossier verifier; those checks must fail there too. Keep both reports and
   the file.

   ```bash
   odal passport evidence <passport-id> --output ./<passport-id>-after-revocation.json
   odal verify ./<passport-id>-after-revocation.json
   odal verify --offline --did-file did-current.json ./<passport-id>-after-revocation.json
   ```

7. Publish a successor for every affected active passport. Before issuing them, use
   the inventory's `componentRefs` to order affected records child-first. A successor
   changes what the predecessor's public URL serves; any parent still pinning the old
   child signature will fail its `component_graph` check. After a child successor is
   published and verified, update each affected parent patch's complete
   `componentRefs` list: point the child's `reference.uri` at the successor's public
   URI and set `reference.publicJwsHash` to the lowercase-hex SHA-256 of that
   successor's exact `publicJwsSignature`. Preserve each reference's `quantity` and
   `role`, and leave unrelated references unchanged. Then amend and verify the parent.
   Do not amend a parent before all affected child successors it references are ready.
   If the dependency order is ambiguous or cannot be completed, keep the write gate in
   place and escalate rather than publishing a parent with stale pins.

   The published record is immutable, so use the amendment path; it creates and signs
   a new passport and then marks the old one `superseded`. An empty patch preserves
   product content for a passport with no affected component references:

   ```bash
   printf '{}' > ./unchanged-patch.json
   odal passport amend <passport-id> \
     --patch ./unchanged-patch.json \
     --reason "Successor after signing-key compromise" \
     --idempotency-key <distinct-successor-id>
   ```

   For a parent with affected children, use a patch file containing the full updated
   `componentRefs` list instead of `{}`. Hash the compact signature bytes without a
   trailing newline; for example, `printf '%s' '<publicJwsSignature>' | sha256sum`
   prints the digest to record in `publicJwsHash`.

   Use a different stable idempotency key for each passport, and reuse that key and
   the same arguments on a retry. Process and verify each child successor before
   amending a parent that references it. Record each successor id, then generate and
   verify its evidence dossier:

   ```bash
   odal passport evidence <successor-id> --output ./<successor-id>-evidence.json
   odal verify ./<successor-id>-evidence.json
   odal verify --offline --did-file did-current.json ./<successor-id>-evidence.json
   ```

   The new proof must verify against the current DID document, both in the node and
   offline; for a parent, also confirm `component_graph` passes. Confirm the
   authenticated predecessor read says `superseded` and retains its original proof.
   The public URL for the old id resolves to the successor after publication.

8. For matching passports already `suspended`, `retired`, `superseded` or
   `deactivated`, record the id, status, old signing `kid` and proof/evidence file in
   the incident inventory, and leave the record and status unchanged. These are not
   current active passports to reissue: do not reactivate, rewrite, or fork their
   history to work around the lifecycle rule. The current amendment route only accepts
   active passports. A suspended record remains suspended during this incident; if it
   is ever to be reinstated, a new-key successor must be issued before or immediately
   upon unsuspending it, with public reads fenced until the successor is verified.
   The ordinary publish route alone is not a safe reinstatement procedure; if a
   fenced successor path is unavailable, keep the passport suspended and escalate.
   Retired, deactivated and already-superseded records stay in their existing states.
   If an inactive parent references a child whose public proof has changed, inventory
   the resulting component-pin mismatch; do not mutate that inactive parent's
   `componentRefs` or lifecycle state during this procedure.
   Their old signatures remain unverifiable against the current DID; this records the
   compromise accurately and is not repaired by changing the passport's status.

9. While the write gate is still in place, export all statuses again and reconcile
   every `previousKeyId` match against the original inventory. Confirm that no active
   passport still uses the old key, every inactive match is recorded with its
   unchanged status, and no in-flight work persisted an old-key proof. Check the
   structured `SIGNING_KEY_ROTATED` log has `previous_key_revoked=true`; retain the
   rotation response, both DID snapshots, inventories and verification reports. Only
   then resume normal publishing. Any active passport not yet superseded still has an
   old proof that fails against the current DID, so do not mark the incident closed.

### The DID domain is a trust root

A passport is verified against the operator's `did:web` document, which is fetched
over HTTPS from the operator's domain. Whoever controls that domain's DNS records or
its TLS endpoint can change which keys the document names, and so which signatures
verify. The resolver caches a fetched document for five minutes. Nothing in the node
detects a changed document today, and a verifier that trusts only the document trusts
your DNS. Protect the domain accordingly:

- Turn on the registrar's transfer lock and two-factor sign-in for the registrar and
  the DNS provider, and keep the number of people with access small.
- Sign the zone (DNSSEC) where the registrar supports it.
- Publish CAA records that name the certificate authority you use, so no other issuer
  is asked to certify the domain.
- After every key rotation, fetch your DID document and record the thumbprints it
  names. Compare a fresh fetch against that record on a schedule and treat a
  difference you did not make as an incident.

### Key custody

Decide and write down who holds the key-store passphrase:

- **The operator holds it** and enters it at provisioning. Whoever runs the VM cannot
  sign without them.
- **The administrator holds it** in the secret store, with a sealed offline copy.

Either way, the custody arrangement belongs in the operator's records.

What protects the key while the node runs:

- The key store is an encrypted file (AES-256-GCM, key derived from the passphrase
  with Argon2id). The encrypted file plus the passphrase is the signing identity.
- Given as a file from a secret store, the passphrase is in no copy of `.env`, not in
  `docker inspect` and not in the node's environment
  ([Where the secrets come from](#where-the-secrets-come-from)). Given as
  `KEY_STORE_PASSPHRASE`, it is in all three, and anyone who can read one of them has it.
- Keep `.env` readable by the deploy user only (mode `0600`), keep it out of
  version control, and keep it out of any backup that leaves the host. Back up the
  key store file and the passphrase separately.
- The decrypted key is held in the node's memory. There is no hardware-backed or
  remote-signer option today, so a host compromise is a key compromise. Rotate the
  key if the host may have been exposed.

## Go-live checklist

- [ ] Hostnames and the DID origin decided
- [ ] VM hardened; node and resolver bound to loopback
- [ ] TLS live on both hosts; `/.well-known/did.json` reachable publicly
- [ ] `.env` complete, `chmod 600`; secrets in a secret store that hands them to the node
      as files, with a sealed offline copy
- [ ] `ODAL_VERSION` and the PostgreSQL image pinned; digests recorded
- [ ] First start green
- [ ] All seven go-live checks recorded
- [ ] Backup job running, first restore drill done and dated
- [ ] External liveness probe and on-VM `trust_mode` alerting in place
- [ ] Upgrade procedure and key custody written into the operator's records
