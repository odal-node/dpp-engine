# dpp-resolver

The public reader for Digital Product Passports: it answers scans of a passport's
digital link (a GS1 Digital Link, or the passport's own `/dpp/{id}` address),
verifies each passport's signature against the operator's `did:web` document, and
serves the public view as HTML, JSON, JSON-LD or an Asset Administration Shell, and
the signature itself. It needs no authentication and runs as its own process,
separate from the node. Part of
[dpp-engine](https://github.com/odal-node/dpp-engine), under the Business Source
License 1.1.

> [!NOTE]
> Pre-production. The routes and response shapes can still change between minor
> versions.

## Try it

With the stack from the
[engine quick start](https://github.com/odal-node/dpp-engine#quick-start) running
and a published passport:

```bash
curl -si "<qrCodeUrl from the publish response>" | head -n 3      # 307 to /dpp/<id>
curl -s -H 'Accept: application/ld+json' http://localhost:8003/dpp/<id>
curl -s -H 'Accept: application/jose' http://localhost:8003/dpp/<id>       # the signature
curl -s -H 'Accept: application/aas+json' http://localhost:8003/dpp/<id>
curl -s -o label.png http://localhost:8003/dpp/<id>/qr
```

Open `http://localhost:8003/dpp/<id>` in a browser for the HTML page.

## Routes

| Route | Answers |
|---|---|
| `GET /01/{gtin}`, plus the `/22/{variant}`, `/10/{batch}`, `/21/{serial}` and `/235/{extension}` forms | A `307` redirect to the passport the label names, handing the query string on. `?linkType=linkset` or `Accept: application/linkset+json` answers a linkset; a link type other than `gs1:pip`, `gs1:dpp` or `gs1:defaultLink` is `404`. Unknown AI combinations under `/01/` are `400` |
| `GET /eh…`, `GET /ex…` | A compressed Digital Link holding an SGTIN-96 or SGTIN-198 EPC, resolved like the label it stands for. Any other EPC scheme is `404`; a link that cannot be decompressed is `400` |
| `GET /.well-known/gs1resolver` | The resolver description file: the GTIN is the one primary key it lists |
| `GET /dpp/{dppId}` | The public view, chosen by `Accept` (below) |
| `GET /dpp/{dppId}/qr` | A QR code PNG for the passport's Digital Link |
| `GET /health`, `GET /ready` | Liveness, and readiness including Redis |

`Accept` on `/dpp/{dppId}`:

| `Accept` | Response |
|---|---|
| `text/html` | The rendered public page ([`dpp-render`](../dpp-render/README.md)) |
| `application/aas+json` | An AAS environment ([`dpp-aas`](https://crates.io/crates/dpp-aas)) |
| `application/json`, `*/*` or none | The signed public payload, byte for byte |
| `application/ld+json` | The same as JSON-LD, with its context, and with the public JWS attached so a consumer can verify it independently |
| `application/jose` | The public JWS, whose payload is the `application/json` answer |
| anything else | `406 Not Acceptable` |

The full description, including the AI 22 and AI 235 forms, is in
[`api/openapi.bundled.yaml`](../../api/openapi.bundled.yaml).

## GS1 conformance

The GS1 routes were assessed against all 25 criteria of the GS1 Conformant Resolver
Standard, release 1.2.1, and **conformance is not claimed**: one mandatory criterion,
decompressing an EPC binary string, is met for two of the schemes that can name a
GTIN. [`GS1_RESOLVER_CONFORMANCE.md`](../../docs/architecture/GS1_RESOLVER_CONFORMANCE.md)
has the criterion-by-criterion table, and `tests/gs1_conformance.rs` the tests behind
it.

## How a request is served

```mermaid
sequenceDiagram
    participant S as Scanner
    participant R as dpp-resolver
    participant C as Redis
    participant V as dpp-node (/vault/public)
    S->>R: GET /dpp/{id}
    R->>C: cached public view?
    alt cache miss
        R->>V: GET /vault/public/dpp/{id}
        R->>C: store for CACHE_TTL_SECS
    end
    R->>R: verify the JWS against the operator's did:web key (fails closed)
    R-->>S: HTML, JSON, JSON-LD, JWS or AAS
```

`CACHE_TTL_SECS` (default 30) is also the longest the resolver serves a passport as it was
before a suspension or correction, so raise it only with that in mind. Every served
passport, in any representation, carries `Cache-Control: public, max-age=30,
stale-while-revalidate=15`, so a proxy or CDN in front may keep it for 45 seconds more at
the most. The operator's DID document is
kept for five minutes, and asked for again at once when a passport names a key it does
not list, so a passport signed with a newly rotated key is served straight away.

The native binary applies a per-IP fixed-window rate limit (`RATE_LIMIT_RPM`, default
120); health and readiness probes are exempt.

When `SCAN_INGEST_URL` is set, the resolver counts resolutions per passport, day and
view in memory and flushes the totals to the node over mTLS. No IP address, user
agent or session is recorded. It is off by default.

On SIGTERM, or Ctrl-C, the resolver accepts no new connection, answers the requests it
has, sends the scan counts it still holds and exits 0, after 8 seconds at the latest.

## Configuration

| Variable | Default | Purpose |
|---|---|---|
| `REDIS_URL` | required | Response cache |
| `RESOLVER_BASE_URL` | required | This resolver's public origin, used for redirects and canonical links |
| `VAULT_BASE_URL` | `http://vault:8001` | The node's vault, for cache misses |
| `OPERATOR_DID_URL` | derived from `VAULT_BASE_URL` | The `did:web` document holding the verification key |
| `CACHE_TTL_SECS` | `30` | Cache lifetime |
| `RATE_LIMIT_RPM` | `120` | Requests per minute from one client address. A value that is not a whole number, or is `0`, stops the resolver at start-up; a blank one counts as unset |
| `TRUST_FORWARDED_FOR` | `false` | Count the last address in `X-Forwarded-For` (the one the proxy added) instead of the TCP peer. Set it behind a proxy that is the only way in and sets that header; see the [production runbook](../../docs/ops/PRODUCTION-RUNBOOK.md#limiting-request-rates) |
| `RESOLVER_PORT` | `8003` | Listening port |
| `METRICS_ADDR` | `127.0.0.1:9101` | Private Prometheus listener. Empty disables it. The Compose file sets `0.0.0.0:9101` inside the container and publishes it on the host's loopback only |

The scan-telemetry variables are in the RESOLVER section of
[`.env.example`](../../.env.example).

## Modules

```text
src/
├── main.rs      configuration, rate limiter, cache, metrics, server
├── router.rs    routes and content negotiation
├── handlers/    JSON, HTML, AAS, QR, Digital Link and health handlers
├── infra/       Redis cache, did:web fetch and JWS verification, scan counter
└── domain/      passport id parsing, EPC binary strings
```

## Licence

[Business Source License 1.1](../../LICENSE).
