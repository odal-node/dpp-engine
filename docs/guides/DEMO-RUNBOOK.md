# Demo runbook

Stand up a node that issues the shipped demo passports and serves them at a URL,
and set the three values that otherwise break the demonstration.

This is the demonstration path. For a real deployment, follow
[OPERATOR-SETUP.md](OPERATOR-SETUP.md); differences are noted where they matter.

## What it shows

1. **One passport, two answers.** The same record read publicly and by a
   credentialed reader: disclosure is decided per field, not per document.
2. **The carrier URL is derived from the product identifier.** Publish mints a GS1
   Digital Link from the passport's GTIN ([section 7](#7-the-carrier-url-is-derived-from-the-product-identifier)
   also covers why the shipped corpus cannot show the non-GS1 form yet).

## Prerequisites

| Requirement | Notes |
|---|---|
| Docker 24+ with Compose v2 | `docker compose version` |
| The `odal` binary | `cargo build -p dpp-cli --release` |
| A domain | Only for a hosted demo. A laptop demo needs none ([section 6](#6-show-the-contrast)) |

## The three settings that decide whether it works

> [!WARNING]
> Read this before running anything. Two of these fail silently.

### 1. `RESOLVER_BASE_URL`: required, and it must be the final host

```bash
RESOLVER_BASE_URL=http://localhost:8003      # or the demo host
```

There is no default; the node, the resolver and `odal up` all refuse to start
without it. `.env.example` ships the laptop value above.

Publish writes this value into every passport's `qrCodeUrl`, inside the signature,
so a wrong value cannot be corrected without reissuing the passport. The resolver
builds its Digital Link redirects on the same value. Set it to the host the demo will
be scanned from before the first publish.

### 2. `CREDENTIAL_ISSUERS_SELF`: without it the contrast disappears

```bash
CREDENTIAL_ISSUERS_SELF=true
```

This makes the node trust its own DID as a legitimate-interest issuer. Without it the
credential directory is not wired, and `GET /vault/credential/dpp/{dppId}` answers
`200` with the public body. Nothing errors, both views render, and they are
identical.

### 3. `CREDENTIAL_ISSUERS_AUTHORITY`: only for the authority tier

Self-trust grants legitimate-interest roles only (repairer, recycler, second-life
operators), because an authority's standing is conferred by a member state, not by
the operator. Showing the authority view needs a second identity, named here by its
DID. Public versus legitimate interest is usually enough.

## 1. Configure

```bash
cp .env.example .env
```

Set `KEY_STORE_PASSPHRASE` and the admin credentials as in the
[README quick start](../../README.md#2-configure), plus:

```bash
RESOLVER_BASE_URL=http://localhost:8003
CREDENTIAL_ISSUERS_SELF=true
```

## 2. Start the stack

```bash
odal up
odal status
```

`odal up` starts the node, the resolver, PostgreSQL, Redis and NATS from
`docker/docker-compose.yml`. `odal status` reports each trust port's mode.

## 3. Onboard the operator

```bash
set -a; . ./.env; set +a
odal bootstrap --legal-name "Demo GmbH" --country DE \
  --address "Musterstrasse 1, 10115 Berlin" --contact-email demo@example.com
# On a fresh node, import the in-scope sample before adding registry identity.
odal passport import ops/demo/samples/battery-post-cutoff.json
odal passport list --json   # import prints counts only; the draft's "id" is what publish takes
odal passport publish <id>  # 422: missing required registry identity
odal facility add --name "Demo plant" --scheme gln --value 4012345000009 \
  --country DE --default
odal operator-id add --scheme lei --value 984500ODALEXAMPLE069 --primary
odal passport publish <id>  # 422: responsible operator not stated
odal operator set --responsible-role manufacturer --responsible-basis marketSurveillanceArt4
odal passport publish <id>  # succeeds
```

`bootstrap` prints the first API key once; keep it. `import` prints counts, not IDs:
take the draft's `id` from `odal passport list --json` (or from the table that
`odal passport validate` with no file prints for drafts) and use it in each
`publish <id>` command. The new complete sample is placed on the market
after the live catalog's 2027-02-18 start date; it demonstrates the registry
identity 422, then the separate responsible-operator 422, and publishes once both
are configured. The six existing passport fixtures under `ops/demo/passports/`
all have 2026 `placedOnMarketDate` values: industrial, EV and LMT report
`notYetBinding`, while portable reports `notCovered`. Those statuses affect the
record-level Annex XIII content gate, not normal structural validation or the
catalog-level registry/operator publish checks.

## 4. Publish the demo passports

The corpus is in `ops/demo/`:

| Directory | Contents |
|---|---|
| `passports/` | 6 2026-dated battery fixtures: 5 complete Annex XIII bodies and 1 minimal portable example |
| `datasets/` | 18 CSV and TSV import fixtures, valid and deliberately broken |
| `dossiers/` | 11 evidence dossiers, including transfer, end of life and tampered ones |
| `samples/` | 4 reference bodies: the baseline battery and textile, plus a post-cutoff complete/incomplete battery pair |

The JSON passports are the only demonstration that a fully populated Annex XIII
battery publishes: the CSV importer cannot carry all of those fields.
`crates/dpp-vault/tests/demo_passports_publish.rs` keeps them publishable.

```bash
odal passport validate ops/demo/passports/01-battery-industrial-nmc.json   # pre-cutoff, notYetBinding
odal passport validate ops/demo/samples/battery-post-cutoff.json          # in-scope industrial battery
odal passport validate ops/demo/samples/battery-post-cutoff-incomplete.json # accepted: a dry run has no content gate
odal passport import ops/demo/passports/01-battery-industrial-nmc.json     # creates a draft
odal passport publish                                                       # every draft, or pass an id
odal passport list
```

### Passport obligation is separate from content completeness

Check the product-group rule on the running node with
`odal product-group show battery`: the live catalog reports that a battery
passport is required from **2027-02-18**. The 2026 industrial and EV samples
(`01` and `04`) therefore report `notYetBinding` when linted, even though their
Annex XIII content is complete. Content completeness answers what the record
carries; it does not move the article's binding date. The samples in
`ops/demo/samples/` show each half. `battery-full.json` and
`battery-post-cutoff.json` are identical except for the placing date, which moves
from 2026-06-01 to 2027-02-19: the date alone puts the second in scope
(`required`). `battery-post-cutoff-incomplete.json` is the complete post-cutoff body
without `manufacturingPlace`, a field the type leaves optional and the guidance
makes mandatory for an industrial battery. `validate` accepts it, because a dry
run does not run the content gate; importing it and running `publish <id>` is
refused with a `422` naming the field, and the same body dated 2026-06-01
publishes, because the gate applies only to in-scope passports. Leaving out a
field the type requires, such as `batteryChemistry`, would fail while the body is
parsed on either side of the cutoff and would show nothing about the gate. A
record's scope is `required` based on `placedOnMarketDate`; that does not determine
the separate registry-identity and responsible-operator publish gates.

Import the 2026 EV (`04`) and portable (`06`) examples as well if you want to
compare their stored records. Run `odal passport lint <id> --json` for each ID from
`odal passport list --json` and inspect `publishReadiness.passportScope.status`: the 2026
industrial and EV examples are `notYetBinding`, the post-cutoff industrial sample
is `required`, and the portable sample is `notCovered` because Art. 77(1) never
names portable batteries. A portable passport is voluntary; its scope result is
not a missing-content error. `lint` refreshes and stores advisory findings as well
as reporting readiness.

## 5. Issue a credential

```bash
odal credential issue did:web:repairs.example \
  --name "Example Repairs Ltd" --role recycler --country DE --valid-for-days 30
```

`--role` defaults to `authorised_repairer`; `recycler`, `remanufacturer`,
`preparer_for_reuse` and `distributor` are the other named roles. `--product-groups`
narrows the credential, and `--product-categories` narrows it further within those
groups, e.g. `--product-groups battery --product-categories ev`. The node refuses a
category none of the named groups' passports can state. The command prints a JWS,
which the holder sends as the `X-DPP-Credential` header.

Authority roles (market surveillance, customs, notified bodies) are refused. The
node publishes no revocation list, so a credential lives at most 90 days.

## 6. Show the contrast

```bash
curl http://localhost:8001/vault/public/dpp/<dppId>
curl -H "X-DPP-Credential: <jws>" http://localhost:8001/vault/credential/dpp/<dppId>
```

The second response adds the Annex XIII point 2 and point 4 content the first omits:
dismantling and safety information, state of health and use history.

If it matches the first, run it with `curl -i`. An `X-DPP-Credential-Out-Of-Scope`
header means the credential verified but does not cover this passport, and its value
names why: `product-group`, `product-category` or `no-product-category`. No header
means the node never verified the credential: check `CREDENTIAL_ISSUERS_SELF` above.

### It works on a laptop

Credential verification resolves the issuer's `did:web`, and outbound fetches go
through `url_guard::assert_public_target`, which requires `https` and refuses loopback
and private addresses. That would rule out a local demo, except that
`HttpCredentialDirectory::with_local_issuer` resolves a credential the node issued to
itself in-process, without a network fetch. A self-issued credential therefore works
on `localhost` with no domain, TLS or tunnel. A credential from another issuer needs
that issuer's DID document to be publicly reachable.

## 7. The carrier URL is derived from the product identifier

Publish (`build_carrier_url` in `dpp-vault`) branches on the scheme of
`productGroupData.productIdentifier` and, for GS1, on the passport's `granularity`:

| Product identifier | Level | Carrier URL | Needs GS1 membership |
|---|---|---|---|
| GS1 (`scheme: gs1`) | model | `{base}/01/{gtin}` | Yes |
| GS1 | batch | `{base}/01/{gtin}/10/{batch}` | Yes |
| GS1 | item, or not stated | `{base}/01/{gtin}/21/{serial}` | Yes |
| Identification link or DID | any | `{base}/dpp/{id}` | No |

No demo passport states a level, so each prints the `/21/{serial}` form with a serial
derived from the passport id. A scan resolves to exactly that passport.

### The non-GS1 form is not in the corpus

All six demo passports carry a GS1 identifier, and
`demo_passports_publish.rs::every_demo_passport_carries_a_gtin` asserts they always
will. The node accepts `scheme: did` and `scheme: identificationLink` identifiers,
which publish with the `{base}/dpp/{id}` carrier and need no GS1 membership (EN 18219
clause 5 allows such schemes), but there is no demo passport showing it. Do not
promise that comparison until a non-GS1 demo passport exists and the guard test is
revisited.

## Where it can run

| Setting | State | Notes |
|---|---|---|
| Local, through the CLI | Ready | Everything above, no domain needed |
| A hosted environment | Depends on your deployment | Deploy well before the demo, so a first failure is not on the day |
| A public website | Link only | A marketing site links to a node; it does not serve passports from a shared endpoint |

Each node serves one operator on its own domain. A shared endpoint serving several
operators' passports would break that isolation.

## Teardown

```bash
odal down
```

This removes the containers. The `node-data` volume (which holds the signing key) and
the PostgreSQL volume remain; remove them with `docker volume rm` if the demo
identity should not persist.
