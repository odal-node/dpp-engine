# Operator setup

Deploying and running a self-hosted Odal Node, from an empty host to issuing
passports. For a local trial, the [README quick start](../../README.md#quick-start) is
shorter. For production topology, hardening and key custody, see
[PRODUCTION-RUNBOOK.md](../ops/PRODUCTION-RUNBOOK.md).

> [!NOTE]
> Pre-production. Prebuilt images are not public yet, so build the stack from a clone
> of this repository (`odal up` does this automatically inside a clone).

## Prerequisites

| Requirement | Notes |
|---|---|
| Docker 24+ with Compose v2 | `docker compose version` |
| A domain you control | The `did:web` identity and the QR code origin are derived from it |
| TLS termination | A reverse proxy (Caddy, Nginx) in front of the node and the resolver |
| The `odal` binary | `cargo build -p dpp-cli --release`; no prebuilt binary is published yet |

## 1. Configure

Run `odal` with no arguments for guided setup, or script it as below. Either way, the
deployment directory needs `docker/docker-compose.yml`, `ops/bootstrap/` and a `.env`
beside them. Inside a clone they already exist; elsewhere `odal init` scaffolds them.

```bash
odal profile create prod --node-url https://node.example.com \
  --resolver-url https://dpp.example.com
odal --profile prod init       # scaffolds what is missing; never overwrites
cp .env.example .env
```

Set at least these in `.env` (never commit it; `odal` never writes it):

```bash
DATABASE_POSTGRES_PASS=<random>          # PostgreSQL superuser, used for migrations
DATABASE_APP_PASS=<different random>     # odal_app, the role the node connects as
KEY_STORE_PASSPHRASE=<random>            # protects the signing key
DID_WEB_BASE_URL=https://node.example.com
RESOLVER_BASE_URL=https://dpp.example.com
ADMIN_USERNAME=<not "admin">
ADMIN_PASSWORD=<random>
```

`openssl rand -base64 32` produces suitable values.

For production, keep `KEY_STORE_PASSPHRASE` and `ADMIN_PASSWORD` out of `.env`: let a
secret store hand them to the node as files, with `SECRETS_DIR`,
`KEY_STORE_PASSPHRASE_FILE` and `ADMIN_PASSWORD_FILE`. See
[Where the secrets come from](../ops/PRODUCTION-RUNBOOK.md#where-the-secrets-come-from).

`RESOLVER_BASE_URL` is printed into every QR code at publish time and cannot be
changed afterwards. Set it to the resolver you will run before you publish anything.

A `prod` profile runs a secrets preflight before `odal up` and refuses known
development values: `admin`, `dev_only_password` and `change_me_in_env`. A secret given as
a file is checked too: the file has to exist, hold something and be closed to other users.
The values are read from `.env`. One exported in your shell counts only for the two database
passwords and `RESOLVER_BASE_URL`, because Compose passes no other on to the node.

Once API keys exist, `ADMIN_USERNAME` and `ADMIN_PASSWORD` can be removed, both together.
`odal up` then says that the node has no admin login, and starts it.

## 2. Start

```bash
odal --profile prod up
odal --profile prod status
```

`odal up` ends once the node and the resolver are ready. When one of them stops instead, or is
not ready after two minutes, it ends with an error and the reason from that program's log.

`odal up` migrates the database first, in a container of its own, and starts the node
once that has succeeded. If a migration fails the node stays down, and this says why:

```bash
docker compose --env-file .env -f docker/docker-compose.yml logs migrate
```

An installation that still has an earlier `docker-compose.yml` needs no change: there
the node migrates when it starts.

## 3. Onboard

```bash
export ADMIN_USERNAME=… ADMIN_PASSWORD=…   # without the password if .env names its file
odal --profile prod bootstrap
odal --profile prod operator set --legal-name "Example GmbH" --country DE \
  --address "Musterstrasse 1, 10115 Berlin" --contact-email ops@example.com
odal --profile prod facility add --name "Berlin plant" --scheme gln \
  --value 4012345000009 --country DE --default
odal --profile prod operator-id add --scheme lei --value 984500ODALEXAMPLE069 --primary
# State YOUR role and the law that makes you answerable; a manufacturer is the example.
odal --profile prod operator set --responsible-role manufacturer \
  --responsible-basis marketSurveillanceArt4
```

- `bootstrap` mints the first API key, prints it once and saves it to
  `~/.config/odal/credentials.toml` under the profile. On a node that already has a
  key it refuses; use `odal key create` for more keys.
- The operator identity (legal name, ISO 3166-1 country, address, contact email) is
  the responsible economic operator. Without a legal name, every EU registry
  registration the node builds fails validation.
- The default facility (ESPR Annex III) and primary operator identifier
  (ESPR Art. 13) are stamped onto each new passport. For a product group whose
  passport obligation is already in force (`odal product-group list --required`),
  publish is refused without them:

  ```text
  cannot publish: missing required registry identity — facility (Annex III unique
  facility identifier); operatorIdentifier (Annex III responsible-operator
  identifier).
  ```

- The role you answer in and the law that makes you answerable are what ESPR
  Annex III point (k) asks a passport to state about the responsible economic
  operator, and the node cannot know either. State them once with
  `--responsible-role` (`manufacturer`, `importer`, `authorisedRepresentative`,
  `fulfilmentServiceProvider`, …) and `--responsible-basis`
  (`marketSurveillanceArt4` or `generalProductSafety`), or `--responsible-law
  "<the law, cited>"` for another Union law. They are never defaulted: a guessed
  basis is a false claim, and a published passport is corrected by a successor.
  Under `marketSurveillanceArt4` only a manufacturer, an importer, an authorised
  representative or a fulfilment service provider can be named. A passport can
  state its own with `responsibility` when it is created, because the basis
  belongs to the pairing of operator and product. For a product group whose
  passport obligation is in force, publish is refused without a statement; any
  other group publishes without one and its lint result says so.

Check what the configured key can do with `odal whoami` (identity, scope, key id).
It is the one route a `read`-scoped key can use to learn its own scope.

## 4. Issue passports

```bash
odal template battery-industrial -o battery.csv   # the columns the importer expects
odal --profile prod passport import battery.csv --product-group battery
odal --profile prod passport validate
odal --profile prod passport publish
```

Battery templates are keyed by category: `battery-ev`, `battery-lmt` and
`battery-industrial`. An EV, LMT or industrial battery over 2 kWh owes the full Annex XIII
content, and its category's template has a column for every data point that is mandatory
for it. A row imports as a draft, and `publish` refuses a draft that lacks a mandatory
data point, naming every missing field. A CSV row carries the template's columns only, and
a few optional data points have no column, the usage history among them. Supply those as
JSON, which `odal passport import` also accepts:
[`ops/demo/passports/`](../../ops/demo/passports/) has publishable examples for each
category.

Three battery columns depend on when the battery was placed on the market.
Fill `placedOnMarketDate` for every EV and LMT battery, and for every industrial battery
over 2 kWh or with no stated `ratedCapacityKwh`: without it, core cannot tell whether the
due diligence report is owed and refuses the publish, so the importer refuses the row
first. A portable or starting-lighting-ignition battery, and an industrial battery of
2 kWh or less, carry no passport and import without it. A battery whose `batteryStatus`
is `re-used`, `repurposed` or `remanufactured` also imports, and publishes, without a
date. Declaring `belowTurnoverThreshold` does not excuse a missing date: the date decides
whether the declaration is asked for at all. For a battery placed on or after 18 August
2027, `dueDiligenceOperatorScope` states your Art. 47 declaration, `subject` or
`belowTurnoverThreshold`, and `dueDiligenceUrl` gives the address of the report unless
the battery is exempt. For a battery placed before that date, `dueDiligenceUrl` and
`dueDiligenceOperatorScope` are not asked for.

### What the data must look like

- **GTINs are GTIN-14 with a valid check digit.** Pad a 13-digit GTIN with a leading
  zero; GS1 defines that as the same identifier. A rejected row names the check digit
  it expected:

  ```text
  ✗ Row 1 [gtin]: GTIN check digit invalid for '03801234567890': expected 8, got 0
  ```

- **One file, one product group.** `odal passport import` applies one product group
  to the whole file: the one `--product-group` names, or else the one in the
  `productGroup` column of the first data row. A template has no such column, so
  import it with `--product-group` (`battery` for every battery template). A flag
  that disagrees with the column is refused. Split mixed files.
- **Dry-run a body first** with `odal passport validate <file.json>`:

  ```text
  ✓ create   would be accepted
  ✓ publish  passes the product-group-data schema gate
  ```

  The second line covers the product group schema only. Publish also checks the
  registry identity above and, for some product categories, category-mandatory
  content.

Templates for every product group are in `crates/dpp-integrator/templates/`, and
worked examples in `ops/demo/datasets/`.

## 5. Check the trust status

Run `odal status` after onboarding and read the `TRUST` section:

```text
TRUST
────────────────────────────────────────────────────────────────────────
profile             development
backup              ghost
compliance          ghost
credential_issuers  ghost
registry_sync       ghost
seal                ghost
ruleset             <version>

! Running on a stand-in: backup, compliance, credential_issuers, registry_sync, seal.
```

`ghost` means the port runs on a stub. A stock node runs every trust port that way:
its passports are well-formed, signed with your node's key and independently
verifiable, but there is no compliance plugin, no qualified seal, no registry
submission and no third-party back-up. Treat the output as test data until each port
is configured. With `NODE_PROFILE=production`, the node refuses to start while a
required port (compliance, seal, registry sync) is a stub.

`odal seal status` reports sealing in detail, including what the background audit of
stored seals has found:

- `not audited yet` means no audit pass has completed, not that the seals are fine.
  `SEAL_AUDIT_BATCH` and `SEAL_AUDIT_INTERVAL_SECS` set how long a pass takes; the
  start-up log states the estimate for your data.
- `odal seal repair <id>` queues a replacement for a seal that no longer verifies. The
  node first checks that the stored seal is broken.

## Passports are hard to take back

- **The QR code origin is permanent.** `RESOLVER_BASE_URL` is signed into each
  passport at publish.
- **Retention is enforced.** `odal passport retire` refuses inside the retention
  window:

  ```text
  Error: retire failed: retention policy forbids retiring before 2036-08-18
  ```

  To withdraw a passport from public view, `odal passport suspend <id>`: its URL then
  answers `410 Gone`. Suspension is reversible; retirement is terminal.

## Public unsold-goods disclosures

After publishing a year's disclosure with `odal unsold-goods disclosure publish`, the
public page is available at
`https://node.example/vault/public/unsold-goods/disclosures`. It lists every published
year and preserves earlier versions when a correction is published. No bearer token is
needed to read it; expose this path through the same public reverse proxy as the
passport routes.

You can link to the page from your own website, or embed one report's table by its
publication id:

```html
<iframe
  title="Unsold-goods disclosure"
  src="https://node.example/vault/public/unsold-goods/disclosures/{id}/table">
</iframe>
```

Replace `node.example` with the public node host and `{id}` with the publication id.
The disclosure JSON and detached signature are available at the same id's route and
`/jws` route for independent verification. If the year was published inside a
sustainability report under IR 2026/2 Art. 2(2), the page links to that report instead
of serving an Annex I table.

## Profiles

```bash
odal profile list
odal profile use prod
odal --profile dev status
```

A profile's kind (`dev` or `prod`) decides only whether the secrets preflight runs.
`odal up`, `down` and `update` always manage the full stack. Whether images are built
or pulled depends on whether the deployment directory is inside a clone. The console
shows the active profile on every screen. See the [CLI reference](../../cli/README.md).

## Day-to-day operation

`odal` with no arguments opens the console, where a passport can be taken from a new
draft to its end of life and the node looked after without typing a command. Before the
first publish, state who is responsible for your products under Operator › Who is
responsible, and add a facility and an operator identifier under Registry identity: some
product groups cannot be published without them. Every console action prints the
equivalent command, and every command works non-interactively for CI.

```bash
odal passport export --format json --status active -o export.json
odal --reconfigure     # reconnect this machine, or re-run guided setup
```

**Rotating the API key:** `odal key create <name> --use`, check it with
`odal whoami`, then `odal key revoke <old-id>`.

## Updating

```bash
odal update            # inside a clone: rebuild from source and restart
odal status
```

On a deployment without the source tree, `odal update` pulls the images tagged
`ODAL_VERSION` and restarts the stack.

## Backups

Back up two things together. Losing either one is unrecoverable.

1. **The PostgreSQL `odal` database**, on your usual schedule.
2. **The signing key store**, `/data/keystore.enc` in the node container, on the
   `node-data` volume. The compose file pins it there so a container recreate keeps
   the key.

```bash
docker compose --env-file .env -f docker/docker-compose.yml cp node:/data/keystore.enc ./keystore-backup.enc
docker run --rm -v odal-node_node-data:/data -v "$PWD":/backup alpine \
  tar czf /backup/node-data.tar.gz -C /data .
```

Store the key store backup encrypted, and keep the passphrase separately: the
file is useless without it. Copy it again after every key rotation. A node that has
published passports does not start without the key that signed them: see
[When the signing key is missing](../ops/PRODUCTION-RUNBOOK.md#when-the-signing-key-is-missing).

If you installed plugins, copy the `node-plugins` volume as well. A node restored
without them still starts, and runs those product groups with no compliance check.

```bash
docker compose --env-file .env -f docker/docker-compose.yml cp node:/plugins ./plugins-backup
```

If you set `BACKUP_S3_BUCKET`, keep a copy of that bucket too: the node writes each
back-up copy only once. To take a node to other hardware, follow
[Moving a node to another machine](../ops/PRODUCTION-RUNBOOK.md#moving-a-node-to-another-machine).

## Network and domain

`DID_WEB_BASE_URL` must be reachable over HTTPS, because verifiers fetch the signing
key from its `/.well-known/did.json`. Give the node a host name or a public port of its
own, without a path: it refuses to start with one. The node serves the DID document itself, so the proxy
forwards everything to it:

```nginx
location / {
    proxy_pass http://127.0.0.1:8001;
}
```

Serve the resolver (port 8003) on the `RESOLVER_BASE_URL` host.

## Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| `odal up`: *"is still a dev default"* | A `prod` profile's `.env` has a placeholder, often `ADMIN_USERNAME=admin` | Set real values |
| `odal up`: *"this install is missing files the stack needs"* | The deployment predates `ops/bootstrap/` scaffolding | Run `odal init` again; it adds missing files only |
| `odal up`: *"the node does not start"* | The message goes on with the last error in the node's log | Correct what it names and run `odal up` again. Docker keeps restarting the node until then, or until `odal down` |
| Node stays `starting`; logs repeat *"password authentication failed for user odal_app"* | The role-provisioning hook was not mounted on first start | Make sure `ops/bootstrap/` is beside `docker/`, then recreate the database volume (the hook runs only on first initialisation) |
| The node restarts again and again; its log says `SIGNING_KEY_MISSING` | The key store is missing, another node's, or a copy from before a key rotation | [When the signing key is missing](../ops/PRODUCTION-RUNBOOK.md#when-the-signing-key-is-missing) |
| *"No profile configured yet"* | Nothing configured on this machine | `odal init` or `odal profile create <name> --node-url <url>` |
| Publish fails `422` *"missing required registry identity"* | No default facility or primary operator identifier | `odal facility add … --default`, `odal operator-id add … --primary` |
| Publish fails `422` *"the responsible operator cannot be stated"* | The message names what is missing: no role and legal basis were stated for the node or with the passport, or the operator's `legalName` or `country` is not configured, or has since gone blank | Set only what it names. State **your own** role and legal basis, as in step 3 (`odal operator set --responsible-role <your role> --responsible-basis <the law>`), and `--legal-name`/`--country` only if they are the missing ones. A role stated already is yours: do not overwrite it |
| Publish fails `422` *"the operator identifier cannot be registered"* | The primary operator identifier is a VAT or EORI number, which the EU registry does not take | Make an LEI or a D-U-N-S number primary: `odal operator-id add --scheme lei … --primary` |
| Import rejects every row on `gtin` | 13-digit GTINs, or wrong check digits | Use GTIN-14; the error names the expected digit |
| Retire fails *"retention policy forbids retiring before …"* | The retention window is still running | Suspend instead |
| `odal verify <id>`: *"Dossier not found"* | A passport id was passed | Pass a dossier id from `odal passport evidence <passport-id>` |
| Scanned QR codes resolve nowhere | `RESOLVER_BASE_URL` named an origin nobody serves | Fix it before publishing; published carriers cannot change |
| A second `odal up` on the same host replaced the first deployment | The compose project name is fixed (`odal-node`) | One deployment per host, or set `COMPOSE_PROJECT_NAME` |
| Console: *"connection refused"* | The node is not running | `odal up` |
| `odal bootstrap` fails `401` | Wrong admin credentials in the environment | Export the values from `.env` |
| `odal facility add` fails `422` | Bad GLN check digit, or a key without `admin` scope | Check the GLN and the key's scope |
| The DID document is not reachable publicly | Proxy or DNS not set up | Check the proxy rule above and DNS |
