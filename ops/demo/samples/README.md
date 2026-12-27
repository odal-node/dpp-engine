# Demo samples: scope and content validation

Reference Digital Product Passports for inspecting the full data shape and
testing scope-dependent content validation. Current passport format (envelope
`productGroup` + `productGroupData`; no `schemaVersion`; the node stamps the
product group's current schema on create).

| File | Product group | Notes |
|------|---------------|-------|
| `battery-full.json` | battery | `industrial` battery carrying the **complete** EU Battery Regulation Annex XIII data set. Its 2026 date is pre-cutoff, so it does not exercise the in-scope content gate. Valid GTIN `09506000134352`. |
| `battery-post-cutoff.json` | battery | Copy of `battery-full.json` with only `placedOnMarketDate` moved to 2027-02-19, after Art. 77(1) takes effect. That puts it in scope (`required`), so the mandatory-content gate applies to it; it carries all of that content and publishes. |
| `battery-post-cutoff-incomplete.json` | battery | The post-cutoff body without `productGroupData.manufacturingPlace`, a field the type leaves optional and the Commission's guidance makes mandatory for an industrial battery. `validate` accepts it; `publish` refuses it with a `422` naming the field. Dated 2026-06-01 instead, the same body publishes. |
| `textile-full.json` | textile | `TextileData` with fibre composition (sums to 100%), SVHC, care, microplastic and durability data. |

For a battery example **per category** (`ev`, `lmt`, `portable`, lead-acid …),
see [`../passports/`](../passports/).

## Try the cutoff pair (the `odal` CLI)

`odal passport validate FILE` is a dry run: it creates no passport, and it does not
run the mandatory-content gate, so it accepts both post-cutoff samples. The gate
runs at publish. Import the incomplete sample and publish it by its ID: `import`
prints counts, not IDs, so read the ID from `odal passport list --json`. Publishing
first needs registry identity and a stated responsible operator (the demo runbook,
section 3).

```bash
odal passport validate ops/demo/samples/battery-post-cutoff-incomplete.json   # accepted
odal passport import ops/demo/samples/battery-post-cutoff-incomplete.json
odal passport list --json                       # the draft's "id"
odal passport publish <id>                      # 422 naming manufacturingPlace
```

The complete sample publishes the same way. Both samples carry the same batch,
which identifies a passport, so give a copy another `batchId` to hold both drafts
at once.

## Publish them (the `odal` CLI)

`odal passport import` accepts **JSON** (a single DPP object or an array) as well
as CSV, so these post verbatim with every field intact.

```bash
# 1. Point the CLI at your node (config at ~/.config/odal/config.toml):
#      vault_url    = "http://localhost:8001/vault"
#      resolver_url = "http://localhost:8003"
#      api_key      = "odal_sk_..."
odal init                                              # interactive, or edit the toml

# 2. Create the drafts
odal passport import ops/demo/samples/battery-full.json
odal passport import ops/demo/samples/textile-full.json

# 3. Publish (Ed25519 sign + GS1 Digital Link)
odal passport publish

# 4. Inspect
odal passport export --format json
#   or open the public page: http://localhost:8003/dpp/<id>
```

Without a built CLI, `curl` the create endpoint directly; see
`../passports/load.sh` for the pattern.

Prereq: node running, schema migrated, operator identity set (`odal operator set`).
