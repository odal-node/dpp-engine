# Demo samples: scope and content validation

Reference Digital Product Passports for inspecting the full data shape and
testing scope-dependent content validation. Current passport format (envelope
`productGroup` + `productGroupData`; no `schemaVersion`; the node stamps the
product group's current schema on create).

| File | Product group | Notes |
|------|---------------|-------|
| `battery-full.json` | battery | `industrial` battery carrying the **complete** EU Battery Regulation Annex XIII data set. Its 2026 date is pre-cutoff, so it does not exercise the in-scope content gate. Valid GTIN `09506000134352`. |
| `battery-post-cutoff.json` | battery | Copy of `battery-full.json` with only `placedOnMarketDate` moved to 2027-02-19, after Art. 77(1) takes effect. Dry-run validation exercises the in-scope content gate. |
| `battery-post-cutoff-incomplete.json` | battery | Same post-cutoff body with only `productGroupData.batteryChemistry` removed; dry-run validation should reject it and name the missing field. |
| `textile-full.json` | textile | `TextileData` with fibre composition (sums to 100%), SVHC, care, microplastic and durability data. |

For a battery example **per category** (`ev`, `lmt`, `portable`, lead-acid …),
see [`../passports/`](../passports/).

## Validate the cutoff pair (the `odal` CLI)

`odal passport validate FILE` is a dry run: it creates no passport. The complete
post-cutoff battery should validate; the incomplete counterpart should return a
422 naming the missing `batteryChemistry` content.

```bash
odal passport validate ops/demo/samples/battery-post-cutoff.json
odal passport validate ops/demo/samples/battery-post-cutoff-incomplete.json
```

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
