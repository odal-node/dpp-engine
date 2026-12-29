# dpp-plugin-host

The `wasmtime` sandbox that runs product group plugins: WebAssembly components that
assess the data of one product group. Part of
[dpp-engine](../../README.md), under the Business Source License 1.1.

To **write** a plugin, use `dpp-plugin-sdk`; the contract is defined in
`dpp-plugin-traits`. Both are Apache-2.0 crates in `dpp-core`.

## Sandbox limits

| Limit | Value |
|---|---|
| CPU | Fuel metering, 10,000,000 units per invocation. A plugin that runs out traps |
| Memory | 64 MiB of linear memory. Growth past it is refused |
| Number of parts | One memory, and up to 10 tables and 10 instances. The size limits hold for each by itself |
| Answer | 4 MiB copied out of the plugin |
| Files, network, clock, random numbers, log | Not reachable. A plugin that imports anything is refused before it runs |

A plugin therefore answers from the data and the context alone, and a compliance result can
be reproduced by running the same plugin on them again.

## Loading and signatures

At start-up the node loads every `.wasm` and `.cwasm` file in `PLUGINS_DIR`; the product
group key comes from the file's name. A `.cwasm` is compiled ahead of time for one major
version of Wasmtime, and the node does not start with one for another: see [Upgrading
with plugins
installed](../../docs/ops/PRODUCTION-RUNBOOK.md#upgrading-with-plugins-installed). Each
plugin must carry a detached Ed25519 signature (`<file>.sig`) that verifies against
`PLUGIN_SIGNING_KEY`. Unsigned plugins load only with `ALLOW_UNSIGNED_PLUGINS=true`, and
only under `NODE_PROFILE=development`.

`POST /vault/api/v1/plugins` (`odal plugin install`) installs a signed plugin at
runtime: it is verified, stored and swapped in without a restart.

## Dispatch

```mermaid
flowchart LR
    A[PassportService] --> B{plugin registered<br/>for the product group?}
    B -- yes --> C[schema version supported?]
    C -- yes --> D[invoke plugin in a fresh store]
    D --> E[gate on the regulatory status]
    E --> F[ComplianceResult]
    C -- no --> X[refused]
    B -- no --> G[PassthroughRegistry:<br/>no validation, values stored as supplied]
```

- **Schema version check.** A plugin declares the schema versions it supports and is
  never called with data outside them.
- **Context.** Beside the data, a plugin is given the date the product was placed on the
  market, from the passport, and the schema version of the data. Without a date it is told
  there is none, and never today's.
- **Answer check.** A result that states a metric twice, a metric that is not a finite
  number, or a status its violations do not bear out is an error and no determination.
- **Who decided.** `rulesetVersion` of the determination names the plugin and its version,
  for example `product-group-battery@0.26.0`.
- **Regulatory status gate.** After every call, `gate_determination` downgrades the
  result to `NotAssessed` when the product group's act cannot yet bindingly
  determine compliance (for example, a delegated act not yet in force). A plugin
  cannot report `Compliant` or `NonCompliant` for such a group.
- **Passthrough.** With no plugin for a product group, `PassthroughRegistry` stores
  the supplied values without a compliance check. From outside, "no plugin" and
  "checked, no findings" look alike, so the node logs a warning at start-up naming
  every product group that has no plugin loaded.

## Modules

```text
src/
├── host.rs          WasmPluginHost: register, install, hot-swap, dispatch
├── runtime.rs       wasmtime Engine and one call in a fresh Store (fuel, memory, answer size)
├── sandbox.rs       sandbox limits
├── answer.rs        what a plugin answered, checked and converted
└── loader/          discovery, loading and signature verification
```

The `integration-tests` feature enables the `wasm_invoke` benchmark and test helpers.

## Licence

[Business Source License 1.1](../../LICENSE).
