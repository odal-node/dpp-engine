//! Wasmtime engine configuration, the limits of one call, and the call itself.

use wasmtime::component::{Component, Linker};
use wasmtime::{Config, Engine, ResourceLimiter, Store};

/// Fuel one call may use (~10M Wasm instructions).
pub const DEFAULT_FUEL: u64 = 10_000_000;

/// Memory one call may use (64 MiB).
pub const DEFAULT_MEMORY_CAP_BYTES: usize = 64 * 1024 * 1024;

/// What may be copied out of a plugin in one answer (4 MiB).
///
/// The memory cap does not bound it: a list can name the same text many times, and each
/// mention is copied into the node's own memory.
pub const MAX_ANSWER_BYTES: usize = 4 * 1024 * 1024;

/// Entries one table may have. A table is host memory that the memory cap leaves out,
/// and growing one costs a single instruction of fuel.
const MAX_TABLE_ELEMENTS: usize = 100_000;

/// Tables, and core instances, one plugin may have. The shipped ones need far fewer.
const MAX_PARTS: usize = 10;

/// Bindings to the contract, generated from the interface file. `wit/plugin.wit` is a
/// copy of `dpp_plugin_traits::WIT`, and a test keeps the two equal.
pub(crate) mod bindings {
    wasmtime::component::bindgen!({
        path: "wit",
        world: "product-group-plugin",
    });
}

use bindings::exports::odal::plugin::product_group::Guest;

/// Build the sandboxed engine plugins are compiled for.
///
/// Calls are synchronous, because the `ComplianceRegistry` port is a sync trait.
pub fn build_engine() -> wasmtime::Result<Engine> {
    let mut cfg = Config::new();
    cfg.cranelift_opt_level(wasmtime::OptLevel::Speed);
    cfg.consume_fuel(true);
    cfg.wasm_component_model(true);
    // A plugin gets one memory. This refuses a core module that declares more when it is
    // compiled, and `HostState::memories` a component whose modules have one each.
    cfg.wasm_multi_memory(false);
    Engine::new(&cfg)
}

/// What the host keeps for one call: only whether the memory cap was hit.
#[derive(Default)]
pub struct HostState {
    /// Set the first time a memory was refused more. The plugin sees a failed
    /// allocation and usually traps, which by itself does not say why.
    pub memory_capped: bool,
}

impl ResourceLimiter for HostState {
    fn memory_growing(
        &mut self,
        _current: usize,
        desired: usize,
        _maximum: Option<usize>,
    ) -> wasmtime::Result<bool> {
        let allowed = desired <= DEFAULT_MEMORY_CAP_BYTES;
        self.memory_capped |= !allowed;
        Ok(allowed)
    }

    fn table_growing(
        &mut self,
        _current: usize,
        desired: usize,
        _maximum: Option<usize>,
    ) -> wasmtime::Result<bool> {
        Ok(desired <= MAX_TABLE_ELEMENTS)
    }

    // The size limits above hold for each memory and each table by itself, so their
    // number is limited too.
    fn memories(&self) -> usize {
        1
    }

    fn tables(&self) -> usize {
        MAX_PARTS
    }

    fn instances(&self) -> usize {
        MAX_PARTS
    }
}

/// Create the store for one call, with every limit set.
pub fn build_store(engine: &Engine) -> wasmtime::Result<Store<HostState>> {
    let mut store = Store::new(engine, HostState::default());
    store.set_fuel(DEFAULT_FUEL)?;
    store.set_hostcall_fuel(MAX_ANSWER_BYTES);
    store.limiter(|state| state);
    Ok(store)
}

/// Start a new instance of `component` with nothing granted, and make one call.
///
/// The error is the runtime's, or says which limit was hit. Its text starts with
/// `fuel exhausted` or `memory cap exceeded` in those two cases, which the metrics are
/// taken from. A plugin cannot write either: what it reports itself comes back in `T`.
pub(crate) fn call<T>(
    engine: &Engine,
    component: &Component,
    call: impl FnOnce(&Guest, &mut Store<HostState>) -> wasmtime::Result<T>,
) -> anyhow::Result<T> {
    let mut store = build_store(engine).map_err(|e| anyhow::anyhow!("{e:#}"))?;
    // The linker is empty, so a component that imports anything does not start.
    let answer =
        bindings::ProductGroupPlugin::instantiate(&mut store, component, &Linker::new(engine))
            .and_then(|plugin| call(plugin.odal_plugin_product_group(), &mut store));
    // Before the answer: a plugin that was refused memory did not compute what it meant to.
    if store.data().memory_capped {
        anyhow::bail!(
            "memory cap exceeded: plugin asked for more than {DEFAULT_MEMORY_CAP_BYTES} bytes"
        );
    }
    answer.map_err(|e| match e.downcast_ref::<wasmtime::Trap>() {
        Some(wasmtime::Trap::OutOfFuel) => {
            anyhow::anyhow!("fuel exhausted: plugin exceeded its fuel budget")
        }
        _ => anyhow::anyhow!("plugin did not answer: {e:#}"),
    })
}
