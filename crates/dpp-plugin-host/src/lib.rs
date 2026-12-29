//! Wasmtime-based Wasm plugin host — loads product group plugins and dispatches compliance work.
//!
//! `WasmPluginHost` implements both `PluginHost` (for dispatch-by-product group) and
//! `ComplianceRegistry` (the port wired into `PassportService`). When no plugin
//! is loaded for a product group it falls back to `PassthroughRegistry` behaviour.
//!
//! # Sandbox guarantees
//!
//! Every plugin invocation runs inside a fresh `wasmtime::Store` (see
//! [`runtime`]) bounded by a 10M fuel budget, a 64 MiB memory cap and a cap on the answer,
//! and is granted nothing: a plugin is a component that imports nothing, so it
//! has no filesystem, network, clock or environment (see [`sandbox`]). Loading is gated by [`loader`]'s
//! signing policy — see `loader::signing`'s doc comment for exactly when
//! that refusal is enforced vs. merely warned.

mod answer;
pub mod host;
pub mod loader;
pub mod runtime;
pub mod sandbox;

pub use host::{WasmPluginHost, plugin_result_to_compliance};

/// A plugin made of canned answers. Dev-only: gated behind `test-harness`, which nothing
/// outside a `[dev-dependencies]` entry may enable.
#[cfg(any(test, feature = "test-harness"))]
#[path = "../tests/support/mod.rs"]
pub mod support;
#[cfg(test)]
mod tests;
