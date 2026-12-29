//! The plugin sandbox: what a plugin may do, and the version of that policy.

/// What a plugin may do on this node.
///
/// ALLOWED:
/// - CPU instructions up to `runtime::DEFAULT_FUEL` per call
/// - One memory of up to `runtime::DEFAULT_MEMORY_CAP_BYTES` (64 MiB)
/// - A limited number of tables and instances, each table of a limited size
/// - An answer of up to `runtime::MAX_ANSWER_BYTES` (4 MiB)
///
/// NOTHING ELSE. A plugin is a component that imports nothing, and
/// `LoadedPlugin::from_file` refuses one that does, so there is no file, socket, clock,
/// random number, environment variable or log it could reach. The same data and the same
/// date therefore give the same determination.
///
/// Every call starts a new instance, so nothing is left over from one product for the
/// next.
///
/// A **precompiled** plugin (`.cwasm`) is denied, signed or not. It is native code, so none
/// of the limits above apply to loading it, and it does not get the fixes of the runtime.
///
/// This module is documentation. Enforcement is in `runtime` and in
/// `loader::plugin::LoadedPlugin::from_file`.
///
/// `2.0.0`: plugins are components without imports. The WASI context, `odal::log` and
/// `odal::now_ms` are gone, the answer's size and the number of memories, tables and
/// instances are limited, and precompiled plugins are refused.
pub const SANDBOX_POLICY_VERSION: &str = "2.0.0";
