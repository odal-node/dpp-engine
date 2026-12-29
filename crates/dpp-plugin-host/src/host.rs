//! `WasmPluginHost` — the `ComplianceRegistry` impl, per-product group dispatch, and
//! passthrough fallback when no plugin is loaded for a product group.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};

use chrono::NaiveDate;
use dpp_common::plugin_admin::{InstalledPlugin, PluginAdmin, PluginInstallError};
use dpp_domain::{
    InstrumentCatalog, PassthroughRegistry, ProductGroupCatalog,
    compliance::{
        ComplianceError, ComplianceErrorKind, ComplianceFinding, ComplianceResult,
        ComplianceStatus, gate_determination,
    },
    ports::compliance::ComplianceRegistry,
    ports::plugin_host::PluginHost,
    product_group::ProductGroupData,
};
use ed25519_dalek::VerifyingKey;
use wasmtime::Engine;

use dpp_plugin_traits::{PluginContext, PluginDescriptor};

use crate::loader::LoadedPlugin;

/// Everything the host needs to *install* a plugin at runtime (compile, verify,
/// persist). Absent on a passthrough host built with [`WasmPluginHost::new`];
/// present when the node boots via [`WasmPluginHost::with_runtime`].
struct InstallConfig {
    /// Shared wasmtime engine used to compile incoming artifacts.
    engine: Engine,
    /// Pinned publisher key; `None` only in explicit unsigned dev mode.
    trusted_key: Option<VerifyingKey>,
    /// Directory the discovered plugins live in — installs persist here so a
    /// restart re-loads the same set.
    plugins_dir: PathBuf,
}

/// Thread-safe registry of loaded Wasm product group plugins.
///
/// The node boots this at startup, scanning `/plugins/*.wasm`.
/// Requests are dispatched here; fallback to `PassthroughRegistry` when
/// no plugin is loaded for the requested product group.
pub struct WasmPluginHost {
    plugins: Arc<RwLock<HashMap<String, Arc<LoadedPlugin>>>>,
    /// Runtime install capability; `None` on a passthrough/test host.
    install: Option<InstallConfig>,
    /// Serves any product group with no loaded plugin.
    ///
    /// This used to be a hard-coded `ComplianceResult::passthrough()`, which
    /// meant `PassthroughRegistry` — and therefore the whole `ComplianceStrategy`
    /// seam it dispatches through — never ran in the node at all, whatever
    /// `dpp-domain` documented about it. Holding the registry instead of
    /// imitating one of its answers makes the documented extension point real
    /// in the default build.
    fallback: Arc<dyn ComplianceRegistry>,
}

impl WasmPluginHost {
    pub fn new() -> Self {
        Self {
            plugins: Arc::new(RwLock::new(HashMap::new())),
            install: None,
            fallback: Arc::new(PassthroughRegistry::new()),
        }
    }

    /// Construct a host that can install plugins at runtime, wired with the
    /// engine, pinned publisher key, and the on-disk plugins directory the node
    /// booted from. Installs verify against `trusted_key` and persist into
    /// `plugins_dir`.
    pub fn with_runtime(
        engine: Engine,
        trusted_key: Option<VerifyingKey>,
        plugins_dir: PathBuf,
    ) -> Self {
        Self {
            plugins: Arc::new(RwLock::new(HashMap::new())),
            install: Some(InstallConfig {
                engine,
                trusted_key,
                plugins_dir,
            }),
            fallback: Arc::new(PassthroughRegistry::new()),
        }
    }

    /// Replace the registry that serves product groups with no loaded plugin.
    ///
    /// The per-product group `ComplianceStrategy` seam is reached through here: a build
    /// that computes a real determination for one product group registers its strategy
    /// on a `PassthroughRegistry` and hands the result to this, leaving every
    /// other product group on the passthrough it already had.
    #[must_use]
    pub fn with_fallback(mut self, fallback: Arc<dyn ComplianceRegistry>) -> Self {
        self.fallback = fallback;
        self
    }

    /// Register a plugin that was loaded by `loader::load_plugin`.
    pub fn register(&self, product_group_key: String, plugin: LoadedPlugin) {
        self.plugins
            .write()
            .unwrap()
            .insert(product_group_key, Arc::new(plugin));
    }

    /// Fetch the plugin bound to `product_group_key`, cloning its `Arc` out from under a
    /// momentary read lock so the (potentially long) Wasm invocation runs without
    /// holding the registry lock. This is what lets a [`reload_plugin`] swap and
    /// in-flight invocations proceed concurrently.
    ///
    /// [`reload_plugin`]: Self::reload_plugin
    pub fn get_plugin(&self, product_group_key: &str) -> Option<Arc<LoadedPlugin>> {
        self.plugins.read().unwrap().get(product_group_key).cloned()
    }

    /// Atomically swap in a freshly loaded plugin, keyed on its own product group.
    ///
    /// The swap only affects invocations that *begin* after it returns; an
    /// invocation already running holds its own `Arc` to the previous instance
    /// and completes normally (last-good continuity). Returns the product group key that
    /// was (re)bound.
    ///
    /// Callers build the replacement via [`LoadedPlugin::from_file`] first —
    /// which verifies the signature, checks the contract and the product group, and
    /// starts the plugin once by calling `describe()`. A rejected artifact errors there and never
    /// reaches this method, so the previously bound plugin keeps serving.
    pub fn reload_plugin(&self, plugin: LoadedPlugin) -> String {
        let product_group_key = plugin.product_group_key.clone();
        self.plugins
            .write()
            .unwrap()
            .insert(product_group_key.clone(), Arc::new(plugin));
        product_group_key
    }

    /// Verify a signed artifact, persist it, and hot-swap it into service —
    /// fail-closed, last-good on any rejection.
    ///
    /// Order matters for the last-good guarantee: the artifact is staged and
    /// verified in a scratch subdirectory (signature → contract → started via
    /// `describe()` → product group), and only a *verified* artifact is renamed into the live
    /// plugins directory (overwriting the previous file) and swapped in. A
    /// rejected artifact never touches the live file or the registry, so the
    /// previously installed plugin keeps serving.
    pub fn install_plugin(
        &self,
        product_group: &str,
        artifact: Vec<u8>,
        sig: Vec<u8>,
    ) -> Result<InstalledPlugin, PluginInstallError> {
        let cfg = self
            .install
            .as_ref()
            .ok_or(PluginInstallError::NotSupported)?;

        // Guard the product group key before it becomes a filename: it is interpolated
        // verbatim into `product-group-{product group}.wasm`, so an admin-supplied value like
        // `../evil` would escape the plugins directory (a path-traversal write).
        // ProductGroup catalog keys are lowercase kebab-case; reject anything else.
        if product_group.is_empty()
            || !product_group
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        {
            return Err(PluginInstallError::Rejected(format!(
                "invalid product_group key '{product_group}' — expected lowercase letters, digits, and '-'"
            )));
        }

        let persist = |e: std::io::Error| PluginInstallError::Persist(e.to_string());

        std::fs::create_dir_all(&cfg.plugins_dir).map_err(persist)?;

        let file_name = format!("product-group-{product_group}.wasm");

        // Stage inside the plugins dir so the final promotion is a same-filesystem
        // rename. `verify_plugin_signature` derives the `.sig` path by appending
        // `.sig` to the artifact filename.
        let staging = cfg.plugins_dir.join(staging_dir_name());
        std::fs::create_dir_all(&staging).map_err(persist)?;
        let staged_artifact = staging.join(&file_name);
        let staged_sig = staging.join(format!("{file_name}.sig"));
        std::fs::write(&staged_artifact, &artifact).map_err(persist)?;
        std::fs::write(&staged_sig, &sig).map_err(persist)?;

        // Verify (signature → contract → started once → product group). On rejection the live
        // file and registry are untouched.
        let loaded = LoadedPlugin::from_file(
            &cfg.engine,
            &staged_artifact,
            product_group,
            cfg.trusted_key.as_ref(),
        )
        .map_err(|e| {
            gone(&staging, std::fs::remove_dir_all(&staging));
            // The loader names the file it refused, here a staged copy under the
            // node's plugins directory. The loader logs that path; the caller
            // gets the file's own name, which is the product group's.
            let staged_dir = format!("{}{}", staging.display(), std::path::MAIN_SEPARATOR);
            PluginInstallError::Rejected(e.to_string().replace(&staged_dir, ""))
        })?;

        // Promote the verified artifact into the live directory, then swap.
        let final_artifact = cfg.plugins_dir.join(&file_name);
        let final_sig = cfg.plugins_dir.join(format!("{file_name}.sig"));
        let promote = |from: &Path, to: &Path| {
            std::fs::rename(from, to).map_err(|e| PluginInstallError::Persist(e.to_string()))
        };
        if let Err(e) = promote(&staged_artifact, &final_artifact)
            .and_then(|()| promote(&staged_sig, &final_sig))
        {
            gone(&staging, std::fs::remove_dir_all(&staging));
            return Err(e);
        }
        gone(&staging, std::fs::remove_dir_all(&staging));

        let report = InstalledPlugin {
            product_group: product_group.to_owned(),
            abi_version: loaded.contract.to_string(),
        };
        self.reload_plugin(loaded);
        tracing::info!(
            product_group = %report.product_group,
            abi = %report.abi_version,
            "Wasm plugin installed and hot-swapped"
        );
        Ok(report)
    }

    /// Returns true if at least one Wasm plugin is registered.
    pub fn has_any_plugin(&self) -> bool {
        !self.plugins.read().unwrap().is_empty()
    }
}

impl Default for WasmPluginHost {
    fn default() -> Self {
        Self::new()
    }
}

impl PluginAdmin for WasmPluginHost {
    fn install(
        &self,
        product_group: &str,
        artifact: Vec<u8>,
        sig: Vec<u8>,
    ) -> Result<InstalledPlugin, PluginInstallError> {
        self.install_plugin(product_group, artifact, sig)
    }
}

/// Say so when a file or directory an install is done with stays behind.
///
/// The install stands either way. A stale plugin file matters at the next start, which finds
/// two files for one product group.
fn gone(path: &Path, removed: std::io::Result<()>) {
    if let Err(error) = removed
        && error.kind() != std::io::ErrorKind::NotFound
    {
        tracing::warn!(path = %path.display(), %error, "could not remove a file left by a plugin install");
    }
}

/// A process-unique name for an install staging directory. Avoids a `uuid`
/// runtime dependency (it is a dev-dependency only) while staying collision-free
/// across concurrent installs via a monotonic counter plus a timestamp.
fn staging_dir_name() -> String {
    use std::sync::atomic::{AtomicU64, Ordering};
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    format!(".staging-{nanos}-{n}")
}

impl PluginHost for WasmPluginHost {
    fn has_plugin(&self, product_group_key: &str) -> bool {
        self.plugins.read().unwrap().contains_key(product_group_key)
    }

    #[tracing::instrument(skip(self, data, law_in_force_on), fields(product_group = %product_group_key))]
    fn compute(
        &self,
        product_group_key: &str,
        data: &ProductGroupData,
        law_in_force_on: Option<NaiveDate>,
    ) -> Result<ComplianceResult, ComplianceError> {
        let key = product_group_key;
        let plugin = self.get_plugin(key).ok_or_else(|| ComplianceError {
            kind: ComplianceErrorKind::UnknownProductGroup,
            message: format!("no Wasm plugin loaded for product_group '{key}'"),
        })?;

        let input = serde_json::to_value(data).map_err(|e| ComplianceError {
            kind: ComplianceErrorKind::InvalidInput,
            message: e.to_string(),
        })?;
        let context = PluginContext {
            // `None` when no date is known, and never today's: a product is judged by the
            // law of the day it was placed on the market.
            law_in_force_on: law_in_force_on.map(|day| day.format("%Y-%m-%d").to_string()),
            schema_version: schema_supported(&plugin.descriptor, key)?.map(str::to_owned),
        };

        let mut result = match plugin.invoke_calculate(&input, &context) {
            Ok(r) => r,
            Err(e) => {
                let msg = e.to_string();
                // Classify sandbox events from HOST-controlled error prefixes,
                // never from plugin-controlled text. A fuel trap is remapped to a
                // "fuel exhausted" prefix and the memory cap bail to "memory cap
                // exceeded"; a plugin's own error surfaces as "plugin reported an
                // error: …", so it cannot spoof either metric/alert.
                if msg.starts_with("fuel exhausted") {
                    metrics::counter!(
                        "plugin_fuel_exhausted_total",
                        "productGroup" => key.to_owned()
                    )
                    .increment(1);
                    tracing::warn!(
                        code = dpp_common::event_codes::PLUGIN_FUEL_EXHAUSTED,
                        product_group = %key,
                        "Wasm plugin exhausted fuel budget"
                    );
                }
                if msg.starts_with("memory cap exceeded") {
                    metrics::counter!(
                        "plugin_mem_capped_total",
                        "productGroup" => key.to_owned()
                    )
                    .increment(1);
                    tracing::warn!(
                        code = dpp_common::event_codes::PLUGIN_MEM_CAPPED,
                        product_group = %key,
                        "Wasm plugin hit memory cap"
                    );
                }
                metrics::counter!(
                    "plugin_invocations_total",
                    "productGroup" => key.to_owned(),
                    "outcome" => "error"
                )
                .increment(1);
                return Err(ComplianceError {
                    kind: ComplianceErrorKind::Internal,
                    message: msg,
                });
            }
        };

        // Enforce regulatory status centrally: a provisional product group can never
        // surface a binding determination, regardless of what the plugin returns.
        result.compliance_status =
            gate_determination(passport_obligation_live(key), result.compliance_status);

        metrics::counter!(
            "plugin_invocations_total",
            "productGroup" => key.to_owned(),
            "outcome" => "ok"
        )
        .increment(1);

        Ok(result)
    }
}

/// `ComplianceRegistry` impl allows wiring `WasmPluginHost` directly into `PassportService`.
///
/// When a plugin is loaded for the product group, it is invoked. Otherwise the product group is
/// served by the fallback registry — `PassthroughRegistry` by default, which
/// routes through that product group's `ComplianceStrategy` if one is registered and
/// otherwise returns a bare passthrough. Either way the *status* is
/// `PassthroughNoValidation`; the difference is that a strategy lifts the
/// product group's declared metrics into the result's product group-agnostic fields, which a
/// hard-coded passthrough cannot do because it never sees the payload.
impl ComplianceRegistry for WasmPluginHost {
    fn compute(
        &self,
        product_group_key: &str,
        data: &ProductGroupData,
        law_in_force_on: Option<NaiveDate>,
    ) -> Result<ComplianceResult, ComplianceError> {
        if self.has_plugin(product_group_key) {
            PluginHost::compute(self, product_group_key, data, law_in_force_on)
        } else {
            self.fallback
                .compute(product_group_key, data, law_in_force_on)
        }
    }
}

/// Process-wide instrument catalog (manifests parsed once) for status gating.
fn instruments() -> &'static InstrumentCatalog {
    static CATALOG: std::sync::OnceLock<InstrumentCatalog> = std::sync::OnceLock::new();
    CATALOG.get_or_init(InstrumentCatalog::new)
}

/// Process-wide product group catalog, for the schema version a plugin is
/// dispatched against.
fn product_groups() -> &'static ProductGroupCatalog {
    static CATALOG: std::sync::OnceLock<ProductGroupCatalog> = std::sync::OnceLock::new();
    CATALOG.get_or_init(ProductGroupCatalog::new)
}

/// The schema version a plugin is about to be handed, once it is known to declare it.
///
/// `None` for a product group the catalog does not know. It is not second-guessed: the
/// dispatch key came from the data, and inventing a refusal for an unknown key would break
/// the untyped forward-compatibility path rather than protect it.
///
/// The version compared against is the **catalog's current** one rather than
/// anything on the passport, because that is what the data actually is by the
/// time it arrives: stored `productGroupData` is upcast through the lens chain
/// on read, so a plugin is always handed the current shape regardless of the
/// version the record was written against.
pub(crate) fn schema_supported(
    descriptor: &PluginDescriptor,
    product_group_key: &str,
) -> Result<Option<&'static str>, ComplianceError> {
    let Some(version) = product_groups().current_schema_version(product_group_key) else {
        return Ok(None);
    };
    let Err(refusal) = descriptor.check_schema_version(version) else {
        return Ok(Some(version));
    };
    metrics::counter!(
        "plugin_schema_unsupported_total",
        "productGroup" => product_group_key.to_owned()
    )
    .increment(1);
    tracing::error!(
        code = dpp_common::event_codes::PLUGIN_REFUSED,
        product_group = %product_group_key,
        schema_version = %version,
        reason = %refusal,
        "Wasm plugin refused — it does not support the schema version it would be handed"
    );
    Err(ComplianceError {
        kind: ComplianceErrorKind::InvalidInput,
        message: format!("plugin for '{product_group_key}' refused: {refusal}"),
    })
}

/// Whether a **binding passport obligation** is live for `product_group`, which
/// is what gates a binding passport determination.
///
/// The test itself is `dpp_domain`'s — `InstrumentCatalog::passport_obligation_live`
/// — and this is only the local `instruments()` lookup in front of it. It is a
/// regulatory predicate: what changes it is a change to the law, so core owns it
/// and nothing here restates the conjunction.
///
/// Named for the same thing the vault names it. The two used to be
/// `passport_determinable` here and `passport_obligation_live` there, meaning
/// the same thing under different names, which is its own tax on a reader
/// checking whether the gates agree.
fn passport_obligation_live(product_group: &str) -> bool {
    instruments().passport_obligation_live(product_group)
}

/// Convert a `PluginResult` into a `ComplianceResult` for the core compliance port.
pub fn plugin_result_to_compliance(pr: &dpp_plugin_traits::PluginResult) -> ComplianceResult {
    use dpp_plugin_traits::PluginComplianceStatus as PS;
    let status = match pr.compliance_status {
        PS::Compliant => ComplianceStatus::Compliant,
        PS::NonCompliant => ComplianceStatus::NonCompliant,
        PS::PassthroughNoValidation => ComplianceStatus::PassthroughNoValidation,
        PS::NotAssessed => ComplianceStatus::NotAssessed,
        PS::NotImplemented => ComplianceStatus::NotImplemented,
    };
    let map = |findings: &[dpp_plugin_traits::PluginFinding]| -> Vec<ComplianceFinding> {
        findings
            .iter()
            .map(|f| ComplianceFinding {
                code: f.code.clone(),
                field: f.field.clone(),
                message: f.message.clone(),
            })
            .collect()
    };
    ComplianceResult {
        co2e_score: pr.co2e_score(),
        repairability_index: pr.repairability_index(),
        recycled_content_pct: pr.recycled_content_pct(),
        compliance_status: status,
        // Structured findings from the plugin. `assessed_at` is
        // stamped by the engine's `apply_compliance` when the determination is
        // attached to the passport, and `ruleset_version` by the loader, which knows
        // which plugin answered.
        violations: map(&pr.violations),
        warnings: map(&pr.warnings),
        ..ComplianceResult::default()
    }
}
