use std::path::Path;
use std::sync::Arc;

use dpp_domain::{
    compliance::ComplianceStatus,
    ports::compliance::ComplianceRegistry,
    product_group::{FibreEntry, ProductGroup, ProductGroupData, TextileData},
};
use dpp_plugin_traits::{
    METRIC_CO2E_SCORE, METRIC_RECYCLED_CONTENT_PCT, METRIC_REPAIRABILITY_INDEX,
    PluginComplianceStatus, PluginContext, PluginResult,
};

use dpp_common::plugin_admin::{PluginAdmin, PluginInstallError};

use crate::loader::LoadedPlugin;
use crate::runtime::{DEFAULT_FUEL, build_engine, build_store};
use crate::support::{COMPLIANT, Does, Fake};
use crate::{WasmPluginHost, plugin_result_to_compliance};

// ProductGroup → catalog key mapping is `ProductGroup::catalog_key()` in dpp-core (tested there).

// ── plugin_result_to_compliance() ────────────────────────────────────────

#[test]
fn converts_compliant_status() {
    let pr = PluginResult::new(PluginComplianceStatus::Compliant)
        .with_metric(METRIC_CO2E_SCORE, 42.0)
        .with_metric(METRIC_REPAIRABILITY_INDEX, 7.5)
        .with_metric(METRIC_RECYCLED_CONTENT_PCT, 30.0);
    let cr = plugin_result_to_compliance(&pr);
    assert_eq!(cr.compliance_status, ComplianceStatus::Compliant);
    assert_eq!(cr.co2e_score, Some(42.0));
    assert_eq!(cr.repairability_index, Some(7.5));
    assert_eq!(cr.recycled_content_pct, Some(30.0));
}

#[test]
fn converts_non_compliant_status() {
    let pr = PluginResult::new(PluginComplianceStatus::NonCompliant);
    let cr = plugin_result_to_compliance(&pr);
    assert_eq!(cr.compliance_status, ComplianceStatus::NonCompliant);
}

#[test]
fn converts_passthrough_status() {
    let pr = PluginResult::new(PluginComplianceStatus::PassthroughNoValidation);
    let cr = plugin_result_to_compliance(&pr);
    assert_eq!(
        cr.compliance_status,
        ComplianceStatus::PassthroughNoValidation
    );
}

#[test]
fn converts_not_assessed_status() {
    let pr = PluginResult::new(PluginComplianceStatus::NotAssessed);
    let cr = plugin_result_to_compliance(&pr);
    assert_eq!(cr.compliance_status, ComplianceStatus::NotAssessed);
}

#[test]
fn not_implemented_status_round_trips() {
    let pr = PluginResult::new(PluginComplianceStatus::NotImplemented);
    let cr = plugin_result_to_compliance(&pr);
    assert_eq!(cr.compliance_status, ComplianceStatus::NotImplemented);
}

#[test]
fn maps_plugin_findings_into_compliance_result() {
    use dpp_plugin_traits::PluginFinding;
    let pr = PluginResult::new(PluginComplianceStatus::NotAssessed)
        .with_warning(PluginFinding::new(
            "battery.recycled_content.cobalt_below_2031_target",
            "/recycledContentCobaltPct",
            "below target",
        ))
        .with_violation(PluginFinding::new("test.binding", "/x", "blocks"));
    let cr = plugin_result_to_compliance(&pr);
    assert_eq!(cr.warnings.len(), 1);
    assert_eq!(
        cr.warnings[0].code,
        "battery.recycled_content.cobalt_below_2031_target"
    );
    assert_eq!(cr.warnings[0].field, "/recycledContentCobaltPct");
    assert_eq!(cr.violations.len(), 1);
    assert_eq!(cr.violations[0].code, "test.binding");
}

// ── WasmPluginHost (no plugins loaded) ───────────────────────────────────

#[test]
fn empty_host_has_no_plugins() {
    let host = WasmPluginHost::new();
    assert!(!host.has_any_plugin());
}

#[test]
fn empty_host_reports_no_product_group_plugin() {
    use dpp_domain::ports::plugin_host::PluginHost;
    let host = WasmPluginHost::new();
    assert!(!host.has_plugin(ProductGroup::Battery.catalog_key()));
    assert!(!host.has_plugin(ProductGroup::Textile.catalog_key()));
    assert!(!host.has_plugin(ProductGroup::Steel.catalog_key()));
}

#[test]
fn empty_host_compliance_returns_passthrough() {
    let host = WasmPluginHost::new();
    let data = ProductGroupData::Textile(Box::new(TextileData {
        product_identifier: dpp_domain::ProductIdentifier::gs1(
            dpp_domain::Gtin::parse("09506000134352").unwrap(),
        ),
        fibre_composition: vec![FibreEntry {
            fibre: "Cotton".into(),
            pct: 100.0,
            country_of_origin: None,
        }],
        country_of_origin: "DE".into(),
        care_instructions: "Machine wash".into(),
        chemical_compliance_standard: "OEKO-TEX 100".into(),
        recycled_content_pct: None,
        repair_score: None,
        carbon_footprint_kg_co2e: None,
        water_use_litres: None,
        microplastic_shedding_mg_per_wash: None,
        durability_score: None,
        expected_wash_cycles: None,
        country_of_raw_material_origin: None,
        svhc_substances: None,
        allergens: None,
        substances_of_concern: None,
        recyclability_class: None,
        end_of_life_instructions: None,
        reuse_condition: None,
        prior_use_cycles: None,
        disassembly_instructions: None,
        spare_parts_available: None,
        product_weight_grams: None,
        repair_history_url: None,
        repair_count: None,
        pef_score: None,
    }));
    let result =
        ComplianceRegistry::compute(&host, ProductGroup::Textile.catalog_key(), &data, None)
            .unwrap();
    assert_eq!(
        result.compliance_status,
        ComplianceStatus::PassthroughNoValidation
    );
    assert!(result.co2e_score.is_none());
}

#[test]
fn default_trait_creates_empty_host() {
    let host = WasmPluginHost::default();
    assert!(!host.has_any_plugin());
}

/// A product group with no loaded plugin is served by the fallback registry, not by a
/// passthrough result the host invents.
///
/// The host used to return `ComplianceResult::passthrough()` inline for this
/// case, so `PassthroughRegistry` — and the whole per-product group `ComplianceStrategy`
/// seam it dispatches through — never ran in the node, whatever `dpp-domain`
/// documented.
///
/// Covers the no-plugin path only. The converse — that a loaded plugin takes
/// precedence over the fallback — needs a real module and is
/// `register_plugin_and_compute_via_host` in the integration tier.
#[test]
fn a_product_group_without_a_plugin_is_served_by_the_fallback_registry() {
    use dpp_domain::compliance::{ComplianceError, ComplianceResult};
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct CountingRegistry(Arc<AtomicUsize>);
    impl ComplianceRegistry for CountingRegistry {
        fn compute(
            &self,
            _product_group_key: &str,
            _data: &ProductGroupData,
            _law_in_force_on: Option<chrono::NaiveDate>,
        ) -> Result<ComplianceResult, ComplianceError> {
            self.0.fetch_add(1, Ordering::SeqCst);
            Ok(ComplianceResult {
                co2e_score: Some(12.5),
                ..ComplianceResult::passthrough()
            })
        }
    }

    let calls = Arc::new(AtomicUsize::new(0));
    let host = WasmPluginHost::new().with_fallback(Arc::new(CountingRegistry(Arc::clone(&calls))));

    let data = ProductGroupData::other(serde_json::json!({ "productGroup": "quantum-widget" }))
        .expect("an unmodelled product_group tag builds ProductGroupData::Other");
    let result = ComplianceRegistry::compute(&host, "quantum-widget", &data, None)
        .expect("fallback must serve the product_group");

    assert_eq!(
        calls.load(Ordering::SeqCst),
        1,
        "fallback was not consulted"
    );
    assert_eq!(
        result.co2e_score,
        Some(12.5),
        "the fallback's result must be returned verbatim, not replaced by a bare passthrough"
    );
}

// ── discover_plugins() ──────────────────────────────────────────────────

#[test]
fn discover_returns_empty_for_missing_dir() {
    let result = crate::loader::discover_plugins(Path::new("/nonexistent/dir"));
    assert!(result.is_ok());
    assert!(result.unwrap().is_empty());
}

#[test]
fn discover_returns_empty_for_empty_dir() {
    let tmp = std::env::temp_dir().join(format!("odal-test-empty-{}", uuid::Uuid::now_v7()));
    std::fs::create_dir_all(&tmp).unwrap();
    let result = crate::loader::discover_plugins(&tmp);
    assert!(result.is_ok());
    assert!(result.unwrap().is_empty());
    std::fs::remove_dir_all(&tmp).ok();
}

#[test]
fn discover_finds_wasm_files() {
    let tmp = std::env::temp_dir().join(format!("odal-test-plugins-{}", uuid::Uuid::now_v7()));
    std::fs::create_dir_all(&tmp).unwrap();
    std::fs::write(tmp.join("product-group-textile.wasm"), b"fake").unwrap();
    std::fs::write(tmp.join("product-group-battery.wasm"), b"fake").unwrap();
    std::fs::write(tmp.join("readme.txt"), b"not a plugin").unwrap();

    let result = crate::loader::discover_plugins(&tmp).unwrap();
    assert_eq!(result.len(), 2);

    let keys: Vec<&str> = result.iter().map(|(k, _)| k.as_str()).collect();
    assert!(keys.contains(&"textile"));
    assert!(keys.contains(&"battery"));

    std::fs::remove_dir_all(&tmp).ok();
}

#[test]
fn discover_strips_product_group_prefix() {
    let tmp = std::env::temp_dir().join(format!("odal-test-prefix-{}", uuid::Uuid::now_v7()));
    std::fs::create_dir_all(&tmp).unwrap();
    std::fs::write(tmp.join("product-group-steel.wasm"), b"fake").unwrap();

    let result = crate::loader::discover_plugins(&tmp).unwrap();
    assert_eq!(result[0].0, "steel");

    std::fs::remove_dir_all(&tmp).ok();
}

/// A file outside the naming convention is skipped, not loaded under its stem.
///
/// Loading it was the silent, total failure: `sector-battery.wasm` registered
/// as `"sector-battery"`, `has_plugin("battery")` stayed false, the compliance
/// port resolved `ghost`, and the boot said `plugin loaded`. Every
/// determination fell through to the passthrough registry while the node
/// presented as healthy.
///
/// `tempfile::tempdir` rather than the `std::env::temp_dir()` the older
/// discovery tests above use: it creates the directory with restrictive
/// permissions and removes it on drop, so a panicking assertion cannot leave
/// plugin fixtures behind in a world-readable place. The older tests are left
/// as they are — changing them is not this fix's business — but new ones do not
/// add to the pile.
#[test]
fn discover_skips_an_artifact_outside_the_naming_convention() {
    let dir = tempfile::tempdir().expect("temp dir");
    let tmp = dir.path();
    std::fs::write(tmp.join("sector-battery.wasm"), b"fake").unwrap();
    std::fs::write(tmp.join("battery.wasm"), b"fake").unwrap();
    std::fs::write(tmp.join("product-group-battery.wasm"), b"fake").unwrap();

    let result = crate::loader::discover_plugins(tmp).unwrap();
    let keys: Vec<&str> = result.iter().map(|(k, _)| k.as_str()).collect();

    assert_eq!(
        keys,
        vec!["battery"],
        "only the conforming file may load, and it must load under the bare product group"
    );
}

/// The prefix is stripped once, not repeatedly.
///
/// `trim_start_matches` removes every leading occurrence, so a doubled prefix
/// resolved to the same key as the single one — two files silently claiming
/// `battery`, with whichever the directory yielded last winning.
#[test]
fn discover_strips_the_prefix_once_not_repeatedly() {
    let dir = tempfile::tempdir().expect("temp dir");
    let tmp = dir.path();
    std::fs::write(
        tmp.join("product-group-product-group-battery.wasm"),
        b"fake",
    )
    .unwrap();

    let result = crate::loader::discover_plugins(tmp).unwrap();
    assert_eq!(
        result[0].0, "product-group-battery",
        "a doubled prefix must not collapse onto the real battery key"
    );
}

// ── runtime ──────────────────────────────────────────────────────────────

#[test]
fn build_engine_succeeds() {
    let engine = build_engine();
    assert!(engine.is_ok());
}

/// The memory allowance is per memory, so a module that declares two could spend
/// it twice. The engine refuses such a module when it is compiled; one memory, as
/// every plugin declares, compiles.
#[test]
fn a_module_declaring_two_memories_is_refused_at_compile_time() {
    let engine = build_engine().unwrap();
    let one = wat::parse_str("(module (memory 1))").expect("parse WAT");
    assert!(wasmtime::Module::new(&engine, &one).is_ok());
    let two = wat::parse_str("(module (memory 1) (memory 1))").expect("parse WAT");
    assert!(
        wasmtime::Module::new(&engine, &two).is_err(),
        "a second memory would double the per-instance memory allowance"
    );
}

#[test]
fn build_store_has_fuel() {
    let engine = build_engine().unwrap();
    let store = build_store(&engine).unwrap();
    assert!(store.get_fuel().unwrap() > 0);
}

#[test]
fn build_store_fuel_equals_default() {
    let engine = build_engine().unwrap();
    let store = build_store(&engine).unwrap();
    assert_eq!(store.get_fuel().unwrap(), DEFAULT_FUEL);
}

/// Regression (W-9): the 64 MiB memory cap must be enforced by the sandbox.
///
/// A plugin starting with 1 page (64 KiB) that attempts to grow by 1024 pages
/// reaches 1025 pages = 67_174_400 bytes which exceeds `DEFAULT_MEMORY_CAP_BYTES`
/// (67_108_864). The `memory.grow` instruction must return -1 (growth refused),
/// not succeed and not cause an OOM on the host.
#[test]
fn memory_growth_beyond_cap_is_refused() {
    let engine = build_engine().unwrap();
    let mut store = build_store(&engine).unwrap();

    // WAT: starts with 1 page, tries to grow by 1024 pages → total 1025 pages
    // (67_174_400 bytes) which exceeds the 64 MiB cap.
    let wat_src = r#"
        (module
          (memory 1)
          (func (export "try_grow") (result i32)
            i32.const 1024
            memory.grow)
        )
    "#;

    let wasm = wat::parse_str(wat_src).expect("parse WAT");
    let module = wasmtime::Module::new(&engine, &wasm).expect("compile WAT module");
    let linker = wasmtime::Linker::new(&engine);
    let instance = linker
        .instantiate(&mut store, &module)
        .expect("instantiate WAT module");

    let grow = instance
        .get_typed_func::<(), i32>(&mut store, "try_grow")
        .expect("get try_grow func");

    let result = grow.call(&mut store, ()).expect("call try_grow");

    assert_eq!(
        result, -1,
        "memory.grow beyond 64 MiB cap must return -1 (growth refused)"
    );
}

// ── hot-reload: atomic swap under load + last-good on rejection ────────────

/// A battery plugin that answers with this CO₂e figure, so two builds can be told apart.
fn plugin_wasm(co2e: f64) -> Vec<u8> {
    Fake::battery(co2e).component()
}

/// What a caller knows about nothing in particular.
fn unknown() -> PluginContext {
    PluginContext::default()
}

fn write_wasm(dir: &tempfile::TempDir, name: &str, bytes: &[u8]) -> std::path::PathBuf {
    let path = dir.path().join(name);
    std::fs::write(&path, bytes).unwrap();
    path
}

/// Load a fixture in dev mode (no publisher key). Mirrors the loader tests'
/// convention; every caller sets the same env value so concurrent sets are benign.
fn load_dev(engine: &wasmtime::Engine, path: &Path) -> LoadedPlugin {
    unsafe { std::env::set_var("ALLOW_UNSIGNED_PLUGINS", "true") };
    LoadedPlugin::from_file(engine, path, "battery", None).expect("dev-mode load")
}

/// Green test (the ruleset hot-swap shape, reused): while worker threads hammer
/// the registered plugin, a v2 is swapped in mid-flight — no invocation may fail,
/// and the swap is observed live (v1 before, v2 after).
#[test]
fn hot_swap_under_load_never_drops_a_request() {
    use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

    let engine = build_engine().unwrap();
    let dir = tempfile::TempDir::new().unwrap();
    let v1_path = write_wasm(&dir, "product-group-battery.wasm", &plugin_wasm(1.5));

    let host = Arc::new(WasmPluginHost::new());
    host.register("battery".into(), load_dev(&engine, &v1_path));

    let input = serde_json::json!({});
    let errors = Arc::new(AtomicUsize::new(0));
    let v1_seen = Arc::new(AtomicU64::new(0));
    let v2_seen = Arc::new(AtomicU64::new(0));

    let mut handles = Vec::new();
    for _ in 0..4 {
        let host = host.clone();
        let errors = errors.clone();
        let v1_seen = v1_seen.clone();
        let v2_seen = v2_seen.clone();
        let input = input.clone();
        handles.push(std::thread::spawn(move || {
            for _ in 0..300 {
                match host.get_plugin("battery") {
                    Some(p) => match p.invoke_calculate(&input, &unknown()) {
                        Ok(r) => {
                            let v = r.co2e_score.unwrap_or(f64::NAN);
                            if (v - 1.5).abs() < 1e-9 {
                                v1_seen.fetch_add(1, Ordering::Relaxed);
                            } else if (v - 2.5).abs() < 1e-9 {
                                v2_seen.fetch_add(1, Ordering::Relaxed);
                            } else {
                                errors.fetch_add(1, Ordering::Relaxed);
                            }
                        }
                        Err(_) => {
                            errors.fetch_add(1, Ordering::Relaxed);
                        }
                    },
                    None => {
                        errors.fetch_add(1, Ordering::Relaxed);
                    }
                }
            }
        }));
    }

    // Swap only once v1 has been observed live, so the flip is genuinely
    // concurrent. Bounded so a broken fixture fails an assertion instead of hanging.
    let start = std::time::Instant::now();
    while v1_seen.load(Ordering::Relaxed) == 0
        && start.elapsed() < std::time::Duration::from_secs(5)
    {
        std::thread::yield_now();
    }
    let v2_path = write_wasm(&dir, "product-group-battery-v2.wasm", &plugin_wasm(2.5));
    host.reload_plugin(load_dev(&engine, &v2_path));

    for h in handles {
        h.join().unwrap();
    }

    assert_eq!(
        errors.load(Ordering::Relaxed),
        0,
        "no invocation may fail across a hot-swap"
    );
    assert!(
        v1_seen.load(Ordering::Relaxed) > 0,
        "v1 must have served before the swap"
    );
    assert!(
        v2_seen.load(Ordering::Relaxed) > 0,
        "v2 must have served after the swap (live flip)"
    );

    let final_score = host
        .get_plugin("battery")
        .unwrap()
        .invoke_calculate(&input, &unknown())
        .unwrap()
        .co2e_score
        .unwrap();
    assert!(
        (final_score - 2.5).abs() < 1e-9,
        "final state must be the swapped-in v2"
    );
}

/// Green test: an artifact that fails the load gate never reaches the swap, so
/// the previously bound plugin keeps serving (last-good discipline). Here the
/// replacement speaks another contract; the same holds for any `from_file` failure
/// (bad signature, non-compiling module) — all reject before `reload_plugin`.
#[test]
fn rejected_reload_leaves_previous_plugin_serving() {
    let engine = build_engine().unwrap();
    let dir = tempfile::TempDir::new().unwrap();
    let v1_path = write_wasm(&dir, "product-group-battery.wasm", &plugin_wasm(1.5));

    let host = WasmPluginHost::new();
    host.register("battery".into(), load_dev(&engine, &v1_path));

    // A replacement built for a later contract: the load gate refuses it.
    let bad_path = write_wasm(
        &dir,
        "product-group-battery-bad.wasm",
        &Fake {
            contract: "3.0.0",
            ..Fake::battery(9.9)
        }
        .component(),
    );
    unsafe { std::env::set_var("ALLOW_UNSIGNED_PLUGINS", "true") };
    let rejected = LoadedPlugin::from_file(&engine, &bad_path, "battery", None);
    assert!(
        rejected.is_err(),
        "a plugin for another contract must be refused before any swap"
    );

    // v1 is still bound and serving its original result.
    let score = host
        .get_plugin("battery")
        .unwrap()
        .invoke_calculate(&serde_json::json!({}), &unknown())
        .unwrap()
        .co2e_score
        .unwrap();
    assert!(
        (score - 1.5).abs() < 1e-9,
        "the previous plugin must keep serving after a rejected reload"
    );
}

// ── runtime install (verify → persist → swap) + restart convergence ────────

/// Detached signature bytes over `SHA-256(wasm)`, as `install` expects.
fn sign_wasm(key: &ed25519_dalek::SigningKey, wasm: &[u8]) -> Vec<u8> {
    use ed25519_dalek::Signer;
    use sha2::{Digest, Sha256};
    let digest = Sha256::digest(wasm);
    key.sign(&digest).to_bytes().to_vec()
}

/// Mimic `dpp-node`'s boot load loop against a persisted plugins dir — a fresh
/// host that re-discovers and re-verifies what a prior install wrote.
fn reboot(
    engine: &wasmtime::Engine,
    dir: &Path,
    key: &ed25519_dalek::VerifyingKey,
) -> WasmPluginHost {
    let host = WasmPluginHost::new();
    for (product_group, path) in crate::loader::discover_plugins(dir).unwrap() {
        let plugin = LoadedPlugin::from_file(engine, &path, &product_group, Some(key)).unwrap();
        host.register(product_group, plugin);
    }
    host
}

#[test]
fn install_verifies_persists_and_serves() {
    let engine = build_engine().unwrap();
    let dir = tempfile::TempDir::new().unwrap();
    let signer = ed25519_dalek::SigningKey::from_bytes(&[7u8; 32]);
    let host = WasmPluginHost::with_runtime(
        engine,
        Some(signer.verifying_key()),
        dir.path().to_path_buf(),
    );

    let wasm = plugin_wasm(1.5);
    let sig = sign_wasm(&signer, &wasm);
    let report = host
        .install("battery", wasm, sig)
        .expect("a correctly signed plugin must install");
    assert_eq!(report.product_group, "battery");
    assert_eq!(report.abi_version, "2.0");

    // Serving.
    let score = host
        .get_plugin("battery")
        .unwrap()
        .invoke_calculate(&serde_json::json!({}), &unknown())
        .unwrap()
        .co2e_score
        .unwrap();
    assert!((score - 1.5).abs() < 1e-9);

    // Persisted so a restart re-loads it, and no staging dir left behind.
    assert!(dir.path().join("product-group-battery.wasm").exists());
    assert!(dir.path().join("product-group-battery.wasm.sig").exists());
    let leftover: Vec<_> = std::fs::read_dir(dir.path())
        .unwrap()
        .filter_map(|e| e.ok())
        .filter(|e| e.file_name().to_string_lossy().starts_with(".staging-"))
        .collect();
    assert!(leftover.is_empty(), "staging dir must be cleaned up");
}

// ── what a plugin answers, through the host ──────────────────────────────

/// Whether a passport is owed for a product group today is the law's answer, which core
/// holds. A battery's is in force and a textile's is not.
#[test]
fn a_plugin_states_compliance_only_for_a_group_whose_act_is_in_force() {
    let engine = build_engine().unwrap();
    let dir = tempfile::TempDir::new().unwrap();
    let wasm = Fake::that(Does::Assess(COMPLIANT, vec![("co2e_score", 1.5)], 0)).component();
    let path = write_wasm(&dir, "plugin.wasm", &wasm);
    let host = WasmPluginHost::new();
    // Data of a group no schema here models: the plugin does not read it.
    let data: ProductGroupData =
        serde_json::from_value(serde_json::json!({ "productGroup": "unmodelled" }))
            .expect("an unmodelled product group");
    for (product_group, status) in [
        ("battery", ComplianceStatus::Compliant),
        ("textile", ComplianceStatus::NotAssessed),
    ] {
        host.register(product_group.to_owned(), load_dev(&engine, &path));
        let result =
            ComplianceRegistry::compute(&host, product_group, &data, None).expect(product_group);
        assert_eq!(result.compliance_status, status, "{product_group}");
        assert_eq!(result.co2e_score, Some(1.5), "{product_group}");
    }
}

/// The key becomes a file name, and lowercase letters, digits and hyphens are all fine in one.
#[test]
fn a_product_group_key_with_digits_and_hyphens_installs() {
    let dir = tempfile::TempDir::new().unwrap();
    let signer = ed25519_dalek::SigningKey::from_bytes(&[7u8; 32]);
    let host = WasmPluginHost::with_runtime(
        build_engine().unwrap(),
        Some(signer.verifying_key()),
        dir.path().to_path_buf(),
    );
    let wasm = Fake {
        product_group: "group-2",
        ..Fake::battery(1.5)
    }
    .component();
    let sig = sign_wasm(&signer, &wasm);
    host.install("group-2", wasm, sig)
        .expect("a key of letters, a hyphen and a digit");
    assert!(dir.path().join("product-group-group-2.wasm").exists());
}

/// Green test #5: a node restart converges to the installed set.
#[test]
fn install_then_restart_converges_to_installed_set() {
    let engine = build_engine().unwrap();
    let dir = tempfile::TempDir::new().unwrap();
    let signer = ed25519_dalek::SigningKey::from_bytes(&[3u8; 32]);
    let pubkey = signer.verifying_key();

    let host = WasmPluginHost::with_runtime(engine.clone(), Some(pubkey), dir.path().to_path_buf());
    let wasm = plugin_wasm(2.5);
    let sig = sign_wasm(&signer, &wasm);
    host.install("battery", wasm, sig).expect("install");

    // Fresh host, same dir + pinned key → must serve the installed plugin.
    let rebooted = reboot(&engine, dir.path(), &pubkey);
    let score = rebooted
        .get_plugin("battery")
        .unwrap()
        .invoke_calculate(&serde_json::json!({}), &unknown())
        .unwrap()
        .co2e_score
        .unwrap();
    assert!(
        (score - 2.5).abs() < 1e-9,
        "a restart must re-load the installed plugin"
    );
}

/// Last-good: a rejected install never overwrites the live file or the registry.
#[test]
fn install_rejecting_bad_signature_keeps_previous() {
    let engine = build_engine().unwrap();
    let dir = tempfile::TempDir::new().unwrap();
    let signer = ed25519_dalek::SigningKey::from_bytes(&[5u8; 32]);
    let host = WasmPluginHost::with_runtime(
        engine,
        Some(signer.verifying_key()),
        dir.path().to_path_buf(),
    );

    // Good v1 installed and serving.
    let v1 = plugin_wasm(1.5);
    let v1_sig = sign_wasm(&signer, &v1);
    host.install("battery", v1, v1_sig).expect("v1 install");

    // v2 signed by the wrong key → rejected before any swap or overwrite.
    let wrong = ed25519_dalek::SigningKey::from_bytes(&[9u8; 32]);
    let v2 = plugin_wasm(2.5);
    let bad_sig = sign_wasm(&wrong, &v2);
    let err = host.install("battery", v2, bad_sig).unwrap_err();
    assert!(matches!(err, PluginInstallError::Rejected(_)), "got: {err}");

    // v1 still serving.
    let score = host
        .get_plugin("battery")
        .unwrap()
        .invoke_calculate(&serde_json::json!({}), &unknown())
        .unwrap()
        .co2e_score
        .unwrap();
    assert!(
        (score - 1.5).abs() < 1e-9,
        "the previous plugin must survive a rejected install"
    );

    // And a restart still converges to v1 (the live file was not overwritten).
    let rebooted = reboot(
        &build_engine().unwrap(),
        dir.path(),
        &signer.verifying_key(),
    );
    let rescore = rebooted
        .get_plugin("battery")
        .unwrap()
        .invoke_calculate(&serde_json::json!({}), &unknown())
        .unwrap()
        .co2e_score
        .unwrap();
    assert!((rescore - 1.5).abs() < 1e-9, "on-disk file must remain v1");
}

/// A refusal goes to the caller of `POST /plugins`, and the loader names the file
/// it refused: a staged copy under the node's plugins directory. That directory is
/// the node's own layout and has no place in the answer, whichever way the plugin
/// is refused.
///
/// Both cases have a trusted key, so neither depends on `ALLOW_UNSIGNED_PLUGINS`,
/// which is the environment's and which a developer's `.env` sets.
#[test]
fn a_refused_install_does_not_name_a_path_on_the_node() {
    let dir = tempfile::TempDir::new().unwrap();
    let dir_path = dir.path().to_string_lossy().into_owned();
    let signer = ed25519_dalek::SigningKey::from_bytes(&[31u8; 32]);
    let host = WasmPluginHost::with_runtime(
        build_engine().unwrap(),
        Some(signer.verifying_key()),
        dir.path().into(),
    );

    // Signed by a key the node does not trust: refused at the signature.
    let wrong = ed25519_dalek::SigningKey::from_bytes(&[32u8; 32]);
    let wasm = plugin_wasm(1.5);
    let PluginInstallError::Rejected(message) = host
        .install("battery", wasm.clone(), sign_wasm(&wrong, &wasm))
        .unwrap_err()
    else {
        panic!("a wrongly signed install is rejected");
    };
    assert!(
        !message.contains(&dir_path),
        "the signature refusal names a path on the node: {message}"
    );

    // Signed correctly, but not a plugin: refused when it is compiled.
    let junk = b"not a wasm module".to_vec();
    let PluginInstallError::Rejected(message) = host
        .install("battery", junk.clone(), sign_wasm(&signer, &junk))
        .unwrap_err()
    else {
        panic!("a module that does not compile is rejected");
    };
    assert!(message.contains("failed to compile"), "{message}");
    assert!(
        !message.contains(&dir_path),
        "the compile refusal names a path on the node: {message}"
    );
}

#[test]
fn install_not_supported_on_passthrough_host() {
    let host = WasmPluginHost::new();
    let err = host
        .install("battery", vec![0u8; 8], vec![0u8; 64])
        .unwrap_err();
    assert!(
        matches!(err, PluginInstallError::NotSupported),
        "got: {err}"
    );
}

/// A crafted product group key must not escape the plugins directory (path traversal),
/// even from an admin caller — it is rejected before any file is written.
#[test]
fn install_rejects_path_traversal_product_group() {
    let engine = build_engine().unwrap();
    let dir = tempfile::TempDir::new().unwrap();
    let signer = ed25519_dalek::SigningKey::from_bytes(&[19u8; 32]);
    let host = WasmPluginHost::with_runtime(
        engine,
        Some(signer.verifying_key()),
        dir.path().to_path_buf(),
    );

    let wasm = plugin_wasm(1.5);
    let sig = sign_wasm(&signer, &wasm);
    for bad in [
        "../../evil",
        "a/b",
        "a\\b",
        "Battery",
        "product_group.evil",
        "",
    ] {
        let err = host.install(bad, wasm.clone(), sig.clone()).unwrap_err();
        assert!(
            matches!(err, PluginInstallError::Rejected(_)),
            "product_group '{bad}' must be rejected, got: {err}"
        );
    }
    // No file was created anywhere in (or escaping) the plugins dir.
    assert!(
        std::fs::read_dir(dir.path()).unwrap().next().is_none(),
        "a rejected product_group must not create any file"
    );
}

// ── precompiled plugins ───────────────────────────────────────────────────

/// Signed and built for this very engine, a precompiled plugin is still refused, whatever
/// its name says. The refusal names what to install instead, and nothing is kept.
#[test]
fn a_precompiled_plugin_is_refused_and_told_what_to_install() {
    use dpp_domain::ports::plugin_host::PluginHost;

    let engine = build_engine().unwrap();
    let dir = tempfile::TempDir::new().unwrap();
    let signer = ed25519_dalek::SigningKey::from_bytes(&[11u8; 32]);
    let key = signer.verifying_key();
    let host = WasmPluginHost::with_runtime(engine.clone(), Some(key), dir.path().to_path_buf());
    host.install(
        "battery",
        plugin_wasm(1.5),
        sign_wasm(&signer, &plugin_wasm(1.5)),
    )
    .expect("the portable plugin");

    let native = engine.precompile_component(&plugin_wasm(3.5)).unwrap();
    let signature = sign_wasm(&signer, &native);
    let refused = host
        .install("battery", native.clone(), signature.clone())
        .unwrap_err()
        .to_string();
    assert!(refused.contains("signed `.wasm`"), "{refused}");
    assert!(
        host.has_plugin("battery"),
        "the plugin before it keeps serving"
    );

    // Left by an earlier release: found, and refused by its name or by what is in it.
    for bytes in [native, plugin_wasm(3.5)] {
        let file = dir.path().join("product-group-textile.cwasm");
        std::fs::write(&file, &bytes).unwrap();
        std::fs::write(file.with_extension("cwasm.sig"), sign_wasm(&signer, &bytes)).unwrap();
        let found = crate::loader::discover_plugins(dir.path()).unwrap();
        let (group, path) = found
            .iter()
            .find(|(group, _)| group == "textile")
            .expect("not skipped");
        let Err(refused) = LoadedPlugin::from_file(&engine, path, group, Some(&key)) else {
            panic!("a precompiled plugin must be refused");
        };
        assert!(refused.to_string().contains("signed `.wasm`"), "{refused}");
    }
}

// ── what a plugin is given, and whether it is asked at all ───────────────────

fn descriptor(min: &str, max: &str) -> dpp_plugin_traits::PluginDescriptor {
    dpp_plugin_traits::PluginDescriptor {
        product_group: "battery".into(),
        name: "Fake".into(),
        version: "1.0.0".into(),
        description: String::new(),
        license: "BSL-1.1".into(),
        author: "The host's tests".into(),
        homepage: None,
        schemas: vec![dpp_plugin_traits::SchemaVersionRange {
            min_version: min.to_owned(),
            max_version: max.to_owned(),
        }],
    }
}

/// The catalog is the authority on which version a plugin will be handed.
fn current(product_group: &str) -> String {
    dpp_domain::ProductGroupCatalog::new()
        .current_schema_version(product_group)
        .expect("product group is in the catalog")
        .to_owned()
}

#[test]
fn a_plugin_behind_the_catalog_is_refused_rather_than_handed_data_it_cannot_read() {
    // 🚨 A **well-ordered** range whose maximum is genuinely below the
    // catalog version. This first read `("1.0.0", "0.0.1")` — min above max —
    // which no version can satisfy, so the test passed because the range was
    // malformed rather than because it was outdated. That proves a different
    // thing from the one it claims. Battery is on a 2.x schema, so a range
    // ending at 1.0.0 is ordered, valid, and behind.
    let current = current("battery");
    assert!(
        current.starts_with("2."),
        "this fixture assumes battery is on a 2.x schema; it is {current}"
    );
    let err = crate::host::schema_supported(&descriptor("1.0.0", "1.0.0"), "battery")
        .expect_err("a plugin capped below the shipping schema must be refused");
    assert_eq!(err.kind, dpp_domain::ComplianceErrorKind::InvalidInput);
}

/// The plugin is told the version its data is in, so it can refuse one by itself too.
#[test]
fn a_plugin_covering_the_shipping_version_is_told_that_version() {
    let now = current("battery");
    let told = crate::host::schema_supported(&descriptor("1.0.0", &now), "battery").unwrap();
    assert_eq!(told, Some(&*now));
}

/// An unknown key is the untyped forward-compatibility path, not an attack.
///
/// The dispatch key came from the data. Inventing a refusal for a product group
/// the catalog has not heard of would break the case `ProductGroupData::Other`
/// exists to serve rather than protect anything.
#[test]
fn a_product_group_the_catalog_does_not_know_is_not_second_guessed() {
    let told = crate::host::schema_supported(&descriptor("1.0.0", "1.0.0"), "photovoltaic");
    assert_eq!(told.unwrap(), None);
}

/// Every plugin of this contract declares what it accepts, so one that declares nothing
/// accepts nothing.
#[test]
fn a_plugin_that_declares_no_schema_version_is_refused() {
    let mut silent = descriptor("1.0.0", "1.0.0");
    silent.schemas.clear();
    assert!(crate::host::schema_supported(&silent, "battery").is_err());
}

/// The bindings are generated from a file, and the contract is a constant of the crate
/// that defines it.
#[test]
fn the_interface_file_is_the_contract() {
    assert_eq!(include_str!("../wit/plugin.wit"), dpp_plugin_traits::WIT);
}
