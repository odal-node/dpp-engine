use std::path::Path;
use std::sync::Arc;

use dpp_domain::{
    compliance::ComplianceStatus,
    ports::compliance::ComplianceRegistry,
    product_group::{FibreEntry, ProductGroup, ProductGroupData, TextileData},
};
use dpp_plugin_traits::{
    METRIC_CO2E_SCORE, METRIC_RECYCLED_CONTENT_PCT, METRIC_REPAIRABILITY_INDEX,
    PluginComplianceStatus, PluginResult,
};

use dpp_common::plugin_admin::{PluginAdmin, PluginInstallError};

use crate::host_funcs::build_linker;
use crate::loader::LoadedPlugin;
use crate::runtime::{DEFAULT_FUEL, HostState, build_engine, build_store};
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

// ── enrich_input() ───────────────────────────────────────────────────────

#[test]
fn enrich_input_adds_is_in_force_flag() {
    use crate::host::enrich_input;
    let input = serde_json::json!({"gtin": "12345678901234", "co2ePerUnitKg": 1.5});
    let enriched = enrich_input(input, "battery");
    // Must contain the injected flag (battery is in-force).
    assert!(enriched.get("__isInForce").is_some());
    assert!(enriched.get("gtin").is_some(), "original fields preserved");
}

#[test]
fn enrich_input_non_object_passes_through() {
    use crate::host::enrich_input;
    let input = serde_json::json!("not an object");
    let enriched = enrich_input(input.clone(), "battery");
    assert_eq!(enriched, input, "non-object input must not be modified");
}

// ── generate_passport_payload() ──────────────────────────────────────────

#[test]
fn generate_passport_payload_no_plugin_returns_unknown_product_group() {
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
    let result = host.generate_passport_payload(&ProductGroup::Textile, &data);
    assert!(result.is_err());
    let err = result.unwrap_err();
    assert_eq!(
        err.kind,
        dpp_domain::compliance::ComplianceErrorKind::UnknownProductGroup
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
    let store = build_store(&engine, None, None).unwrap();
    assert!(store.get_fuel().unwrap() > 0);
}

#[test]
fn build_store_fuel_equals_default() {
    let engine = build_engine().unwrap();
    let store = build_store(&engine, None, None).unwrap();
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
    let mut store = build_store(&engine, None, None).unwrap();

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
    let linker = wasmtime::Linker::<HostState>::new(&engine);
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

/// A plugin's tables grow to 100,000 elements and no further.
///
/// A table lives on the host's side, and `table.grow` costs one instruction of
/// fuel whatever it asks for, so nothing but this limit stands in its way.
/// Memory stops the same way, at its last byte allowed.
#[test]
fn a_table_and_a_memory_grow_to_their_limit_and_no_further() {
    let engine = build_engine().unwrap();
    let wasm = wat::parse_str(
        r#"
        (module
          (memory 1)
          (table 1 funcref)
          (func (export "grow_table") (param i32) (result i32)
            ref.null func
            local.get 0
            table.grow 0)
          (func (export "grow_memory") (param i32) (result i32)
            local.get 0
            memory.grow)
        )"#,
    )
    .expect("parse WAT");
    let module = wasmtime::Module::new(&engine, &wasm).expect("compile");
    let grow = |export: &str, by: i32| {
        let mut store = build_store(&engine, None, None).unwrap();
        let instance = wasmtime::Linker::<HostState>::new(&engine)
            .instantiate(&mut store, &module)
            .expect("instantiate");
        instance
            .get_typed_func::<i32, i32>(&mut store, export)
            .expect("the export")
            .call(&mut store, by)
            .expect("growing never traps")
    };

    // Both start at one, and answer their old size, or -1 when they are refused.
    assert_eq!(grow("grow_table", 99_999), 1, "100,000 elements");
    assert_eq!(grow("grow_table", 100_000), -1, "one more");
    // 64 MiB is 1,024 pages.
    assert_eq!(grow("grow_memory", 1_023), 1, "64 MiB");
    assert_eq!(grow("grow_memory", 1_024), -1, "one page more");
}

/// `odal::log` must not let a guest choose a host allocation.
///
/// The regression: `vec![0u8; len as usize]` with `len` straight from the guest,
/// so `odal.log(0, 0xFFFFFFFF)` asked the host for 4 GiB — in the *host* heap,
/// which the `ResourceLimiter` does not cover, for one instruction of fuel.
///
/// Asserting "the host did not allocate 4 GiB" directly is not possible in a
/// unit test, so this asserts the two properties that make it impossible: the
/// call returns normally (no abort, no trap) with a length far beyond both the
/// cap and the guest's own 1-page memory, and it does so promptly.
#[test]
fn a_huge_log_length_does_not_allocate_host_memory() {
    let engine = build_engine().unwrap();
    let mut store = build_store(&engine, None, None).unwrap();
    let linker = build_linker(&engine).expect("linker");

    // One page of memory, and a call passing the largest u32 length there is.
    let wat_src = r#"
        (module
          (import "odal" "log" (func $log (param i32 i32)))
          (memory (export "memory") 1)
          (func (export "shout")
            i32.const 0
            i32.const -1      ;; 0xFFFFFFFF as u32
            call $log)
        )
    "#;
    let wasm = wat::parse_str(wat_src).expect("parse WAT");
    let module = wasmtime::Module::new(&engine, &wasm).expect("compile");
    let instance = linker
        .instantiate(&mut store, &module)
        .expect("instantiate");
    let shout = instance
        .get_typed_func::<(), ()>(&mut store, "shout")
        .expect("shout");

    let started = std::time::Instant::now();
    shout
        .call(&mut store, ())
        .expect("a huge log length must be ignored, not trap or abort");
    assert!(
        started.elapsed() < std::time::Duration::from_secs(2),
        "the call took {:?} — a length this large should be rejected before any \
         allocation, so it must be near-instant",
        started.elapsed()
    );
}

/// The clamp truncates rather than drops: a message inside the guest's memory
/// still reaches the log path even when the declared length exceeds the cap.
#[test]
fn a_log_within_memory_is_read() {
    let engine = build_engine().unwrap();
    let mut store = build_store(&engine, None, None).unwrap();
    let linker = build_linker(&engine).expect("linker");

    let wat_src = r#"
        (module
          (import "odal" "log" (func $log (param i32 i32)))
          (memory (export "memory") 1)
          (data (i32.const 16) "hello from a plugin")
          (func (export "speak")
            i32.const 16
            i32.const 19
            call $log)
        )
    "#;
    let wasm = wat::parse_str(wat_src).expect("parse WAT");
    let module = wasmtime::Module::new(&engine, &wasm).expect("compile");
    let instance = linker
        .instantiate(&mut store, &module)
        .expect("instantiate");
    instance
        .get_typed_func::<(), ()>(&mut store, "speak")
        .expect("speak")
        .call(&mut store, ())
        .expect("an in-range log must succeed");
}

/// Where a test keeps what is logged.
#[derive(Clone, Default)]
struct Written(Arc<std::sync::Mutex<Vec<u8>>>);
impl std::io::Write for Written {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// What `run` logs.
fn logged_by(run: impl FnOnce()) -> Vec<u8> {
    let written = Written::default();
    let writer = written.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::DEBUG)
        .with_ansi(false)
        .with_writer(move || writer.clone())
        .finish();
    tracing::subscriber::with_default(subscriber, run);
    let written = written.0.lock().unwrap();
    written.clone()
}

/// What a plugin logs is written up to 8 KiB, and only where it lies in the plugin's own
/// memory to the last byte.
#[test]
fn a_log_is_written_up_to_its_cap_and_from_the_plugin_s_memory_only() {
    let engine = build_engine().unwrap();
    let linker = build_linker(&engine).expect("linker");
    // One page, 65,536 bytes, every one of them a tilde.
    let wasm = wat::parse_str(
        r#"
        (module
          (import "odal" "log" (func $log (param i32 i32)))
          (memory (export "memory") 1)
          (func (export "say") (param i32 i32)
            (memory.fill (i32.const 0) (i32.const 126) (i32.const 65536))
            (call $log (local.get 0) (local.get 1))))"#,
    )
    .expect("parse WAT");
    let module = wasmtime::Module::new(&engine, &wasm).expect("compile");
    let logged = |at: i32, length: i32| {
        let written = logged_by(|| {
            let mut store = build_store(&engine, None, None).unwrap();
            linker
                .instantiate(&mut store, &module)
                .expect("instantiate")
                .get_typed_func::<(i32, i32), ()>(&mut store, "say")
                .expect("the export")
                .call(&mut store, (at, length))
                .expect("logging never traps");
        });
        written.iter().filter(|byte| **byte == b'~').count()
    };

    assert_eq!(logged(16, 19), 19);
    assert_eq!(logged(0, 8_192), 8_192, "the cap");
    assert_eq!(logged(0, 8_193), 8_192, "one more");
    assert_eq!(logged(65_532, 4), 4, "the last bytes");
    assert_eq!(logged(65_533, 4), 0, "one past them");
}

/// Every clock a plugin can ask gives the one pinned instant, and says that it only ticks
/// once a second.
#[test]
fn both_wasi_clocks_give_the_pinned_instant_and_how_coarse_it_is() {
    let engine = build_engine().unwrap();
    let mut store = build_store(&engine, None, None).unwrap();
    let wasm = wat::parse_str(
        r#"
        (module
          (import "wasi_snapshot_preview1" "clock_time_get"
            (func $time (param i32 i64 i32) (result i32)))
          (import "wasi_snapshot_preview1" "clock_res_get"
            (func $resolution (param i32 i32) (result i32)))
          (memory (export "memory") 1)
          (func (export "time") (param i32) (result i64)
            (drop (call $time (local.get 0) (i64.const 1) (i32.const 8)))
            (i64.load (i32.const 8)))
          (func (export "resolution") (param i32) (result i64)
            (drop (call $resolution (local.get 0) (i32.const 8)))
            (i64.load (i32.const 8))))"#,
    )
    .expect("parse WAT");
    let module = wasmtime::Module::new(&engine, &wasm).expect("compile");
    let instance = build_linker(&engine)
        .expect("linker")
        .instantiate(&mut store, &module)
        .expect("instantiate");
    let mut ask = |export: &str, clock: i32| {
        instance
            .get_typed_func::<i32, i64>(&mut store, export)
            .expect("the export")
            .call(&mut store, clock)
            .expect("a clock answers")
    };

    let (wall, monotonic) = (0, 1);
    assert_eq!(ask("time", monotonic), ask("time", wall));
    assert_eq!(ask("resolution", wall), 1_000_000_000);
    assert_eq!(ask("resolution", monotonic), 1_000_000_000);
}

/// Both clocks a plugin can reach return the same pinned instant.
///
/// `odal::now_ms` was always pinned; `wasi_snapshot_preview1::clock_time_get`
/// was host-real, and that is the one `SystemTime::now()` compiles to — so the
/// determinism the receipts rest on had a door in it that ordinary Rust walks
/// through. Two calls to the WASI clock, separated by a sleep, must agree.
#[test]
fn the_wasi_clock_is_pinned_like_odal_now_ms() {
    let engine = build_engine().unwrap();
    let mut store = build_store(&engine, None, None).unwrap();
    let linker = build_linker(&engine).expect("linker");

    // clock_time_get(id=0 /* realtime */, precision, result_ptr) -> errno
    let wat_src = r#"
        (module
          (import "wasi_snapshot_preview1" "clock_time_get"
            (func $now (param i32 i64 i32) (result i32)))
          (memory (export "memory") 1)
          (func (export "read_clock") (result i64)
            i32.const 0
            i64.const 1
            i32.const 8
            call $now
            drop
            i32.const 8
            i64.load)
        )
    "#;
    let wasm = wat::parse_str(wat_src).expect("parse WAT");
    let module = wasmtime::Module::new(&engine, &wasm).expect("compile");
    let instance = linker
        .instantiate(&mut store, &module)
        .expect("instantiate");
    let read = instance
        .get_typed_func::<(), i64>(&mut store, "read_clock")
        .expect("read_clock");

    let first = read.call(&mut store, ()).expect("first read");
    std::thread::sleep(std::time::Duration::from_millis(25));
    let second = read.call(&mut store, ()).expect("second read");

    assert_eq!(
        first, second,
        "the ambient WASI clock must be pinned for the life of the store — \
         a plugin calling SystemTime::now() twice must not observe time passing"
    );
    assert!(
        first > 0,
        "the pinned clock must still report a real instant"
    );
}

/// A fresh store is a fresh instant. Pinning within an invocation is the
/// property; freezing across the process would make every determination claim
/// it was made at boot.
#[test]
fn a_new_store_gets_a_new_instant() {
    let engine = build_engine().unwrap();
    let a = build_store(&engine, None, None).unwrap();
    std::thread::sleep(std::time::Duration::from_millis(5));
    let b = build_store(&engine, None, None).unwrap();
    assert!(
        b.data().now_ms_pinned >= a.data().now_ms_pinned,
        "a later store must not report an earlier instant"
    );
}

// ── hot-reload: atomic swap under load + last-good on rejection ────────────

/// Build a minimal product group plugin whose `describe()` advertises the given ABI
/// version and whose `calculate_metrics` returns a fixed `co2e_score` (so two
/// builds are behaviourally distinguishable). Input is ignored — the exports
/// return pointers into canned `data` segments, mirroring the loader-test
/// fixtures. An `abi_major` ahead of the host makes the load gate refuse it.
fn plugin_wasm(abi_major: u32, abi_minor: u32, co2e: f64) -> Vec<u8> {
    let describe = format!(
        r#"{{"abiVersion":{{"major":{abi_major},"minor":{abi_minor}}},"supportedSchemas":[],"capabilities":[]}}"#
    );
    let calc =
        format!(r#"{{"ok":{{"complianceStatus":"COMPLIANT","metrics":{{"co2e_score":{co2e}}}}}}}"#);
    let describe_off = 4096u32;
    let calc_off = 8192u32;
    let pack = |o: u32, l: u32| (((o as u64) << 32) | l as u64) as i64;
    let esc = |s: &str| s.replace('\\', "\\\\").replace('"', "\\\"");
    let wat = format!(
        r#"(module
  (memory (export "memory") 2)
  (data (i32.const {describe_off}) "{d}")
  (data (i32.const {calc_off}) "{c}")
  (func (export "alloc") (param i32) (result i32) i32.const 1024)
  (func (export "dealloc") (param i32) (param i32))
  (func (export "describe") (result i64) i64.const {dp})
  (func (export "calculate_metrics") (param i32) (param i32) (result i64) i64.const {cp})
)"#,
        d = esc(&describe),
        c = esc(&calc),
        dp = pack(describe_off, describe.len() as u32),
        cp = pack(calc_off, calc.len() as u32),
    );
    wat::parse_str(&wat).expect("hot-reload fixture WAT must parse")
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
    let v1_path = write_wasm(&dir, "product-group-battery.wasm", &plugin_wasm(1, 0, 1.5));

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
                    Some(p) => match p.invoke_calculate(&input) {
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
    let v2_path = write_wasm(
        &dir,
        "product-group-battery-v2.wasm",
        &plugin_wasm(1, 0, 2.5),
    );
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
        .invoke_calculate(&input)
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
/// replacement is ABI-incompatible; the same holds for any `from_file` failure
/// (bad signature, non-compiling module) — all reject before `reload_plugin`.
#[test]
fn rejected_reload_leaves_previous_plugin_serving() {
    let engine = build_engine().unwrap();
    let dir = tempfile::TempDir::new().unwrap();
    let v1_path = write_wasm(&dir, "product-group-battery.wasm", &plugin_wasm(1, 0, 1.5));

    let host = WasmPluginHost::new();
    host.register("battery".into(), load_dev(&engine, &v1_path));

    // A replacement declaring a future major ABI: the load gate refuses it.
    let bad_path = write_wasm(
        &dir,
        "product-group-battery-bad.wasm",
        &plugin_wasm(2, 0, 9.9),
    );
    unsafe { std::env::set_var("ALLOW_UNSIGNED_PLUGINS", "true") };
    let rejected = LoadedPlugin::from_file(&engine, &bad_path, "battery", None);
    assert!(
        rejected.is_err(),
        "ABI-incompatible artifact must be refused before any swap"
    );

    // v1 is still bound and serving its original result.
    let score = host
        .get_plugin("battery")
        .unwrap()
        .invoke_calculate(&serde_json::json!({}))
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

    let wasm = plugin_wasm(1, 0, 1.5);
    let sig = sign_wasm(&signer, &wasm);
    let report = host
        .install("battery", wasm, sig, false)
        .expect("a correctly signed plugin must install");
    assert_eq!(report.product_group, "battery");
    assert_eq!(report.abi_version, "1.0");

    // Serving.
    let score = host
        .get_plugin("battery")
        .unwrap()
        .invoke_calculate(&serde_json::json!({}))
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

/// A host serving `product_groups` with one plugin, whose two calls run the bodies given.
/// `answer` lies at byte 8,192 of its 5 MiB of memory; [`answered`] returns it.
fn host_running(
    product_groups: &[&str],
    answer: &str,
    calculate: &str,
    generate: &str,
) -> WasmPluginHost {
    let engine = build_engine().unwrap();
    let dir = tempfile::TempDir::new().unwrap();
    let wasm = wat::parse_str(format!(
        r#"(module
  (memory (export "memory") 80)
  (data (i32.const 8192) "{}")
  (func (export "alloc") (param i32) (result i32) i32.const 1024)
  (func (export "dealloc") (param i32) (param i32))
  (func (export "calculate_metrics") (param i32) (param i32) (result i64) {calculate})
  (func (export "generate_passport") (param i32) (param i32) (result i64) {generate})
)"#,
        answer.replace('"', "\\\"")
    ))
    .expect("parse WAT");
    let path = write_wasm(&dir, "plugin.wasm", &wasm);
    let host = WasmPluginHost::new();
    for product_group in product_groups {
        host.register((*product_group).to_owned(), load_dev(&engine, &path));
    }
    host
}

/// The body that returns the first `length` bytes from 8,192 on.
fn answered(length: usize) -> String {
    format!("i64.const {}", (8_192_u64 << 32) | length as u64)
}

/// Data of a group no schema here models: the plugins of these tests do not read it.
fn any_data() -> ProductGroupData {
    serde_json::from_value(serde_json::json!({ "productGroup": "unmodelled" }))
        .expect("an unmodelled product group")
}

/// Whether a passport is owed for a product group today is the law's answer, which core
/// holds. A battery's is in force and a textile's is not.
#[test]
fn a_plugin_states_compliance_only_for_a_group_whose_act_is_in_force() {
    let calculated = r#"{"ok":{"complianceStatus":"COMPLIANT","metrics":{"co2e_score":1.5}}}"#;
    let host = host_running(
        &["battery", "textile"],
        calculated,
        &answered(calculated.len()),
        "unreachable",
    );
    for (product_group, status) in [
        ("battery", ComplianceStatus::Compliant),
        ("textile", ComplianceStatus::NotAssessed),
    ] {
        let result = ComplianceRegistry::compute(&host, product_group, &any_data(), None)
            .expect(product_group);
        assert_eq!(result.compliance_status, status, "{product_group}");
        assert_eq!(result.co2e_score, Some(1.5), "{product_group}");
    }

    let generated = r#"{"ok":{"name":"a","complianceStatus":"COMPLIANT","complianceResult":{}}}"#;
    let host = host_running(
        &["battery", "textile"],
        generated,
        "unreachable",
        &answered(generated.len()),
    );
    for (product_group, kept) in [
        (ProductGroup::Battery, true),
        (ProductGroup::Textile, false),
    ] {
        let payload = host
            .generate_passport_payload(&product_group, &any_data())
            .expect("an object");
        assert_eq!(payload["name"], "a", "{product_group:?}");
        for claim in ["complianceStatus", "complianceResult"] {
            assert_eq!(payload.get(claim).is_some(), kept, "{product_group:?}");
        }
    }
}

#[test]
fn a_generated_passport_that_is_not_an_object_is_refused() {
    for (answer, named) in [
        (r#"{"ok":[1]}"#, "array"),
        (r#"{"ok":"a"}"#, "string"),
        (r#"{"ok":null}"#, "null"),
    ] {
        let host = host_running(&["battery"], answer, "unreachable", &answered(answer.len()));
        let error = host
            .generate_passport_payload(&ProductGroup::Battery, &any_data())
            .expect_err(named);
        assert!(error.message.ends_with(named), "{}", error.message);
    }
}

/// An answer of 4 MiB is read. One byte more is refused before the host makes room for it.
#[test]
fn an_answer_may_be_four_mebibytes_long_and_no_longer() {
    const LIMIT: usize = 4 * 1024 * 1024;
    let answer = r#"{"ok":{"complianceStatus":"COMPLIANT","metrics":{"co2e_score":1.5}}}"#;
    let compute = |length: usize| {
        // The rest of it is spaces, which JSON allows after a value.
        let spaces = format!(
            "(memory.fill (i32.const {}) (i32.const 32) (i32.const {}))",
            8_192 + answer.len(),
            length - answer.len()
        );
        let calculate = format!("{spaces} {}", answered(length));
        let host = host_running(&["battery"], answer, &calculate, "unreachable");
        ComplianceRegistry::compute(&host, "battery", &any_data(), None)
    };
    assert_eq!(compute(LIMIT).expect("4 MiB").co2e_score, Some(1.5));
    let error = compute(LIMIT + 1).expect_err("one byte more");
    assert!(error.message.contains("too large"), "{}", error.message);
}

/// The node counts plugins that ran out of fuel by this prefix, so it has to mean that and
/// nothing else.
#[test]
fn only_a_plugin_that_ran_out_of_fuel_is_said_to_have() {
    for (calculate, out_of_fuel) in [
        ("(loop $again (br $again)) i64.const 0", true),
        ("unreachable", false),
    ] {
        let host = host_running(&["battery"], "", calculate, "unreachable");
        let error = ComplianceRegistry::compute(&host, "battery", &any_data(), None)
            .expect_err("neither answers");
        assert_eq!(
            error.message.starts_with("fuel exhausted"),
            out_of_fuel,
            "{}",
            error.message
        );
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
    let wasm = plugin_wasm(1, 0, 1.5);
    let sig = sign_wasm(&signer, &wasm);
    host.install("group-2", wasm, sig, false)
        .expect("a key of letters, a hyphen and a digit");
    assert!(dir.path().join("product-group-group-2.wasm").exists());
}

/// An old file that will not go away is not a reason to refuse the new plugin, and the log
/// names it: the next start finds two files for one product group.
#[test]
fn an_install_stands_when_the_old_file_cannot_be_removed() {
    let dir = tempfile::TempDir::new().unwrap();
    let signer = ed25519_dalek::SigningKey::from_bytes(&[7u8; 32]);
    let host = WasmPluginHost::with_runtime(
        build_engine().unwrap(),
        Some(signer.verifying_key()),
        dir.path().to_path_buf(),
    );
    // A directory where the file of the other format would be.
    let stale = dir.path().join("product-group-battery.cwasm");
    std::fs::create_dir(&stale).unwrap();

    let wasm = plugin_wasm(1, 0, 1.5);
    let sig = sign_wasm(&signer, &wasm);
    let log = logged_by(|| {
        host.install("battery", wasm, sig, false)
            .expect("the new plugin is installed");
    });
    assert!(host.get_plugin("battery").is_some());
    assert!(stale.exists());
    let log = String::from_utf8(log).expect("text");
    assert!(
        log.contains("could not remove a file left by a plugin install"),
        "{log}"
    );
    assert!(log.contains("product-group-battery.cwasm error="), "{log}");
}

/// Green test #5: a node restart converges to the installed set.
#[test]
fn install_then_restart_converges_to_installed_set() {
    let engine = build_engine().unwrap();
    let dir = tempfile::TempDir::new().unwrap();
    let signer = ed25519_dalek::SigningKey::from_bytes(&[3u8; 32]);
    let pubkey = signer.verifying_key();

    let host = WasmPluginHost::with_runtime(engine.clone(), Some(pubkey), dir.path().to_path_buf());
    let wasm = plugin_wasm(1, 0, 2.5);
    let sig = sign_wasm(&signer, &wasm);
    host.install("battery", wasm, sig, false).expect("install");

    // Fresh host, same dir + pinned key → must serve the installed plugin.
    let rebooted = reboot(&engine, dir.path(), &pubkey);
    let score = rebooted
        .get_plugin("battery")
        .unwrap()
        .invoke_calculate(&serde_json::json!({}))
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
    let v1 = plugin_wasm(1, 0, 1.5);
    let v1_sig = sign_wasm(&signer, &v1);
    host.install("battery", v1, v1_sig, false)
        .expect("v1 install");

    // v2 signed by the wrong key → rejected before any swap or overwrite.
    let wrong = ed25519_dalek::SigningKey::from_bytes(&[9u8; 32]);
    let v2 = plugin_wasm(1, 0, 2.5);
    let bad_sig = sign_wasm(&wrong, &v2);
    let err = host.install("battery", v2, bad_sig, false).unwrap_err();
    assert!(matches!(err, PluginInstallError::Rejected(_)), "got: {err}");

    // v1 still serving.
    let score = host
        .get_plugin("battery")
        .unwrap()
        .invoke_calculate(&serde_json::json!({}))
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
        .invoke_calculate(&serde_json::json!({}))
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
    let wasm = plugin_wasm(1, 0, 1.5);
    let PluginInstallError::Rejected(message) = host
        .install("battery", wasm.clone(), sign_wasm(&wrong, &wasm), false)
        .unwrap_err()
    else {
        panic!("a wrongly signed install is rejected");
    };
    assert!(
        !message.contains(&dir_path),
        "the signature refusal names a path on the node: {message}"
    );

    // Signed correctly, but not a module: refused when it is compiled.
    let junk = b"not a wasm module".to_vec();
    let PluginInstallError::Rejected(message) = host
        .install("battery", junk.clone(), sign_wasm(&signer, &junk), false)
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
        .install("battery", vec![0u8; 8], vec![0u8; 64], false)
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

    let wasm = plugin_wasm(1, 0, 1.5);
    let sig = sign_wasm(&signer, &wasm);
    for bad in [
        "../../evil",
        "a/b",
        "a\\b",
        "Battery",
        "product_group.evil",
        "",
    ] {
        let err = host
            .install(bad, wasm.clone(), sig.clone(), false)
            .unwrap_err();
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

// ── AOT: signed precompiled `.cwasm` install ──────────────────────────────

/// Precompile a `.wasm` into this engine's AOT (`.cwasm`) bytes.
fn precompile(engine: &wasmtime::Engine, wasm: &[u8]) -> Vec<u8> {
    engine
        .precompile_module(wasm)
        .expect("engine must precompile the fixture")
}

#[test]
fn install_precompiled_cwasm_serves_and_persists() {
    let engine = build_engine().unwrap();
    let dir = tempfile::TempDir::new().unwrap();
    let signer = ed25519_dalek::SigningKey::from_bytes(&[11u8; 32]);
    let host = WasmPluginHost::with_runtime(
        engine.clone(),
        Some(signer.verifying_key()),
        dir.path().to_path_buf(),
    );

    let cwasm = precompile(&engine, &plugin_wasm(1, 0, 3.5));
    let sig = sign_wasm(&signer, &cwasm);
    let report = host
        .install("battery", cwasm, sig, true)
        .expect("a signed, engine-compatible .cwasm must install");
    assert_eq!(report.product_group, "battery");

    let score = host
        .get_plugin("battery")
        .unwrap()
        .invoke_calculate(&serde_json::json!({}))
        .unwrap()
        .co2e_score
        .unwrap();
    assert!((score - 3.5).abs() < 1e-9);

    // Persisted as `.cwasm` (not `.wasm`).
    assert!(dir.path().join("product-group-battery.cwasm").exists());
    assert!(dir.path().join("product-group-battery.cwasm.sig").exists());
    assert!(!dir.path().join("product-group-battery.wasm").exists());
}

/// Restart convergence holds for AOT too: a fresh host deserializes the
/// persisted `.cwasm` and serves it.
#[test]
fn install_precompiled_then_restart_converges() {
    let engine = build_engine().unwrap();
    let dir = tempfile::TempDir::new().unwrap();
    let signer = ed25519_dalek::SigningKey::from_bytes(&[13u8; 32]);
    let pubkey = signer.verifying_key();
    let host = WasmPluginHost::with_runtime(engine.clone(), Some(pubkey), dir.path().to_path_buf());

    let cwasm = precompile(&engine, &plugin_wasm(1, 0, 4.5));
    let sig = sign_wasm(&signer, &cwasm);
    host.install("battery", cwasm, sig, true).expect("install");

    let rebooted = reboot(&engine, dir.path(), &pubkey);
    let score = rebooted
        .get_plugin("battery")
        .unwrap()
        .invoke_calculate(&serde_json::json!({}))
        .unwrap()
        .co2e_score
        .unwrap();
    assert!(
        (score - 4.5).abs() < 1e-9,
        "restart must re-load the .cwasm"
    );
}

/// Green test #4: an artifact that is not a valid precompiled module for this
/// engine is refused (deserialize's embedded engine/target compatibility check),
/// even when its signature is valid — it never loads. Feeding plain `.wasm`
/// bytes down the precompiled path stands in for a foreign-engine/version
/// `.cwasm`: both fail the same header check.
#[test]
fn install_rejects_incompatible_precompiled_artifact() {
    let engine = build_engine().unwrap();
    let dir = tempfile::TempDir::new().unwrap();
    let signer = ed25519_dalek::SigningKey::from_bytes(&[17u8; 32]);
    let host = WasmPluginHost::with_runtime(
        engine,
        Some(signer.verifying_key()),
        dir.path().to_path_buf(),
    );

    // Correctly signed, but the bytes are a plain module, not a precompiled
    // artifact for this engine — so `precompiled = true` must be rejected.
    let not_cwasm = plugin_wasm(1, 0, 1.5);
    let sig = sign_wasm(&signer, &not_cwasm);
    let err = host.install("battery", not_cwasm, sig, true).unwrap_err();
    assert!(matches!(err, PluginInstallError::Rejected(_)), "got: {err}");

    // Nothing was installed or persisted.
    assert!(host.get_plugin("battery").is_none());
    assert!(!dir.path().join("product-group-battery.cwasm").exists());
}

// ── schema_supported ─────────────────────────────────────────────────────────
//
// 🚨 The check that existed and never ran. Every plugin declares a supported
// schema range; the only caller of `check_compatibility` was the load-time ABI
// gate, which passes `None` for the version and so skips the comparison
// entirely. All ten shipped plugins had drifted below the version their product
// group serves, and nothing said so.

fn caps(min: &str, max: &str) -> dpp_plugin_traits::PluginCapabilities {
    dpp_plugin_traits::PluginCapabilities {
        abi_version: dpp_plugin_traits::AbiVersion::current(),
        min_host_version: None,
        supported_schemas: vec![dpp_plugin_traits::SchemaVersionRange {
            min_version: min.to_owned(),
            max_version: max.to_owned(),
        }],
        capabilities: vec![],
        max_fuel: None,
        max_memory_bytes: None,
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
    let err = crate::host::schema_supported(&caps("1.0.0", "1.0.0"), "battery")
        .expect_err("a plugin capped below the shipping schema must be refused");
    assert_eq!(err.kind, dpp_domain::ComplianceErrorKind::InvalidInput);
}

#[test]
fn a_plugin_covering_the_shipping_version_is_dispatched() {
    let now = current("battery");
    assert!(crate::host::schema_supported(&caps("1.0.0", &now), "battery").is_ok());
}

/// An unknown key is the untyped forward-compatibility path, not an attack.
///
/// The dispatch key came from the data. Inventing a refusal for a product group
/// the catalog has not heard of would break the case `ProductGroupData::Other`
/// exists to serve rather than protect anything.
#[test]
fn a_product_group_the_catalog_does_not_know_is_not_second_guessed() {
    assert!(crate::host::schema_supported(&caps("1.0.0", "1.0.0"), "photovoltaic").is_ok());
}

/// 🚨 "Declared nothing" is not "supports nothing".
///
/// The loader sets an empty `supported_schemas` when a plugin has no
/// `describe()` export, and lets it through deliberately so unversioned dev and
/// test fixtures still run. Refusing it here would not catch the defect this
/// gate exists for — a plugin that declares a range and drifts below it — it
/// would silently break every plugin built before ranges existed. The trust
/// boundary for an unknown plugin is the publisher signature checked at load.
#[test]
fn a_plugin_declaring_no_range_is_dispatched_rather_than_refused() {
    let mut c = caps("1.0.0", "1.0.0");
    c.supported_schemas.clear();
    assert!(crate::host::schema_supported(&c, "battery").is_ok());
}
