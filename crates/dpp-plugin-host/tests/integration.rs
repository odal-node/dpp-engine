//! Integration tests for `dpp-plugin-host`.
//!
//! Run with:
//! ```sh
//! cargo test -p dpp-plugin-host --features integration-tests -- --nocapture
//! ```
//!
//! These tests write minimal components at test time (`support`) to exercise the full
//! load → sandbox → invoke pipeline without needing pre-built `.wasm` product group
//! plugin binaries.

#![cfg(feature = "integration-tests")]

mod support;

use std::io::Write as IoWrite;

use dpp_domain::{
    ports::compliance::ComplianceRegistry,
    product_group::{ProductGroup, ProductGroupData},
};
use dpp_plugin_host::{
    WasmPluginHost,
    loader::{LoadedPlugin, discover_plugins},
    runtime::build_engine,
};
use dpp_plugin_traits::PluginContext;
use support::{Does, Fake, PASSTHROUGH};

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn passthrough() -> Fake<'static> {
    Fake::that(Does::Assess(PASSTHROUGH, vec![], 0))
}

fn component_file(plugin: &Fake) -> tempfile::NamedTempFile {
    let wasm_bytes = plugin.component();
    let mut f = tempfile::Builder::new()
        .suffix(".wasm")
        .tempfile()
        .expect("tempfile create failed");
    f.write_all(&wasm_bytes).expect("write wasm bytes failed");
    f.flush().expect("flush failed");
    f
}

/// Load a plugin the same way [`LoadedPlugin::from_file`] with `trusted_key:
/// None` used to, before unsigned loading required an explicit opt-in. These
/// tests load throwaway fixtures, not real product group plugins, so unsigned
/// loading is the correct mode here — opt in for the duration of the call.
///
/// SAFETY: mutates a process-global env var; sound because nextest runs each
/// `#[test]` in its own process (unlike `cargo test`, which would race this
/// across threads in the same binary).
fn load_unsigned_test_plugin(
    engine: &wasmtime::Engine,
    path: &std::path::Path,
    product_group_key: &str,
) -> anyhow::Result<LoadedPlugin> {
    unsafe { std::env::set_var("ALLOW_UNSIGNED_PLUGINS", "true") };
    LoadedPlugin::from_file(engine, path, product_group_key, None)
}

fn battery_product_group_data() -> ProductGroupData {
    // Minimal battery input — the passthrough plugin ignores it but the host
    // still serialises it and writes it to Wasm memory, exercising that path.
    use dpp_domain::{
        identifier::gtin::Gtin,
        product_group::{BatteryChemistry, BatteryData, BatteryType},
    };
    ProductGroupData::Battery(Box::new(BatteryData {
        product_identifier: dpp_domain::ProductIdentifier::gs1(
            Gtin::parse("09506000134352").unwrap(),
        ),
        battery_chemistry: BatteryChemistry::Lfp,
        nominal_voltage_v: 400.0,
        nominal_capacity_ah: 100.0,
        expected_lifetime_cycles: Some(3000),
        co2e_per_unit_kg: Some(150.0),
        recycled_content_cobalt_pct: None,
        recycled_content_lithium_pct: None,
        recycled_content_nickel_pct: None,
        state_of_health_pct: None,
        rated_capacity_kwh: Some(40.0),
        carbon_footprint_class: None,
        due_diligence_url: None,
        cathode_material: None,
        anode_material: None,
        electrolyte_material: None,
        critical_raw_materials: None,
        disassembly_instructions_url: None,
        soh_methodology: None,
        operating_temp_min_c: None,
        operating_temp_max_c: None,
        rated_energy_wh: None,
        recycled_content_lead_pct: None,
        battery_weight_kg: None,
        battery_type: BatteryType::Industrial,
        round_trip_efficiency_pct: None,
        internal_resistance_mohm: None,
        manufacturing_date: None,
        manufacturing_place: None,
        battery_model_id: None,
        battery_passport_number: None,
        placed_on_market_date: None,
        carbon_footprint_class_ruleset_id: None,
        carbon_footprint_class_ruleset_version: None,
        recycled_content_reporting_year: None,
        state_of_health: None,
        expected_lifetime: None,
        // Annex VI Part A / Annex XIII points 1-3, added in dpp-core 0.17.0.
        battery_status: None,
        capacity_threshold_for_exhaustion_pct: None,
        commercial_warranty_period_months: None,
        component_part_numbers: None,
        cycle_life_test_c_rate: None,
        dynamic_performance: None,
        eu_declaration_of_conformity: None,
        expected_lifetime_reference_test: None,
        hazard_symbol: None,
        hazardous_substances: None,
        initial_round_trip_efficiency_pct: None,
        internal_cell_resistance_mohm: None,
        internal_pack_resistance_mohm: None,
        marking_information: None,
        maximum_voltage_v: None,
        minimal_voltage_v: None,
        not_in_use_temperature_range: None,
        not_in_use_temperature_reference_test: None,
        original_power_capability_w: None,
        power_limit_max_w: None,
        power_limit_min_w: None,
        power_temperature_range: None,
        renewable_content_pct: None,
        round_trip_efficiency_at_half_cycle_life_pct: None,
        safety_measures: None,
        spare_parts_contacts: None,
        test_report_results: None,
        usable_extinguishing_agent: None,
        usage_history: None,
        voltage_temperature_range: None,
        waste_battery_information: None,
        // The Art. 47 declaration, added in dpp-core 0.23.0.
        due_diligence_operator_scope: None,
        eu_declaration_of_conformity_document: None,
        dismantling_information_document: None,
        spare_parts_document: None,
        safety_measures_document: None,
        test_report_document: None,
        waste_battery_management: None,
        chemical_symbols: None,
        detailed_composition: None,
        extinguishing_agent: None,
        cycle_life_reference_test: None,
        not_in_use_temperature_range_test: None,
        cycle_life_discharge_c_rate: None,
        battery_product_number: None,
        battery_other_identification_element: None,
        certified_usable_energy_kwh: None,
        power_to_energy_ratio_w_per_wh: None,
        initial_self_discharge_rate: None,
        due_diligence_assurances: None,
        carbon_footprint_declaration: None,
        minimal_voltage_temperature_range: None,
        nominal_voltage_temperature_range: None,
        maximum_voltage_temperature_range: None,
        separate_collection_symbol_applied: None,
    }))
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[test]
fn passthrough_when_no_plugin_registered_for_product_group() {
    let host = WasmPluginHost::new();
    let result = ComplianceRegistry::compute(
        &host,
        ProductGroup::Battery.catalog_key(),
        &battery_product_group_data(),
        None,
    );
    let r = result.expect("passthrough must not error");
    assert!(
        matches!(
            r.compliance_status,
            dpp_domain::compliance::ComplianceStatus::PassthroughNoValidation
        ),
        "empty host must return PassthroughNoValidation"
    );

    // The declared CO2e is lifted, and that is the passthrough working rather
    // than a determination being made. This used to assert `is_none()`, which
    // was true of the bare passthrough the host returned inline — before it
    // dispatched through `PassthroughRegistry` at all. Now that it does, battery
    // routes to `PassthroughBatteryStrategy`, whose whole job is to carry
    // manufacturer-supplied values verbatim into the product group-agnostic fields.
    //
    // The invariant that must not move is the status above: no determination is
    // made for any product group. A lifted metric claims nothing about itself — the
    // field is documented as "calculated **or** manufacturer-supplied" — so
    // asserting its absence pinned the stub, not the contract.
    assert_eq!(
        r.co2e_score,
        Some(150.0),
        "the strategy must carry the declared figure through unchanged"
    );
    assert!(
        r.repairability_index.is_none(),
        "nothing declared a repairability figure, so none may appear"
    );
    assert!(
        r.receipt.is_none() && r.ruleset_version.is_none(),
        "no calculation ran, so there is no receipt to show for one"
    );
}

#[test]
fn load_plugin_and_invoke_calculate() {
    let engine = build_engine().expect("build engine failed");
    let tmp = component_file(&passthrough());

    let plugin = load_unsigned_test_plugin(&engine, tmp.path(), "battery")
        .expect("LoadedPlugin::from_file failed");

    let input = serde_json::json!({"chemistry": "LFP", "capacityKwh": 10.0});
    let result = plugin
        .invoke_calculate(&input, &PluginContext::default())
        .expect("invoke_calculate failed");

    assert!(
        matches!(
            result.compliance_status,
            dpp_domain::compliance::ComplianceStatus::PassthroughNoValidation
        ),
        "passthrough plugin must return PassthroughNoValidation; got {:?}",
        result.compliance_status
    );
}

#[test]
fn register_plugin_and_compute_via_host() {
    let engine = build_engine().expect("build engine");
    let tmp = component_file(&passthrough());

    let plugin = load_unsigned_test_plugin(&engine, tmp.path(), "battery")
        .expect("LoadedPlugin::from_file failed");

    let host = WasmPluginHost::new();
    host.register("battery".into(), plugin);

    assert!(
        host.has_any_plugin(),
        "host should report a registered plugin"
    );

    let result = ComplianceRegistry::compute(
        &host,
        ProductGroup::Battery.catalog_key(),
        &battery_product_group_data(),
        None,
    )
    .expect("compute failed");
    assert!(
        matches!(
            result.compliance_status,
            dpp_domain::compliance::ComplianceStatus::PassthroughNoValidation
        ),
        "registered passthrough plugin must return PassthroughNoValidation"
    );
}

#[test]
fn fuel_exhaustion_returns_error_not_panic() {
    let engine = build_engine().expect("build engine");
    let tmp = component_file(&Fake::that(Does::Loop));

    let plugin = load_unsigned_test_plugin(&engine, tmp.path(), "battery")
        .expect("LoadedPlugin::from_file failed");

    let input = serde_json::json!({});
    let result = plugin.invoke_calculate(&input, &PluginContext::default());

    assert!(
        result.is_err(),
        "infinite-loop plugin must return Err (fuel exhaustion), not hang or panic"
    );
    let err_msg = result.unwrap_err().to_string().to_lowercase();
    assert!(
        err_msg.starts_with("fuel exhausted"),
        "error must name the limit, got: {err_msg}"
    );
}

/// Regression (W-9): the `ResourceLimiter` in `build_store` must enforce the
/// 64 MiB memory cap. `Does::GrowMemory` requests 100 MiB; the limiter
/// denies it (`memory.grow` → -1, no host OOM) and sets `memory_capped`, which
/// `invoke_calculate` surfaces as a fail-closed error whose message contains
/// "memory cap" (runtime.rs / loader.rs contract; the host emits
/// PLUGIN_MEM_CAPPED off it). If the limiter were absent, the plugin would trap
/// via `unreachable` instead. Either way the invocation must NOT return `Ok`.
#[test]
fn memory_cap_rejects_over_budget_allocation() {
    let engine = build_engine().expect("build engine");
    let tmp = component_file(&Fake::that(Does::GrowMemory));

    let plugin = load_unsigned_test_plugin(&engine, tmp.path(), "battery")
        .expect("LoadedPlugin::from_file failed");

    let input = serde_json::json!({});
    let result = plugin.invoke_calculate(&input, &PluginContext::default());

    let err = result
        .expect_err("over-budget growth must fail closed, not return Ok")
        .to_string()
        .to_lowercase();
    assert!(
        err.contains("memory cap"),
        "error must indicate the memory cap was hit, got: {err}"
    );
}

#[test]
fn discover_plugins_finds_wasm_files_in_dir() {
    let dir = tempfile::tempdir().expect("tempdir failed");

    // Create two fake .wasm files and one non-.wasm file.
    let wasm_bytes = passthrough().component();
    std::fs::write(dir.path().join("product-group-battery.wasm"), &wasm_bytes).unwrap();
    std::fs::write(dir.path().join("product-group-textile.wasm"), &wasm_bytes).unwrap();
    std::fs::write(dir.path().join("readme.txt"), b"ignored").unwrap();

    let found = discover_plugins(dir.path()).expect("discover_plugins failed");

    assert_eq!(found.len(), 2, "should find exactly 2 .wasm files");

    let keys: Vec<&str> = found.iter().map(|(k, _)| k.as_str()).collect();
    assert!(
        keys.contains(&"battery"),
        "should strip 'product-group-' prefix → 'battery'"
    );
    assert!(
        keys.contains(&"textile"),
        "should strip 'product-group-' prefix → 'textile'"
    );
}

#[test]
fn discover_plugins_empty_dir_returns_empty_vec() {
    let dir = tempfile::tempdir().expect("tempdir failed");
    let found = discover_plugins(dir.path()).expect("discover_plugins failed");
    assert!(found.is_empty());
}

#[test]
fn discover_plugins_nonexistent_dir_returns_empty_vec() {
    let path = std::path::Path::new("/nonexistent/plugins/dir");
    let found = discover_plugins(path).expect("should return Ok([]) for missing dir");
    assert!(found.is_empty());
}
