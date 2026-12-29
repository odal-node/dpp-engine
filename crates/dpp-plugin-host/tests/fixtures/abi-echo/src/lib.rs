//! Minimal `export_plugin!` fixture for the host's `wasm-fixture-tests` suite.
//!
//! The plugin surfaces the `co2e` field as the CO2e metric and warns with the date it was
//! given. Its only job is to make a component built with the SDK observable end to end in
//! this host, which the hand-written plugins of `tests/support` cannot.

use dpp_plugin_sdk::export_plugin;
use dpp_plugin_sdk::traits::{
    DppProductGroupPlugin, METRIC_CO2E_SCORE, PluginComplianceStatus, PluginContext, PluginError,
    PluginFinding, PluginIdentity, PluginInput, PluginResult, SchemaVersionRange,
};
use serde_json::Value;

#[derive(Default)]
struct EchoPlugin;

impl DppProductGroupPlugin for EchoPlugin {
    fn plugin_identity(&self) -> PluginIdentity {
        PluginIdentity {
            product_group: "abi-echo",
            name: "ABI Echo Fixture",
            version: env!("CARGO_PKG_VERSION"),
            description: "Echoes its input; exercises the export_plugin! contract",
            license: env!("CARGO_PKG_LICENSE"),
            author: "The host's tests",
            homepage: None,
        }
    }

    fn schema_version_range(&self) -> SchemaVersionRange {
        SchemaVersionRange {
            min_version: "1.0.0".into(),
            max_version: "1.0.0".into(),
        }
    }

    fn validate_input(
        &self,
        input: &PluginInput,
        _context: &PluginContext,
    ) -> Result<(), PluginError> {
        if input.get("co2e").and_then(Value::as_f64).is_some() {
            Ok(())
        } else {
            Err(PluginError::InvalidInput(
                "fixture requires a numeric `co2e` field".into(),
            ))
        }
    }

    fn calculate_metrics(
        &self,
        input: &PluginInput,
        context: &PluginContext,
    ) -> Result<PluginResult, PluginError> {
        let co2e = input.get("co2e").and_then(Value::as_f64);
        let day = context.law_in_force_on.clone().unwrap_or_default();
        Ok(PluginResult::new(PluginComplianceStatus::NotAssessed)
            .maybe_metric(METRIC_CO2E_SCORE, co2e)
            .with_warning(PluginFinding::new("echo.day", "", day)))
    }
}

export_plugin!(EchoPlugin);
