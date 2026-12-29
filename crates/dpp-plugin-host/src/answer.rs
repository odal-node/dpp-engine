//! What a plugin answered, turned into the contract's own types and checked.

use std::collections::BTreeMap;

use dpp_plugin_traits::{
    PluginComplianceStatus, PluginContext, PluginDescriptor, PluginError, PluginFieldError,
    PluginFinding, PluginResult, SchemaVersionRange,
};

use crate::runtime::bindings::exports::odal::plugin::product_group as wire;

pub(crate) fn context(context: &PluginContext) -> wire::Context {
    wire::Context {
        law_in_force_on: context.law_in_force_on.clone(),
        schema_version: context.schema_version.clone(),
    }
}

pub(crate) fn descriptor(stated: wire::Descriptor) -> PluginDescriptor {
    PluginDescriptor {
        product_group: stated.product_group,
        name: stated.name,
        version: stated.version,
        description: stated.description,
        license: stated.license,
        author: stated.author,
        homepage: stated.homepage,
        schemas: stated
            .schemas
            .into_iter()
            .map(|range| SchemaVersionRange {
                min_version: range.min_version,
                max_version: range.max_version,
            })
            .collect(),
    }
}

/// The assessment, or why this host does not take it.
///
/// The SDK sends nothing that is refused here. The host asks all the same, because it also
/// runs plugins that were not built with it.
///
/// # Errors
///
/// When a metric is repeated or not a finite number, or when the status and the
/// violations disagree. A `NonCompliant` that names nothing would pass the publish gate,
/// which reads the violations.
pub(crate) fn result(assessment: wire::Assessment) -> anyhow::Result<PluginResult> {
    use wire::ComplianceStatus as Status;

    let mut metrics = BTreeMap::new();
    for metric in assessment.metrics {
        // Asked of the list: a map would already have dropped one of the two values.
        anyhow::ensure!(
            metrics.insert(metric.name, metric.value).is_none(),
            "plugin answer refused: it states a metric more than once"
        );
    }
    let findings = |stated: Vec<wire::Finding>| -> Vec<PluginFinding> {
        stated
            .into_iter()
            .map(|f| PluginFinding::new(f.code, f.field, f.message))
            .collect()
    };
    let result = PluginResult {
        compliance_status: match assessment.status {
            Status::Compliant => PluginComplianceStatus::Compliant,
            Status::NonCompliant => PluginComplianceStatus::NonCompliant,
            Status::NotAssessed => PluginComplianceStatus::NotAssessed,
            Status::PassthroughNoValidation => PluginComplianceStatus::PassthroughNoValidation,
            Status::NotImplemented => PluginComplianceStatus::NotImplemented,
        },
        metrics,
        violations: findings(assessment.violations),
        warnings: findings(assessment.warnings),
        // Nothing on this node reads it.
        extra: None,
    };
    anyhow::ensure!(
        result.non_finite_metric().is_none(),
        "plugin answer refused: it states a metric that is not a finite number"
    );
    anyhow::ensure!(
        result.status_matches_violations(),
        "plugin answer refused: its status is {:?} and it names {} violations",
        result.compliance_status,
        result.violations.len()
    );
    Ok(result)
}

pub(crate) fn error(stated: wire::PluginError) -> PluginError {
    match stated {
        wire::PluginError::InvalidInput(why) => PluginError::InvalidInput(why),
        wire::PluginError::ValidationErrors(fields) => PluginError::ValidationErrors(
            fields
                .into_iter()
                .map(|f| PluginFieldError {
                    field: f.field,
                    code: f.code,
                    message: f.message,
                })
                .collect(),
        ),
        wire::PluginError::Calculation(why) => PluginError::Calculation(why),
        wire::PluginError::UnsupportedSchemaVersion(why) => {
            PluginError::UnsupportedSchemaVersion(why)
        }
        wire::PluginError::Internal(why) => PluginError::Internal(why),
    }
}
