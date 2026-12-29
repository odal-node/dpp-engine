//! Draft an Art. 24 disclosure from the records and documents the node holds.

use std::{
    collections::{BTreeMap, btree_map::Entry},
    sync::OnceLock,
};

use axum::{
    extract::State,
    response::{IntoResponse as _, Response},
};
use dpp_domain::{
    FieldError, LintFinding,
    schemas::VersionedSchemaRegistry,
    unsold_goods::{
        CitedDocument, CnCategory, DeliveryComparison, DiscardRecord, DiscardedProductLine,
        DisclosingEntity, EvidenceKind, EvidenceRequirement, ExcludedRecord, ExclusionReason,
        FigureComparison, FinancialYear, LineDescriptions, UnsoldGoodsReport, aggregate,
        compare_deliveries, derogations_missing_documents,
        schemas::{DISCLOSURE_SCHEMA_KEY, document_schemas},
    },
};
use serde::{Deserialize, Deserializer, Serialize, de::DeserializeOwned};
use serde_json::Value;
use uuid::Uuid;

use dpp_common::extract::Json;

use crate::{
    handlers::error::{internal_error, validation_error},
    middleware::scope::RequireAdmin,
    state::AppState,
};

/// The first member of `sent` that `read` has no place for, at any depth.
fn unknown_member<'a>(sent: &'a Value, read: &Value) -> Option<&'a str> {
    sent.as_object()?.iter().find_map(|(name, value)| {
        read.get(name)
            .map_or(Some(name.as_str()), |read| unknown_member(value, read))
    })
}

/// Read one of core's types out of a request, and refuse a member it does not have.
///
/// Core reads such a member as if it were not there. In a request it is a mistake, and
/// what the caller meant by it would be missing from the report.
fn core_type<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    D: Deserializer<'de>,
    T: DeserializeOwned + Serialize,
{
    use serde::de::Error as _;
    let sent = Value::deserialize(deserializer)?;
    let read = T::deserialize(&sent).map_err(D::Error::custom)?;
    let known = serde_json::to_value(&read).map_err(D::Error::custom)?;
    match unknown_member(&sent, &known) {
        Some(name) => Err(D::Error::custom(format!("unknown field `{name}`"))),
        None => Ok(read),
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DraftUnsoldGoodsRequest {
    #[serde(deserialize_with = "core_type")]
    pub financial_year: FinancialYear,
    #[serde(deserialize_with = "core_type")]
    pub entity: DisclosingEntity,
    pub line_descriptions: Vec<LineDescriptionInput>,
    pub measures_taken: String,
    pub measures_planned: String,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct LineDescriptionInput {
    pub cn_categories: Vec<String>,
    pub description: String,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UnsoldGoodsDraftResponse {
    pub report: UnsoldGoodsReport,
    pub excluded: Vec<ExcludedRecordView>,
    pub lint: Vec<LintFinding>,
    pub schema_errors: Vec<FieldError>,
    pub undocumented_derogations: Vec<UndocumentedLineView>,
    pub delivery_comparison: DeliveryComparisonView,
    pub exempt: bool,
    pub disclosure_due_by: Option<chrono::NaiveDate>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ExcludedRecordView {
    pub id: Uuid,
    pub why: ExclusionReason,
}

/// A line that cites a derogation, and its records that lack a document for it.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UndocumentedLineView {
    pub line: DiscardedProductLine,
    pub records: Vec<UndocumentedRecordView>,
}

/// Core names a record by its place in the list it was given; the caller knows it by
/// its id.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UndocumentedRecordView {
    pub id: Uuid,
    pub missing: Vec<EvidenceRequirement>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DeliveryComparisonView {
    pub documents: usize,
    pub without_figure: usize,
    pub units: Option<FigureComparisonView>,
    pub weight: Option<FigureComparisonView>,
    pub conflicting_documents: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FigureComparisonView {
    pub disclosed: u64,
    pub documented: u64,
    pub documents: usize,
    pub difference: u64,
    pub share: Option<f64>,
    pub is_within_tolerance: bool,
}

fn disclosure_schemas() -> &'static VersionedSchemaRegistry {
    static REGISTRY: OnceLock<VersionedSchemaRegistry> = OnceLock::new();
    REGISTRY.get_or_init(document_schemas)
}

fn line_descriptions(inputs: Vec<LineDescriptionInput>) -> Result<LineDescriptions, Box<Response>> {
    let mut descriptions = BTreeMap::new();
    for (index, input) in inputs.into_iter().enumerate() {
        let mut categories = input
            .cn_categories
            .iter()
            .map(|category| {
                CnCategory::parse(category).map_err(|error| {
                    Box::new(validation_error(&format!(
                        "`lineDescriptions[{index}].cnCategories` has an invalid category: {error}."
                    )))
                })
            })
            .collect::<Result<Vec<_>, _>>()?;
        categories.sort();
        categories.dedup();
        if categories.is_empty() {
            return Err(Box::new(validation_error(&format!(
                "`lineDescriptions[{index}].cnCategories` must not be empty."
            ))));
        }
        if descriptions.insert(categories, input.description).is_some() {
            return Err(Box::new(validation_error(
                "`lineDescriptions` contains the same category list more than once.",
            )));
        }
    }
    Ok(descriptions)
}

fn disclosure_schema_errors(report: &UnsoldGoodsReport) -> Result<Vec<FieldError>, Box<Response>> {
    let registry = disclosure_schemas();
    let Some((version, _)) = registry.latest(DISCLOSURE_SCHEMA_KEY) else {
        return Err(Box::new(internal_error(
            "the catalog names no current unsold-goods disclosure schema",
        )));
    };
    let document = serde_json::to_value(report).map_err(|error| {
        Box::new(internal_error(format!(
            "could not serialize the disclosure: {error}"
        )))
    })?;
    match registry.validate(DISCLOSURE_SCHEMA_KEY, version, &document) {
        Ok(()) => Ok(Vec::new()),
        Err(errors) => Ok(errors.errors),
    }
}

fn figure_comparison_view(comparison: FigureComparison) -> FigureComparisonView {
    FigureComparisonView {
        disclosed: comparison.disclosed,
        documented: comparison.documented,
        documents: comparison.documents,
        difference: comparison.difference(),
        share: comparison.share(),
        is_within_tolerance: comparison.is_within_tolerance(),
    }
}

fn delivery_comparison_view(comparison: DeliveryComparison) -> DeliveryComparisonView {
    DeliveryComparisonView {
        documents: comparison.documents,
        without_figure: comparison.without_figure,
        units: comparison.units.map(figure_comparison_view),
        weight: comparison.weight.map(figure_comparison_view),
        conflicting_documents: comparison.conflicting_documents,
    }
}

/// Build an unsold-goods draft from this operator's records without storing it.
pub async fn unsold_goods_disclosure_draft_handler(
    State(state): State<AppState>,
    RequireAdmin(_auth): RequireAdmin,
    Json(body): Json<DraftUnsoldGoodsRequest>,
) -> Response {
    let descriptions = match line_descriptions(body.line_descriptions) {
        Ok(descriptions) => descriptions,
        Err(response) => return *response,
    };
    let year = body.financial_year;
    let stored = match state.discard_records.list_for_year(year).await {
        Ok(records) => records,
        Err(error) => return internal_error(error),
    };
    let records: Vec<DiscardRecord> = stored.iter().map(|record| record.record.clone()).collect();
    let aggregation = aggregate(&records, &year, &descriptions);
    let excluded = aggregation
        .excluded
        .iter()
        .map(|excluded: &ExcludedRecord| ExcludedRecordView {
            id: stored[excluded.index].id,
            why: excluded.why,
        })
        .collect();
    let report = UnsoldGoodsReport {
        entity: body.entity,
        financial_year: year,
        lines: aggregation.lines,
        measures_taken: body.measures_taken,
        measures_planned: body.measures_planned,
    };
    let schema_errors = match disclosure_schema_errors(&report) {
        Ok(errors) => errors,
        Err(response) => return *response,
    };
    let lint = dpp_domain::lint::lint_unsold_goods_report(&report);
    let mut held = Vec::with_capacity(stored.len());
    for record in &stored {
        match state.discard_records.held_kinds(record.id).await {
            Ok(kinds) => held.push(kinds),
            Err(error) => return internal_error(error),
        }
    }
    let size = match state.service.enterprise_size().await {
        Ok(size) => size,
        Err(error) => return internal_error(error),
    };
    let undocumented_derogations =
        derogations_missing_documents(&records, &held, &year, size, &descriptions)
            .into_iter()
            .map(|undocumented| UndocumentedLineView {
                line: undocumented.line,
                records: undocumented
                    .records
                    .into_iter()
                    .map(|record| UndocumentedRecordView {
                        id: stored[record.index].id,
                        missing: record.missing,
                    })
                    .collect(),
            })
            .collect();

    // One reading of each document, however many records cite it: a figure stated
    // between two readings would look like two figures for one document.
    let mut figures = BTreeMap::new();
    let mut documents = Vec::new();
    for record in &stored {
        let citations = match state.discard_records.evidence_citations(record.id).await {
            Ok(citations) => citations,
            Err(error) => return internal_error(error),
        };
        for citation in citations.into_iter().filter(|citation| {
            matches!(
                citation.kind,
                EvidenceKind::DeliveryDocumentation | EvidenceKind::TreatmentStatement
            )
        }) {
            let figure = match figures.entry(citation.sha256.clone()) {
                Entry::Occupied(read) => *read.get(),
                Entry::Vacant(unread) => {
                    match state.evidence_store.figure(&citation.sha256).await {
                        Ok(figure) => *unread.insert(figure.unwrap_or_default()),
                        Err(error) => return internal_error(error),
                    }
                }
            };
            documents.push(CitedDocument {
                id: citation.sha256,
                figure,
            });
        }
    }
    let delivery_comparison = compare_deliveries(
        dpp_domain::unsold_goods::DisclosedTotals::from_lines(&report.lines),
        &documents,
    );
    Json(UnsoldGoodsDraftResponse {
        report,
        excluded,
        lint,
        schema_errors,
        undocumented_derogations,
        delivery_comparison: delivery_comparison_view(delivery_comparison),
        // Core asks about one day of discard. An exemption only ever ends, so a year
        // is exempt only if its last day is: a medium enterprise's year that the end
        // of its exemption falls in has discards the obligation binds.
        exempt: size.is_exempt_on(year.end),
        disclosure_due_by: year.disclosure_due_by(),
    })
    .into_response()
}
