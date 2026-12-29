//! Draft an Art. 24 disclosure from the records and documents the node holds.

use std::{
    collections::{BTreeMap, HashSet, btree_map::Entry},
    sync::OnceLock,
};

use axum::{
    body::Body,
    extract::{Path, State},
    http::{
        HeaderValue,
        header::{CACHE_CONTROL, CONTENT_TYPE},
    },
    response::{IntoResponse as _, Response},
};
use base64::Engine as _;
use chrono::{NaiveDate, TimeDelta, Utc};
use dpp_domain::{
    FieldError, LintFinding, ValidationErrors,
    passport::PassportId,
    schemas::VersionedSchemaRegistry,
    unsold_goods::{
        CitedDocument, DeliveryComparison, DiscardRecord, DiscardedProductLine, DisclosingEntity,
        EvidenceKind, EvidenceRequirement, ExcludedRecord, ExclusionReason, FigureComparison,
        FinancialYear, LineDescription, UnsoldGoodsReport, aggregate, annex_i_table,
        compare_deliveries, derogations_missing_documents, line_descriptions,
        schemas::{DISCLOSURE_SCHEMA_KEY, document_schemas},
    },
};
use dpp_types::{
    NewUnsoldGoodsDisclosure, StoredUnsoldGoodsDisclosure, UnsoldGoodsDisclosureForm,
    UnsoldGoodsDisclosurePublishError,
};
use serde::{Deserialize, Deserializer, Serialize, de::DeserializeOwned};
use serde_json::Value;
use uuid::Uuid;

use dpp_common::extract::Json;

use crate::{
    handlers::error::{
        conflict_error, field_validation_error, internal_error, not_found_error, validation_error,
    },
    middleware::scope::RequireAdmin,
    state::AppState,
};

/// The first member of `sent` that `read` has no place for, at any depth.
fn unknown_member<'a>(sent: &'a Value, read: &Value) -> Option<&'a str> {
    if let Some(items) = sent.as_array() {
        let read = read.as_array()?;
        return items
            .iter()
            .zip(read)
            .find_map(|(sent, read)| unknown_member(sent, read));
    }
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
    #[serde(deserialize_with = "core_type")]
    pub line_descriptions: Vec<LineDescription>,
    pub measures_taken: String,
    pub measures_planned: String,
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

#[derive(Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ReportPublishRequest {
    #[serde(deserialize_with = "core_type")]
    pub financial_year: FinancialYear,
    #[serde(deserialize_with = "core_type")]
    pub entity: DisclosingEntity,
    #[serde(deserialize_with = "core_type")]
    pub line_descriptions: Vec<LineDescription>,
    pub measures_taken: String,
    pub measures_planned: String,
    #[serde(default)]
    pub supersedes: Option<Uuid>,
}

impl From<ReportPublishRequest> for DraftUnsoldGoodsRequest {
    fn from(request: ReportPublishRequest) -> Self {
        Self {
            financial_year: request.financial_year,
            entity: request.entity,
            line_descriptions: request.line_descriptions,
            measures_taken: request.measures_taken,
            measures_planned: request.measures_planned,
        }
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SustainabilityReportReference {
    pub url: String,
    pub published_on: NaiveDate,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SustainabilityPublishRequest {
    #[serde(deserialize_with = "core_type")]
    pub financial_year: FinancialYear,
    pub sustainability_report: SustainabilityReportReference,
    #[serde(default)]
    pub supersedes: Option<Uuid>,
}

/// One of the two forms, told apart by `sustainabilityReport`.
///
/// Read by hand, and not as an untagged enum: a mistake in either form would then be
/// answered with "did not match any variant", which names nothing to correct.
#[derive(Debug)]
pub enum PublishUnsoldGoodsDisclosureRequest {
    Report(ReportPublishRequest),
    SustainabilityReport(SustainabilityPublishRequest),
}

impl<'de> Deserialize<'de> for PublishUnsoldGoodsDisclosureRequest {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let body = Value::deserialize(deserializer)?;
        if body.get("sustainabilityReport").is_some() {
            SustainabilityPublishRequest::deserialize(body).map(Self::SustainabilityReport)
        } else {
            ReportPublishRequest::deserialize(body).map(Self::Report)
        }
        .map_err(serde::de::Error::custom)
    }
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UnsoldGoodsDisclosureView {
    pub id: Uuid,
    pub financial_year: FinancialYear,
    pub version: i32,
    pub supersedes: Option<Uuid>,
    pub published_on: NaiveDate,
    pub form: UnsoldGoodsDisclosureForm,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub report: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sustainability_report: Option<SustainabilityReportReference>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub changed_since_publication: Option<bool>,
}

fn disclosure_schemas() -> &'static VersionedSchemaRegistry {
    static REGISTRY: OnceLock<VersionedSchemaRegistry> = OnceLock::new();
    REGISTRY.get_or_init(document_schemas)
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

struct ComputedDraft {
    response: UnsoldGoodsDraftResponse,
    record_ids: Vec<Uuid>,
}

async fn compute_draft(
    state: &AppState,
    body: DraftUnsoldGoodsRequest,
) -> Result<ComputedDraft, Box<Response>> {
    let descriptions = line_descriptions(body.line_descriptions)
        .map_err(|error| Box::new(validation_error(&format!("`lineDescriptions`: {error}."))))?;
    let year = body.financial_year;
    let stored = state
        .discard_records
        .list_for_year(year)
        .await
        .map_err(|error| Box::new(internal_error(error)))?;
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
    let schema_errors = disclosure_schema_errors(&report)?;
    let lint = dpp_domain::lint::lint_unsold_goods_report(&report);
    let mut held = Vec::with_capacity(stored.len());
    for record in &stored {
        let kinds = state
            .discard_records
            .held_kinds(record.id)
            .await
            .map_err(|error| Box::new(internal_error(error)))?;
        held.push(kinds);
    }
    let size = state
        .service
        .enterprise_size()
        .await
        .map_err(|error| Box::new(internal_error(error)))?;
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
        let citations = state
            .discard_records
            .evidence_citations(record.id)
            .await
            .map_err(|error| Box::new(internal_error(error)))?;
        for citation in citations.into_iter().filter(|citation| {
            matches!(
                citation.kind,
                EvidenceKind::DeliveryDocumentation | EvidenceKind::TreatmentStatement
            )
        }) {
            let figure = match figures.entry(citation.sha256.clone()) {
                Entry::Occupied(read) => *read.get(),
                Entry::Vacant(unread) => {
                    let figure = state
                        .evidence_store
                        .figure(&citation.sha256)
                        .await
                        .map_err(|error| Box::new(internal_error(error)))?;
                    *unread.insert(figure.unwrap_or_default())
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
    let record_ids = stored.iter().map(|record| record.id).collect();
    Ok(ComputedDraft {
        response: UnsoldGoodsDraftResponse {
            report,
            excluded,
            lint,
            schema_errors,
            undocumented_derogations,
            delivery_comparison: delivery_comparison_view(delivery_comparison),
            // Core asks about one day of discard. An exemption only ever ends, so a
            // year is exempt only if its last day is: a medium enterprise's year that
            // the end of its exemption falls in has discards the obligation binds.
            exempt: size.is_exempt_on(year.end),
            disclosure_due_by: year.disclosure_due_by(),
        },
        record_ids,
    })
}

/// Build an unsold-goods draft from this operator's records without storing it.
pub async fn unsold_goods_disclosure_draft_handler(
    State(state): State<AppState>,
    RequireAdmin(_auth): RequireAdmin,
    Json(body): Json<DraftUnsoldGoodsRequest>,
) -> Response {
    match compute_draft(&state, body).await {
        Ok(draft) => Json(draft.response).into_response(),
        Err(response) => *response,
    }
}

fn decode_report_jws(jws: &str) -> Result<serde_json::Value, String> {
    let payload = decode_report_payload(jws)?;
    serde_json::from_slice(&payload)
        .map_err(|error| format!("stored report JWS payload is not JSON: {error}"))
}

/// The bytes a stored report's JWS was made over, checked to be JSON.
fn decode_report_payload(jws: &str) -> Result<Vec<u8>, String> {
    let mut segments = jws.split('.');
    let header = segments.next().unwrap_or_default();
    let payload = segments.next().unwrap_or_default();
    let signature = segments.next().unwrap_or_default();
    if header.is_empty() || payload.is_empty() || signature.is_empty() || segments.next().is_some()
    {
        return Err("stored report JWS is not a compact JWS".to_owned());
    }
    let payload = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(payload)
        .map_err(|error| format!("stored report JWS payload is not base64url: {error}"))?;
    serde_json::from_slice::<serde::de::IgnoredAny>(&payload)
        .map_err(|error| format!("stored report JWS payload is not JSON: {error}"))?;
    Ok(payload)
}

fn stored_report_jws(disclosure: &StoredUnsoldGoodsDisclosure) -> Result<&str, Box<Response>> {
    if disclosure.form != UnsoldGoodsDisclosureForm::Report {
        return Err(Box::new(not_found_error(
            "this year was published in a sustainability report",
        )));
    }
    disclosure
        .jws
        .as_deref()
        .ok_or_else(|| Box::new(internal_error("report publication has no signed payload")))
}

fn stored_report(
    disclosure: &StoredUnsoldGoodsDisclosure,
) -> Result<UnsoldGoodsReport, Box<Response>> {
    let jws = stored_report_jws(disclosure)?;
    let payload = decode_report_payload(jws).map_err(|error| Box::new(internal_error(error)))?;
    serde_json::from_slice(&payload).map_err(|error| Box::new(internal_error(error)))
}

async fn public_disclosure(
    state: &AppState,
    id: &str,
) -> Result<StoredUnsoldGoodsDisclosure, Box<Response>> {
    let id = Uuid::parse_str(id)
        .map_err(|_| Box::new(not_found_error("published disclosure not found")))?;
    let publications = state
        .unsold_goods_disclosures
        .list()
        .await
        .map_err(|error| Box::new(internal_error(error)))?;
    publications
        .into_iter()
        .find(|publication| publication.id == id)
        .ok_or_else(|| Box::new(not_found_error("published disclosure not found")))
}

fn cached_public_response(body: Body, content_type: &'static str) -> Response {
    let mut response = Response::new(body);
    response.headers_mut().insert(
        CACHE_CONTROL,
        HeaderValue::from_static("public, max-age=30, stale-while-revalidate=15"),
    );
    response
        .headers_mut()
        .insert(CONTENT_TYPE, HeaderValue::from_static(content_type));
    response
}

/// Public HTML index of published unsold-goods disclosure versions.
pub async fn unsold_goods_disclosure_public_page_handler(
    State(state): State<AppState>,
) -> Response {
    let publications = match state.unsold_goods_disclosures.list().await {
        Ok(publications) => publications,
        Err(error) => return internal_error(error),
    };
    let mut seen_years = HashSet::new();
    let mut page_publications = Vec::with_capacity(publications.len());
    for publication in publications {
        let year = publication.financial_year;
        let latest = seen_years.insert((year.start, year.end));
        let (report, sustainability_report_url) = match publication.form {
            UnsoldGoodsDisclosureForm::Report => match stored_report(&publication) {
                Ok(report) => (Some(report), None),
                Err(response) => return *response,
            },
            UnsoldGoodsDisclosureForm::SustainabilityReport => {
                (None, publication.report_url.clone())
            }
        };
        page_publications.push(dpp_render::DisclosurePagePublication {
            id: publication.id.to_string(),
            financial_year: year,
            version: publication.version,
            published_on: publication.published_on,
            latest,
            report,
            sustainability_report_url,
        });
    }
    let html = dpp_render::disclosure_page(&page_publications);
    cached_public_response(Body::from(html), "text/html; charset=utf-8")
}

/// Public JSON payload of a signed report, byte-for-byte as its JWS payload.
pub async fn unsold_goods_disclosure_public_json_handler(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> Response {
    let publication = match public_disclosure(&state, &id).await {
        Ok(publication) => publication,
        Err(response) => return *response,
    };
    let jws = match stored_report_jws(&publication) {
        Ok(jws) => jws,
        Err(response) => return *response,
    };
    match decode_report_payload(jws) {
        Ok(payload) => cached_public_response(Body::from(payload), "application/json"),
        Err(error) => internal_error(error),
    }
}

/// Public HTML table of a signed report, using core's preformatted Annex I cells.
pub async fn unsold_goods_disclosure_public_table_handler(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> Response {
    let publication = match public_disclosure(&state, &id).await {
        Ok(publication) => publication,
        Err(response) => return *response,
    };
    let report = match stored_report(&publication) {
        Ok(report) => report,
        Err(response) => return *response,
    };
    let table = annex_i_table(&report);
    let headers: Vec<_> = table
        .columns
        .iter()
        .map(|column| column.heading.clone())
        .collect();
    let rows: Vec<Vec<_>> = table
        .rows
        .iter()
        .map(|row| row.cells().into_iter().map(str::to_owned).collect())
        .collect();
    let html = dpp_render::disclosure_table(&headers, &rows);
    cached_public_response(Body::from(html), "text/html; charset=utf-8")
}

/// Public compact JWS with an empty payload segment for detached verification.
pub async fn unsold_goods_disclosure_public_jws_handler(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> Response {
    let publication = match public_disclosure(&state, &id).await {
        Ok(publication) => publication,
        Err(response) => return *response,
    };
    let jws = match stored_report_jws(&publication) {
        Ok(jws) => jws,
        Err(response) => return *response,
    };
    if let Err(error) = decode_report_payload(jws) {
        return internal_error(error);
    }
    // Checked just now to have its three segments.
    let mut segments = jws.split('.');
    let header = segments.next().unwrap_or_default();
    let signature = segments.nth(1).unwrap_or_default();
    let detached = format!("{header}..{signature}");
    cached_public_response(Body::from(detached), "application/jose")
}

fn publication_view(
    disclosure: StoredUnsoldGoodsDisclosure,
    changed_since_publication: Option<bool>,
) -> Result<UnsoldGoodsDisclosureView, String> {
    let (report, sustainability_report) = match disclosure.form {
        UnsoldGoodsDisclosureForm::Report => {
            let jws = disclosure
                .jws
                .as_deref()
                .ok_or_else(|| "report publication has no signed payload".to_owned())?;
            (Some(decode_report_jws(jws)?), None)
        }
        UnsoldGoodsDisclosureForm::SustainabilityReport => {
            let url = disclosure
                .report_url
                .clone()
                .ok_or_else(|| "sustainability-report publication has no URL".to_owned())?;
            (
                None,
                Some(SustainabilityReportReference {
                    url,
                    published_on: disclosure.published_on,
                }),
            )
        }
    };
    Ok(UnsoldGoodsDisclosureView {
        id: disclosure.id,
        financial_year: disclosure.financial_year,
        version: disclosure.version,
        supersedes: disclosure.supersedes,
        published_on: disclosure.published_on,
        form: disclosure.form,
        report,
        sustainability_report,
        changed_since_publication,
    })
}

fn publish_store_error(error: UnsoldGoodsDisclosurePublishError) -> Response {
    match error {
        UnsoldGoodsDisclosurePublishError::Validation(detail) => validation_error(&detail),
        UnsoldGoodsDisclosurePublishError::Conflict(detail) => conflict_error(&detail),
        UnsoldGoodsDisclosurePublishError::Store(error) => internal_error(error),
    }
}

fn normalized_report_url(url: &str) -> Result<String, Box<Response>> {
    let parsed = reqwest::Url::parse(url).map_err(|_| {
        Box::new(validation_error(
            "sustainabilityReport.url must be an absolute HTTP(S) URL",
        ))
    })?;
    if !matches!(parsed.scheme(), "http" | "https")
        || parsed.host_str().is_none()
        || !parsed.username().is_empty()
        || parsed.password().is_some()
    {
        return Err(Box::new(validation_error(
            "sustainabilityReport.url must be an absolute HTTP(S) URL without user information",
        )));
    }
    Ok(parsed.to_string())
}

/// A year that ends before it starts holds no record. A draft reports it as a finding,
/// and a publication, which can never be changed, is refused.
fn check_year(year: FinancialYear) -> Result<(), Box<Response>> {
    if year.start > year.end {
        return Err(Box::new(validation_error(
            "`financialYear.start` must be on or before `financialYear.end`.",
        )));
    }
    Ok(())
}

/// Publish a signed report or a link to the operator's sustainability report.
pub async fn unsold_goods_disclosure_publish_handler(
    State(state): State<AppState>,
    RequireAdmin(_auth): RequireAdmin,
    Json(request): Json<PublishUnsoldGoodsDisclosureRequest>,
) -> Response {
    match request {
        PublishUnsoldGoodsDisclosureRequest::Report(request) => {
            if let Err(response) = check_year(request.financial_year) {
                return *response;
            }
            let supersedes = request.supersedes;
            let computed = match compute_draft(&state, request.into()).await {
                Ok(computed) => computed,
                Err(response) => return *response,
            };
            if !computed.response.schema_errors.is_empty() {
                return field_validation_error(&ValidationErrors {
                    errors: computed.response.schema_errors,
                });
            }
            let schema_version = match disclosure_schemas().latest(DISCLOSURE_SCHEMA_KEY) {
                Some((version, _)) => version.to_string(),
                None => return internal_error("the catalog names no current disclosure schema"),
            };
            let report_json = match serde_json::to_value(&computed.response.report) {
                Ok(report) => report,
                Err(error) => return internal_error(error),
            };
            let id = Uuid::now_v7();
            // IdentityPort requires a non-empty PassportId even though this is
            // not a passport; this UUID v7 exists only to identify the signature.
            let signed = match state
                .service
                .identity
                .sign_passport(PassportId(id), &report_json)
                .await
            {
                Ok(signed) => signed,
                Err(error) => return internal_error(error),
            };
            let stored = match state
                .unsold_goods_disclosures
                .publish(NewUnsoldGoodsDisclosure {
                    id,
                    financial_year: computed.response.report.financial_year,
                    supersedes,
                    published_on: Utc::now().date_naive(),
                    form: UnsoldGoodsDisclosureForm::Report,
                    schema_version: Some(schema_version),
                    jws: Some(signed.jws),
                    report_url: None,
                    record_ids: computed.record_ids,
                })
                .await
            {
                Ok(stored) => stored,
                Err(error) => return publish_store_error(error),
            };
            match publication_view(stored, None) {
                Ok(view) => (axum::http::StatusCode::CREATED, Json(view)).into_response(),
                Err(error) => internal_error(error),
            }
        }
        PublishUnsoldGoodsDisclosureRequest::SustainabilityReport(request) => {
            let url = match normalized_report_url(&request.sustainability_report.url) {
                Ok(url) => url,
                Err(response) => return *response,
            };
            let year = request.financial_year;
            if let Err(response) = check_year(year) {
                return *response;
            }
            let published_on = request.sustainability_report.published_on;
            // One day more, for an operator whose day has begun before that of UTC.
            if published_on > Utc::now().date_naive() + TimeDelta::days(1) {
                return validation_error(
                    "`sustainabilityReport.publishedOn` is in the future: a report is \
                     published here once it is public.",
                );
            }
            let records = match state.discard_records.list_for_year(year).await {
                Ok(records) => records,
                Err(error) => return internal_error(error),
            };
            let stored = match state
                .unsold_goods_disclosures
                .publish(NewUnsoldGoodsDisclosure {
                    id: Uuid::now_v7(),
                    financial_year: year,
                    supersedes: request.supersedes,
                    published_on,
                    form: UnsoldGoodsDisclosureForm::SustainabilityReport,
                    schema_version: None,
                    jws: None,
                    report_url: Some(url),
                    record_ids: records.into_iter().map(|record| record.id).collect(),
                })
                .await
            {
                Ok(stored) => stored,
                Err(error) => return publish_store_error(error),
            };
            match publication_view(stored, None) {
                Ok(view) => (axum::http::StatusCode::CREATED, Json(view)).into_response(),
                Err(error) => internal_error(error),
            }
        }
    }
}

/// List every disclosure version, with record changes marked on each year's latest.
pub async fn unsold_goods_disclosure_list_handler(
    State(state): State<AppState>,
    RequireAdmin(_auth): RequireAdmin,
) -> Response {
    let publications = match state.unsold_goods_disclosures.list().await {
        Ok(publications) => publications,
        Err(error) => return internal_error(error),
    };
    let mut seen_years = HashSet::new();
    let mut views = Vec::with_capacity(publications.len());
    for publication in publications {
        let year = publication.financial_year;
        // The first of a year is its latest version.
        let changed_since_publication = if seen_years.insert((year.start, year.end)) {
            let current = match state.discard_records.list_for_year(year).await {
                Ok(current) => current,
                Err(error) => return internal_error(error),
            };
            let published: HashSet<_> = publication.record_ids.iter().collect();
            Some(current.iter().any(|record| !published.contains(&record.id)))
        } else {
            None
        };
        match publication_view(publication, changed_since_publication) {
            Ok(view) => views.push(view),
            Err(error) => return internal_error(error),
        }
    }
    Json(views).into_response()
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::DraftUnsoldGoodsRequest;

    /// Core reads past a member it does not have. A line of a request is held to core's
    /// members like the other parts of it, though the lines are a list.
    #[test]
    fn a_member_a_line_description_does_not_have_is_refused() {
        let mut request = json!({
            "financialYear": { "start": "2026-01-01", "end": "2026-12-31" },
            "entity": {
                "name": "Test Operator GmbH",
                "identifier": { "type": "euid", "value": "DE-TEST-123" },
                "scope": { "type": "standalone" }
            },
            "lineDescriptions": [{ "cnCategories": ["42"], "description": "Clothing" }],
            "measuresTaken": "Repair",
            "measuresPlanned": "Donation"
        });
        serde_json::from_value::<DraftUnsoldGoodsRequest>(request.clone()).unwrap();

        request["lineDescriptions"][0]["note"] = json!("lost if it were read past");
        let error = serde_json::from_value::<DraftUnsoldGoodsRequest>(request).unwrap_err();
        assert!(
            error.to_string().contains("unknown field `note`"),
            "{error}"
        );
    }
}
