//! `POST /api/v1/import/{product group}` — CSV/XLSX bulk import with sync and async paths.

use axum::{
    Json,
    extract::{Extension, Multipart, Path, State},
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
};
use dpp_common::{
    event::{self, DppEvent, EventBus},
    http_problem::{self, Problem},
    request_id::{self, carry},
};
use dpp_types::{STANDALONE_OPERATOR_ID, state_change::WebhookEvent};
use serde::Serialize;
use uuid::Uuid;

use std::collections::{BTreeSet, HashMap};
use std::future::Future;

use crate::{
    admission::Admitted,
    domain::{
        batch_runner::{BatchResult, RowError, run_batch},
        csv_parser,
        import_report::{FindingKind, ImportMode, ImportReport, ReportRow, RowFinding},
        matcher::{self, Classification},
        request::CreatePassportRequest,
        validate::{self, RowValidationError},
        xlsx_parser,
    },
    infra::job_store::{ImportJob, JobStatus, JobStore},
    state::AppState,
};

/// Rows at or below this threshold are handled synchronously; above it an async
/// job is spawned and a `202 Accepted` is returned immediately.
const SYNC_THRESHOLD: usize = 100;

/// What the multipart body of an import held.
struct Upload {
    file_bytes: Option<Vec<u8>>,
    is_xlsx: bool,
    mode: ImportMode,
}

/// Read the multipart body. The `Err` is the response to send.
#[allow(clippy::result_large_err)]
async fn read_upload(multipart: &mut Multipart) -> Result<Upload, Response> {
    let mut file_bytes: Option<Vec<u8>> = None;
    let mut is_xlsx = false;
    let mut mode = ImportMode::Apply;

    loop {
        match multipart.next_field().await {
            Ok(Some(field)) => {
                let name = field.name().unwrap_or("").to_owned();
                let content_type = field.content_type().map(|s| s.to_owned());
                let filename = field.file_name().map(|s| s.to_owned());

                match name.as_str() {
                    "file" => {
                        // Detect XLSX from content-type or filename extension
                        is_xlsx = content_type
                            .as_deref()
                            .map(|ct| {
                                ct.contains("spreadsheet")
                                    || ct.contains("excel")
                                    || ct.contains("xlsx")
                            })
                            .unwrap_or(false)
                            || filename
                                .as_deref()
                                .map(|f| f.ends_with(".xlsx") || f.ends_with(".ods"))
                                .unwrap_or(false);

                        match field.bytes().await {
                            Ok(b) => file_bytes = Some(b.to_vec()),
                            Err(e) => {
                                return Err(http_problem::bad_request(format!(
                                    "Failed to read uploaded file: {e}"
                                ))
                                .into_response());
                            }
                        }
                    }
                    "mode" => {
                        let val = field.text().await.unwrap_or_default();
                        mode = match val.trim() {
                            "dry_run" | "dryRun" => ImportMode::DryRun,
                            _ => ImportMode::Apply,
                        };
                    }
                    _ => {
                        // An unknown field is read past, and its error let go: a body that was cut
                        // short never reaches its closing boundary, and ends in an error above.
                        #[allow(clippy::let_underscore_must_use, reason = "see above")]
                        let _ = field.bytes().await;
                    }
                }
            }
            Ok(None) => break,
            Err(e) => {
                return Err(
                    http_problem::bad_request(format!("Multipart read error: {e}")).into_response(),
                );
            }
        }
    }

    Ok(Upload {
        file_bytes,
        is_xlsx,
        mode,
    })
}

// ─── Response shapes ─────────────────────────────────────────────────────────

/// Response body for a synchronous import (≤ 100 valid rows).
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SyncImportResponse {
    /// Id of the import job this response's report was persisted under —
    /// every import now mints one, sync or async, so the report is
    /// retrievable later via `GET /api/v1/imports/{jobId}`.
    pub job_id: String,
    /// Total data rows in the uploaded file (excluding header).
    pub total_rows: usize,
    /// Rows that did not error: created + updated + unchanged +
    /// conflict-published (the last two make no vault call but are not
    /// failures either — see the persisted report for the per-row breakdown).
    pub success_count: usize,
    /// Number of rows that failed validation or vault creation/update.
    pub error_count: usize,
    /// Newly created passports with their row positions.
    pub created: Vec<CreatedEntry>,
    /// Rows that matched an existing draft and were updated in place.
    pub updated: Vec<UpdatedEntry>,
    /// Per-row errors with field names and messages.
    pub errors: Vec<ErrorEntry>,
}

/// A successfully created passport in the sync response.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CreatedEntry {
    /// 1-based row number from the uploaded file.
    pub row: usize,
    /// Vault-assigned passport id.
    pub passport_id: String,
    /// Always `"draft"` — passports are created in Draft status.
    pub status: String,
}

/// A successfully updated draft passport in the sync response.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UpdatedEntry {
    /// 1-based row number from the uploaded file.
    pub row: usize,
    /// The matched passport's id.
    pub passport_id: String,
}

/// A per-row import error in the sync or dry-run response.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ErrorEntry {
    /// 1-based row number from the uploaded file.
    pub row: usize,
    /// Column name that triggered the error, or `"vault"` / `"auth"` / `"internal"`.
    pub field: String,
    /// Human-readable error message.
    pub message: String,
}

/// Response body for an async import (> 100 valid rows). Poll `GET
/// /api/v1/imports/{jobId}` to track progress.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AsyncImportResponse {
    /// Unique id of the background import job.
    pub job_id: String,
    /// Always `"queued"` at creation time.
    pub status: String,
    /// Total data rows in the uploaded file (excluding header).
    pub total_rows: usize,
}

// ─── Handler ─────────────────────────────────────────────────────────────────

/// `POST /api/v1/import/{product group}`
///
/// Accepts a `multipart/form-data` upload with the following fields:
/// - `file`  — CSV or XLSX file (required)
/// - `mode`  — `"dry_run"` to validate without creating records; any other
///   value (or the field's absence) means `"apply"`. Apply matches each row
///   to the passports already on the node by identity and content, and acts
///   on the match (`domain::matcher::RowAction`): `create` for a new
///   identity, `updateDraft` for a draft whose content differs,
///   `conflictPublished` for a published passport whose content differs
///   (reported, never changed), and `unchanged` for identical content.
///
/// Every import — dry-run or apply, sync or async — mints a job id and
/// persists a row-addressed report retrievable via `GET
/// /api/v1/imports/{jobId}`; the dry-run report and the apply report share
/// the same shape.
///
/// The caller's `Authorization: Bearer` JWT is forwarded to the vault service.
/// It was checked, an import slot taken and the upload read before this runs,
/// by [`crate::admission::admit_import`], whose [`Admitted`] carries the token
/// and the slot.
pub async fn import_file(
    Path(product_group): Path<String>,
    State(state): State<AppState>,
    Extension(admitted): Extension<Admitted>,
    mut multipart: Multipart,
) -> impl IntoResponse {
    // Validate product group early
    if !validate::is_importable(&product_group) {
        metrics::counter!("import_rejections_total", "reason" => "unknown_product_group")
            .increment(1);
        return Problem::new(StatusCode::NOT_FOUND, "Not Found")
            .with_detail(format!(
                "Unknown product_group: '{product_group}'. Valid values: {}.",
                validate::importable_keys().join(", ")
            ))
            .into_response();
    }

    // The token has been verified and a slot taken, and the upload is in memory.
    // The slot lives as long as the import does: the async path below moves
    // `admitted` into the background task, so the `202` does not release it.
    let auth_token = admitted.token.clone();

    // Parse multipart fields
    let Upload {
        file_bytes,
        is_xlsx,
        mode,
    } = match read_upload(&mut multipart).await {
        Ok(upload) => upload,
        Err(resp) => return resp,
    };

    let file_bytes = match file_bytes {
        Some(b) => b,
        None => {
            return http_problem::bad_request(
                "Request must include a 'file' field in the multipart body.",
            )
            .into_response();
        }
    };

    // Parse the file into raw rows
    let raw_rows = if is_xlsx {
        match xlsx_parser::parse_xlsx(&file_bytes) {
            Ok(rows) => rows,
            Err(e) => {
                metrics::counter!("import_rejections_total", "reason" => "parse").increment(1);
                return http_problem::unprocessable(format!("XLSX parse error: {e}"))
                    .into_response();
            }
        }
    } else {
        match csv_parser::parse_csv(&file_bytes) {
            Ok(rows) => rows,
            Err(e) => {
                metrics::counter!("import_rejections_total", "reason" => "parse").increment(1);
                return http_problem::unprocessable(format!("CSV parse error: {e}"))
                    .into_response();
            }
        }
    };

    if raw_rows.is_empty() {
        return http_problem::unprocessable("The uploaded file contains no data rows.")
            .into_response();
    }

    let total_rows = raw_rows.len();
    metrics::counter!("import_rows_total").increment(total_rows as u64);

    // Validate every row; collect results without aborting on first error
    let mut valid_rows: Vec<(usize, CreatePassportRequest)> = Vec::new();
    let mut row_errors: Vec<ErrorEntry> = Vec::new();

    for (i, raw_row) in raw_rows.iter().enumerate() {
        let row_num = i + 1; // 1-based for user-facing messages
        match validate::validate_row(&product_group, raw_row, row_num) {
            Ok(req) => valid_rows.push((row_num, req)),
            Err(RowValidationError::Invalid(errs)) => {
                for e in errs {
                    row_errors.push(ErrorEntry {
                        row: e.row,
                        field: e.field,
                        message: e.message,
                    });
                }
            }
            // The pre-upload SUPPORTED_PRODUCT_GROUPS check above already rejected any
            // product group that would land here — kept as a real, typed branch rather
            // than `unreachable!()` so this stays correct if the two checks
            // ever move apart.
            Err(RowValidationError::UnsupportedProductGroup) => {
                metrics::counter!("import_rejections_total", "reason" => "unknown_product_group")
                    .increment(1);
                return Problem::new(StatusCode::NOT_FOUND, "Not Found")
                    .with_detail(format!("Unknown product_group: '{product_group}'."))
                    .into_response();
            }
        }
    }

    // A serial repeated within the file would let two concurrent creates both
    // pass the vault's uniqueness check. Refused here, before anything is sent.
    let (valid_rows, repeated) = matcher::refuse_repeated_carrier_serials(valid_rows);
    row_errors.extend(repeated.into_iter().map(|e| ErrorEntry {
        row: e.row,
        field: e.field,
        message: e.message,
    }));

    // Every import — dry-run or apply, sync or async — mints a job id and
    // persists a row-addressed report, so it's retrievable via
    // GET /api/v1/imports/{jobId} even when the response below is synchronous.
    // Gate on the job actually being persisted: returning a job id the caller
    // can never poll is worse than failing.
    let job_id = Uuid::now_v7();
    if let Err(e) = state
        .job_store
        .insert(ImportJob::new(job_id, total_rows))
        .await
    {
        tracing::error!(%job_id, error = %e, "could not create import job");
        return http_problem::internal_error("Could not create the import job. Please retry.")
            .into_response();
    }
    // Advisory plausibility lint on every accepted row — non-gating
    // (never removes a row from valid_rows, never invalidates it), same
    // contract as the vault's own lint step.
    let mut lint_findings: HashMap<usize, Vec<RowFinding>> = HashMap::new();
    for (row_num, req) in &valid_rows {
        let Some(ref sd) = req.product_group_data else {
            continue;
        };
        let findings = dpp_domain::lint_product_group_data(sd, chrono::Utc::now());
        if !findings.is_empty() {
            lint_findings.insert(
                *row_num,
                findings
                    .into_iter()
                    .map(|f| RowFinding {
                        kind: FindingKind::Lint,
                        field: f.field,
                        message: f.message,
                        severity: Some(f.severity),
                    })
                    .collect(),
            );
        }
    }

    // Delta-matcher: classify each valid row against existing passports by
    // exact identity (product group, GTIN, batch). Apply's write path below reads
    // this same map back to decide create/update/skip per row.
    let classifications = matcher::classify_batch(
        &valid_rows,
        &state.vault_client,
        &auth_token,
        state.batch_concurrency,
    )
    .await;

    let report = ImportReport {
        mode,
        product_group: Some(product_group.clone()),
        total_rows,
        rows: build_report_rows(
            total_rows,
            &valid_rows,
            &row_errors,
            lint_findings,
            &classifications,
        ),
    };
    if let Err(e) = state.job_store.record_report(job_id, report).await {
        tracing::error!(%job_id, error = %e, "failed to persist import report");
    }

    // Dry run: return validation report without creating anything
    if mode == ImportMode::DryRun {
        let rejected_rows: BTreeSet<usize> = row_errors.iter().map(|e| e.row).collect();
        // The answer below is complete without it; only the job would look unfinished.
        if let Err(error) = state
            .job_store
            .set_status(job_id, JobStatus::Completed)
            .await
        {
            tracing::warn!(%job_id, %error, "a finished dry run could not be marked completed");
        }
        return (
            StatusCode::OK,
            Json(SyncImportResponse {
                job_id: job_id.to_string(),
                total_rows,
                success_count: 0,
                error_count: rejected_rows.len(),
                created: vec![],
                updated: vec![],
                errors: row_errors,
            }),
        )
            .into_response();
    }

    let summary = JobSummary {
        job_id,
        product_group: Some(product_group.clone()),
        total_rows,
    };
    let rejected_before_the_batch: Vec<RowError> = row_errors
        .iter()
        .map(|e| RowError {
            row: e.row,
            field: e.field.clone(),
            message: e.message.clone(),
        })
        .collect();

    // ── Sync path (≤ SYNC_THRESHOLD valid rows) ───────────────────────────────
    if valid_rows.len() <= SYNC_THRESHOLD {
        let outcome = {
            let vault_client = state.vault_client.clone();
            let auth_token = auth_token.clone();
            let concurrency = state.batch_concurrency;
            run_to_outcome(async move {
                run_batch(
                    valid_rows,
                    &classifications,
                    &vault_client,
                    &auth_token,
                    concurrency,
                )
                .await
            })
            .await
        };
        let batch = match outcome {
            Ok(batch) => batch,
            Err(reason) => {
                fail_job(&*state.job_store, &*state.events, &summary, reason.clone()).await;
                return http_problem::internal_error(reason).into_response();
            }
        };
        let (created, updated, batch_errors) = batch_result_into_entries(batch.clone());
        let mut all_errors = row_errors;
        all_errors.extend(batch_errors);

        // One row can fail several checks, so `all_errors` is longer than the
        // number of rejected rows. Counting entries as though they were rows made
        // `total_rows - all_errors.len()` underflow as soon as any row failed
        // twice — and `usize` wraps rather than panics in release builds, so the
        // API reported a success count near `usize::MAX` instead of failing
        // loudly. Both counts are now per row, which is what their names and the
        // CLI line that renders them ("N created, M failed") already implied.
        //
        // Success is "not rejected", not "wrote a record": an unchanged or
        // conflicting row produces no `created`/`updated` entry and is still not
        // a failure. `failed_rows` is a subset of the rows, so this cannot
        // underflow the way counting error entries did.
        let failed_rows: BTreeSet<usize> = all_errors.iter().map(|e| e.row).collect();
        complete_job(
            &*state.job_store,
            &*state.events,
            &summary,
            batch,
            rejected_before_the_batch,
        )
        .await;

        return (
            StatusCode::OK,
            Json(SyncImportResponse {
                job_id: job_id.to_string(),
                total_rows,
                success_count: total_rows - failed_rows.len(),
                error_count: failed_rows.len(),
                created,
                updated,
                errors: all_errors,
            }),
        )
            .into_response();
    }

    // ── Async path (> SYNC_THRESHOLD rows) ───────────────────────────────────
    let vault_client = state.vault_client.clone();
    let job_store = state.job_store.clone();
    let events = state.events.clone();
    let concurrency = state.batch_concurrency;

    tokio::spawn(carry(async move {
        let _admitted = admitted;
        if let Err(e) = job_store.set_status(job_id, JobStatus::Processing).await {
            tracing::error!(%job_id, error = %e, "failed to mark import job processing");
        }
        let outcome = run_to_outcome(async move {
            run_batch(
                valid_rows,
                &classifications,
                &vault_client,
                &auth_token,
                concurrency,
            )
            .await
        })
        .await;
        match outcome {
            Ok(batch) => {
                complete_job(
                    &*job_store,
                    &*events,
                    &summary,
                    batch,
                    rejected_before_the_batch,
                )
                .await;
            }
            Err(reason) => {
                fail_job(&*job_store, &*events, &summary, reason).await;
            }
        }
    }));

    (
        StatusCode::ACCEPTED,
        Json(AsyncImportResponse {
            job_id: job_id.to_string(),
            status: "queued".into(),
            total_rows,
        }),
    )
        .into_response()
}

// ─── Job outcome ─────────────────────────────────────────────────────────────

/// What an import job's event names it by.
struct JobSummary {
    job_id: Uuid,
    /// Unknown only for a job read back whose report is of an earlier release, or
    /// could not be stored.
    product_group: Option<String>,
    total_rows: usize,
}

/// Run the batch in a task of its own and wait for it.
///
/// A panic inside the batch then ends as an error here, which marks the job
/// failed, rather than unwinding through the caller and leaving the job
/// `queued` or `processing` for ever, with no event to say it stopped.
async fn run_to_outcome<F>(batch: F) -> Result<BatchResult, String>
where
    F: Future<Output = BatchResult> + Send + 'static,
{
    match tokio::spawn(carry(batch)).await {
        Ok(result) => Ok(result),
        Err(e) if e.is_panic() => {
            Err("the import stopped before it finished: its batch panicked".to_owned())
        }
        Err(_) => Err("the import stopped before it finished: its batch was cancelled".to_owned()),
    }
}

/// `event` as webhook subscribers receive it, or `None` if it cannot be
/// serialised, which is logged: the job's own outcome is still recorded.
fn webhook_of(event: &DppEvent) -> Option<WebhookEvent> {
    match serde_json::to_string(event) {
        Ok(body) => Some(WebhookEvent {
            event_type: event.event_type.clone(),
            body,
            request_id: request_id::current(),
        }),
        Err(e) => {
            tracing::warn!(event_type = %event.event_type, error = %e, "cannot serialise an import event");
            None
        }
    }
}

async fn publish(events: &dyn EventBus, event: &DppEvent) {
    if let Err(e) = events.publish(event).await {
        tracing::warn!(event_type = %event.event_type, error = %e, "failed to publish event (non-fatal)");
    }
}

/// Record a finished batch on the job and send `dpp.import.completed`.
///
/// The webhook deliveries are queued by the job store in the write that
/// completes the job; the bus publish follows it. A job whose result cannot be
/// recorded did not finish as far as anyone polling it can tell, so it is
/// marked failed instead, and `dpp.import.failed` is sent.
///
/// `rejected_before_the_batch` are the rows validation refused, which never
/// reached the batch. The job's result lists them before the batch's own failures,
/// and the event counts both: whoever polls a job sees every row that has no
/// passport, as the direct answer to a small file shows them.
async fn complete_job(
    job_store: &dyn JobStore,
    events: &dyn EventBus,
    summary: &JobSummary,
    mut batch: BatchResult,
    rejected_before_the_batch: Vec<RowError>,
) {
    batch.errors.splice(0..0, rejected_before_the_batch);
    for error in &mut batch.errors {
        // A message can quote the cell. PostgreSQL holds no NUL in JSON, and one here
        // would lose the result of every other row with it.
        error.message = error.message.replace('\0', "\\0");
    }
    let failed_rows: BTreeSet<usize> = batch.errors.iter().map(|e| e.row).collect();
    let event = DppEvent::v1(
        event::subjects::IMPORT_COMPLETED,
        STANDALONE_OPERATOR_ID,
        serde_json::json!({
            "jobId": summary.job_id.to_string(),
            "productGroup": summary.product_group,
            "totalRows": summary.total_rows,
            "created": batch.created.len(),
            "updated": batch.updated.len(),
            "failedRows": failed_rows.len(),
        }),
    );
    match job_store
        .complete(summary.job_id, batch, webhook_of(&event))
        .await
    {
        Ok(()) => publish(events, &event).await,
        Err(e) => {
            tracing::error!(job_id = %summary.job_id, error = %e, "failed to record import job completion");
            fail_job(
                job_store,
                events,
                summary,
                format!("the import ran, but its result could not be recorded: {e}"),
            )
            .await;
        }
    }
}

/// Mark the job failed with `reason` and send `dpp.import.failed`. `false` if
/// the failure could not be recorded.
async fn fail_job(
    job_store: &dyn JobStore,
    events: &dyn EventBus,
    summary: &JobSummary,
    reason: String,
) -> bool {
    let event = DppEvent::v1(
        event::subjects::IMPORT_FAILED,
        STANDALONE_OPERATOR_ID,
        serde_json::json!({
            "jobId": summary.job_id.to_string(),
            "productGroup": summary.product_group,
            "totalRows": summary.total_rows,
            "reason": reason,
        }),
    );
    let recorded = job_store
        .fail(summary.job_id, reason, webhook_of(&event))
        .await
        .inspect_err(|e| {
            tracing::error!(job_id = %summary.job_id, error = %e, "failed to record import job failure");
        })
        .is_ok();
    publish(events, &event).await;
    recorded
}

/// The reason on a job that was still running when the node stopped.
const CUT_OFF: &str = "the node stopped before the import finished: some rows may have been \
                       imported. Upload the file again with a new Idempotency-Key";

/// End every job left `queued` or `processing`, and count the ones ended.
///
/// For the node's start, before it serves: jobs run only inside it, and a
/// database has one node, so none of them is running. An apply job fails as any
/// other does: its report says so, and so does `processing`, which a dry run never
/// is. A dry run whose report was written has its whole result, and is completed.
/// A `queued` job with no report was cut off before its upload was answered, so
/// nobody holds its id, and it may have been a dry run: it is failed with no event.
///
/// The error is that the jobs could not be read. A job whose end cannot be
/// written is logged and not counted.
pub async fn end_unfinished_jobs(
    job_store: &dyn JobStore,
    events: &dyn EventBus,
) -> anyhow::Result<usize> {
    let mut ended = 0;
    for job in job_store.unfinished().await? {
        let applies = matches!(job.status, JobStatus::Processing)
            || job
                .report
                .as_ref()
                .is_some_and(|r| r.mode == ImportMode::Apply);
        let recorded = if applies {
            let summary = JobSummary {
                job_id: job.id,
                product_group: job.report.and_then(|r| r.product_group),
                total_rows: job.total_rows,
            };
            fail_job(job_store, events, &summary, CUT_OFF.to_owned()).await
        } else {
            let written = match job.report {
                Some(_) => job_store.set_status(job.id, JobStatus::Completed).await,
                None => job_store.fail(job.id, CUT_OFF.to_owned(), None).await,
            };
            written
                .inspect_err(|e| {
                    tracing::error!(job_id = %job.id, error = %e, "failed to end an unfinished import job");
                })
                .is_ok()
        };
        ended += usize::from(recorded);
    }
    Ok(ended)
}

// ─── Helpers ─────────────────────────────────────────────────────────────────

/// Extract the raw token string from an `Authorization: Bearer <token>` header.
/// Returns `None` if the header is absent or the prefix does not match.
pub(crate) fn extract_bearer_token(headers: &HeaderMap) -> Option<String> {
    headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| {
            s.strip_prefix("Bearer ")
                .or_else(|| s.strip_prefix("bearer "))
        })
        .map(|s| s.to_owned())
}

/// Build the persisted, row-addressed report from this pass's validation,
/// lint, and matcher results. Every row from `1..=total_rows` lands in
/// exactly one of `valid_rows`/`row_errors` (the validation loop above
/// guarantees it), so this reconstructs a complete per-row outcome without a
/// third pass over the raw rows. `lint_findings` and `classifications` only
/// ever have entries for rows already in `valid_rows`; lint is advisory
/// (appends findings, never flips `valid` to `false`). `classifications` is
/// borrowed, not drained — the caller still needs it afterward to run apply.
fn build_report_rows(
    total_rows: usize,
    valid_rows: &[(usize, CreatePassportRequest)],
    row_errors: &[ErrorEntry],
    mut lint_findings: HashMap<usize, Vec<RowFinding>>,
    classifications: &HashMap<usize, Classification>,
) -> Vec<ReportRow> {
    let valid_row_nums: std::collections::HashSet<usize> =
        valid_rows.iter().map(|(n, _)| *n).collect();
    let mut findings_by_row: HashMap<usize, Vec<RowFinding>> = HashMap::new();
    for e in row_errors {
        findings_by_row.entry(e.row).or_default().push(RowFinding {
            kind: FindingKind::Validation,
            field: e.field.clone(),
            message: e.message.clone(),
            severity: None,
        });
    }
    (1..=total_rows)
        .map(|row| {
            let mut findings = findings_by_row.remove(&row).unwrap_or_default();
            if let Some(mut lint) = lint_findings.remove(&row) {
                findings.append(&mut lint);
            }
            for finding in &mut findings {
                // As in `complete_job`: a message can quote the cell, and one NUL would
                // lose the whole report.
                finding.message = finding.message.replace('\0', "\\0");
            }
            let classification = classifications.get(&row);
            ReportRow {
                row,
                valid: valid_row_nums.contains(&row),
                action: classification.map(|c| c.action),
                existing_passport_id: classification.and_then(|c| c.existing_id.clone()),
                findings,
            }
        })
        .collect()
}

fn batch_result_into_entries(
    result: BatchResult,
) -> (Vec<CreatedEntry>, Vec<UpdatedEntry>, Vec<ErrorEntry>) {
    let created = result
        .created
        .into_iter()
        .map(|c| CreatedEntry {
            row: c.row,
            passport_id: c.passport_id,
            status: "draft".into(),
        })
        .collect();

    let updated = result
        .updated
        .into_iter()
        .map(|u| UpdatedEntry {
            row: u.row,
            passport_id: u.passport_id,
        })
        .collect();

    let errors = result
        .errors
        .into_iter()
        .map(|e| ErrorEntry {
            row: e.row,
            field: e.field,
            message: e.message,
        })
        .collect();

    (created, updated, errors)
}

#[cfg(test)]
mod tests {
    use std::io::Write;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::time::Duration;

    use axum::{Router, body::Body, extract::FromRequest, http::Request};
    use dpp_common::idempotency::{
        Claim, ClaimToken, IdempotencyError, IdempotencyStore, RequestKey, Settled, StoredResponse,
    };
    use tower::ServiceExt;

    use crate::{
        domain::import_report::{FindingKind, ImportMode},
        domain::matcher::RowAction,
        infra::{job_store::InMemoryJobStore, job_store::JobStatus, vault_client::VaultHttpClient},
        state::AppState,
    };

    /// A real Ed25519-free GTIN with a valid checksum (shared elsewhere in this
    /// codebase as the canonical "known good" test fixture) — reused across every
    /// row here since row-level validation runs a real mod-10 checksum, not just a
    /// length check.
    const VALID_GTIN: &str = "09506000134352";
    const BATTERY_CSV_HEADER: &str = "productName,gtin,batchId,manufacturerName,manufacturerCountry,batteryChemistry,nominalVoltageV,nominalCapacityAh,expectedLifetimeCycles,co2ePerUnitKg,batteryType,placedOnMarketDate";

    fn battery_csv_row(gtin: &str) -> String {
        format!(
            "EV Battery 48V,{gtin},BATCH-1,Acme Energy,DE,LFP,48.0,100.0,3000,85.4,industrial,2027-02-18"
        )
    }

    fn battery_csv(num_rows: usize) -> String {
        let mut s = String::from(BATTERY_CSV_HEADER);
        s.push('\n');
        for _ in 0..num_rows {
            s.push_str(&battery_csv_row(VALID_GTIN));
            s.push('\n');
        }
        s
    }

    /// Hand-builds a `multipart/form-data` body — no request-side multipart
    /// builder is available as a dependency here.
    fn multipart_body(
        boundary: &str,
        filename: &str,
        file_contents: &str,
        mode: Option<&str>,
    ) -> Vec<u8> {
        let mut body = String::new();
        body.push_str(&format!("--{boundary}\r\n"));
        body.push_str(&format!(
            "Content-Disposition: form-data; name=\"file\"; filename=\"{filename}\"\r\n"
        ));
        body.push_str("Content-Type: text/csv\r\n\r\n");
        body.push_str(file_contents);
        body.push_str("\r\n");
        if let Some(m) = mode {
            body.push_str(&format!("--{boundary}\r\n"));
            body.push_str("Content-Disposition: form-data; name=\"mode\"\r\n\r\n");
            body.push_str(m);
            body.push_str("\r\n");
        }
        body.push_str(&format!("--{boundary}--\r\n"));
        body.into_bytes()
    }

    /// Byte-oriented sibling of `multipart_body` — that one builds the body as
    /// a `String`, which can't carry a binary XLSX payload (it isn't valid
    /// UTF-8). Used only by the XLSX-parity test.
    fn multipart_body_bytes(
        boundary: &str,
        filename: &str,
        file_bytes: &[u8],
        content_type: &str,
        mode: Option<&str>,
    ) -> Vec<u8> {
        let mut body = Vec::new();
        body.extend_from_slice(format!("--{boundary}\r\n").as_bytes());
        body.extend_from_slice(
            format!("Content-Disposition: form-data; name=\"file\"; filename=\"{filename}\"\r\n")
                .as_bytes(),
        );
        body.extend_from_slice(format!("Content-Type: {content_type}\r\n\r\n").as_bytes());
        body.extend_from_slice(file_bytes);
        body.extend_from_slice(b"\r\n");
        if let Some(m) = mode {
            body.extend_from_slice(format!("--{boundary}\r\n").as_bytes());
            body.extend_from_slice(b"Content-Disposition: form-data; name=\"mode\"\r\n\r\n");
            body.extend_from_slice(m.as_bytes());
            body.extend_from_slice(b"\r\n");
        }
        body.extend_from_slice(format!("--{boundary}--\r\n").as_bytes());
        body
    }

    /// 0-based column index -> spreadsheet column letters (`0` -> `A`, `25` ->
    /// `Z`, `26` -> `AA`, ...). Only ever called with single digits here (10
    /// battery columns), but written as the general bijective base-26 rule
    /// rather than hardcoding `A`..`J`.
    fn column_letter(mut idx: usize) -> String {
        let mut letters = Vec::new();
        idx += 1;
        while idx > 0 {
            let rem = (idx - 1) % 26;
            letters.push(b'A' + rem as u8);
            idx = (idx - 1) / 26;
        }
        letters.reverse();
        String::from_utf8(letters).unwrap()
    }

    /// Build a minimal, valid XLSX workbook (single sheet, every cell an
    /// inline string) from the exact same comma-separated row text the CSV
    /// tests already build — so the XLSX and CSV paths are proven against
    /// byte-identical row content, not two fixtures written by hand that only
    /// look equivalent. No `sharedStrings.xml`/`styles.xml` (both optional to
    /// calamine); the five parts here are the ones it actually reads.
    fn build_xlsx_from_csv(csv_text: &str) -> Vec<u8> {
        let mut sheet_data = String::new();
        for (r, line) in csv_text.lines().filter(|l| !l.is_empty()).enumerate() {
            let row_num = r + 1;
            sheet_data.push_str(&format!(r#"<row r="{row_num}">"#));
            for (c, value) in line.split(',').enumerate() {
                let col = column_letter(c);
                let escaped = value
                    .replace('&', "&amp;")
                    .replace('<', "&lt;")
                    .replace('>', "&gt;");
                sheet_data.push_str(&format!(
                    r#"<c r="{col}{row_num}" t="inlineStr"><is><t>{escaped}</t></is></c>"#
                ));
            }
            sheet_data.push_str("</row>");
        }

        let worksheet = format!(
            r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData>{sheet_data}</sheetData></worksheet>"#
        );

        const CONTENT_TYPES: &str = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/><Override PartName="/xl/worksheets/sheet1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/></Types>"#;

        const ROOT_RELS: &str = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/></Relationships>"#;

        const WORKBOOK: &str = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets><sheet name="Sheet1" sheetId="1" r:id="rId1"/></sheets></workbook>"#;

        const WORKBOOK_RELS: &str = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/></Relationships>"#;

        let mut buf = Vec::new();
        {
            let mut zw = zip::ZipWriter::new(std::io::Cursor::new(&mut buf));
            // See `xlsx_parser`'s fixture builder: zip 8 made `FileOptions`
            // generic, so the inferring alias is `SimpleFileOptions`.
            let opts = zip::write::SimpleFileOptions::default()
                .compression_method(zip::CompressionMethod::Stored);
            zw.start_file("[Content_Types].xml", opts).unwrap();
            zw.write_all(CONTENT_TYPES.as_bytes()).unwrap();
            zw.start_file("_rels/.rels", opts).unwrap();
            zw.write_all(ROOT_RELS.as_bytes()).unwrap();
            zw.start_file("xl/workbook.xml", opts).unwrap();
            zw.write_all(WORKBOOK.as_bytes()).unwrap();
            zw.start_file("xl/_rels/workbook.xml.rels", opts).unwrap();
            zw.write_all(WORKBOOK_RELS.as_bytes()).unwrap();
            zw.start_file("xl/worksheets/sheet1.xml", opts).unwrap();
            zw.write_all(worksheet.as_bytes()).unwrap();
            zw.finish().unwrap();
        }
        buf
    }

    fn import_request(product_group: &str, body: Vec<u8>) -> Request<Body> {
        Request::builder()
            .method("POST")
            .uri(format!("/api/v1/import/{product_group}"))
            .header("authorization", "Bearer test-token")
            .header("content-type", "multipart/form-data; boundary=X")
            .body(Body::from(body))
            .unwrap()
    }

    async fn response_json(resp: axum::response::Response) -> serde_json::Value {
        let bytes = axum::body::to_bytes(resp.into_body(), 10 * 1024 * 1024)
            .await
            .unwrap();
        serde_json::from_slice(&bytes).unwrap()
    }

    /// A mock vault: `GET /api/v1/dpps` answers `verify_token`, `POST /api/v1/dpp`
    /// answers `create_passport` (and remembers what it created), `GET
    /// /api/v1/dpp/by-identity` answers the matcher's lookup against whatever
    /// has been created or directly seeded. This module is testing
    /// `import_file`'s own logic (parsing, validation, sync/async dispatch,
    /// matching), not `run_batch`'s retry behaviour (covered separately at the
    /// vault-client level).
    mod mock_vault {
        use axum::{
            Json, Router,
            extract::{Path, Query, State},
            http::StatusCode,
            response::{IntoResponse, Response},
            routing::{get, post, put},
        };
        use std::sync::Arc;
        use std::sync::Mutex;
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

        pub(super) struct State_ {
            /// Whether the vault accepts the token it is asked to verify. Open by
            /// default; `false` makes it answer `401`.
            pub(super) accepts_tokens: AtomicBool,
            /// The scope `whoami` reports for an accepted token. `admin` by
            /// default.
            pub(super) scope: Mutex<&'static str>,
            /// The `x-request-id` of every call, in order.
            pub(super) request_ids: Mutex<Vec<Option<String>>>,
            pub(super) create_hits: AtomicUsize,
            pub(super) update_hits: AtomicUsize,
            /// `pub(super)` so tests can flip a created passport to `active`
            /// directly — `create_handler` only ever produces `draft`.
            pub(super) passports: Mutex<Vec<serde_json::Value>>,
            /// Open by default. Set to `false` and every create waits until it
            /// is set to `true`, which holds an import mid-run.
            pub(super) gate: tokio::sync::watch::Sender<bool>,
        }

        impl Default for State_ {
            fn default() -> Self {
                Self {
                    accepts_tokens: AtomicBool::new(true),
                    scope: Mutex::new("admin"),
                    request_ids: Mutex::default(),
                    create_hits: AtomicUsize::default(),
                    update_hits: AtomicUsize::default(),
                    passports: Mutex::default(),
                    gate: tokio::sync::watch::channel(true).0,
                }
            }
        }

        async fn verify_handler(State(state): State<Arc<State_>>) -> Response {
            if !state.accepts_tokens.load(Ordering::SeqCst) {
                return StatusCode::UNAUTHORIZED.into_response();
            }
            (StatusCode::OK, Json(serde_json::json!({"items": []}))).into_response()
        }

        /// The scope the mock grants: admission asks for it to decide write access.
        async fn whoami_handler(State(state): State<Arc<State_>>) -> Response {
            if !state.accepts_tokens.load(Ordering::SeqCst) {
                return StatusCode::UNAUTHORIZED.into_response();
            }
            let scope = *state.scope.lock().unwrap();
            (
                StatusCode::OK,
                Json(serde_json::json!({"userId": "api-key", "scope": scope})),
            )
                .into_response()
        }

        async fn create_handler(
            State(state): State<Arc<State_>>,
            Json(mut body): Json<serde_json::Value>,
        ) -> Response {
            let mut open = state.gate.subscribe();
            let _ = open.wait_for(|open| *open).await;
            let n = state.create_hits.fetch_add(1, Ordering::SeqCst) + 1;
            let id = format!("pp-{n}");
            body["id"] = serde_json::json!(id);
            body["status"] = serde_json::json!("draft");
            state.passports.lock().unwrap().push(body.clone());
            (StatusCode::CREATED, Json(body)).into_response()
        }

        /// Shallow merge-patch onto the matched passport, matching the real
        /// vault's `PUT /api/v1/dpp/{dppId}` semantics.
        async fn update_handler(
            State(state): State<Arc<State_>>,
            Path(id): Path<String>,
            Json(body): Json<serde_json::Value>,
        ) -> Response {
            state.update_hits.fetch_add(1, Ordering::SeqCst);
            let mut passports = state.passports.lock().unwrap();
            let Some(existing) = passports
                .iter_mut()
                .find(|p| p.get("id").and_then(|v| v.as_str()) == Some(id.as_str()))
            else {
                return (
                    StatusCode::NOT_FOUND,
                    Json(serde_json::json!({"detail": "not found"})),
                )
                    .into_response();
            };
            if let (Some(existing_obj), Some(body_obj)) =
                (existing.as_object_mut(), body.as_object())
            {
                for (k, v) in body_obj {
                    existing_obj.insert(k.clone(), v.clone());
                }
            }
            (StatusCode::OK, Json(existing.clone())).into_response()
        }

        #[derive(serde::Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct IdentityParams {
            product_group: String,
            identifier: String,
            #[serde(default)]
            batch_id: Option<String>,
        }

        async fn find_by_identity_handler(
            State(state): State<Arc<State_>>,
            Query(q): Query<IdentityParams>,
        ) -> Response {
            let found = state
                .passports
                .lock()
                .unwrap()
                .iter()
                .find(|p| {
                    p.get("productGroupData")
                        .and_then(|sd| sd.get("productGroup"))
                        .and_then(|s| s.as_str())
                        == Some(q.product_group.as_str())
                        // A CSV import carries a GTIN, so every passport this
                        // double holds is identified under scheme 1.
                        && p.get("productGroupData")
                            .and_then(|sd| sd.get("productIdentifier"))
                            .and_then(|id| id.get("gtin"))
                            .and_then(|g| g.as_str())
                            == Some(q.identifier.as_str())
                        && p.get("batchId").and_then(|b| b.as_str()) == q.batch_id.as_deref()
                })
                .cloned();
            match found {
                Some(p) => (StatusCode::OK, Json(p)).into_response(),
                None => (
                    StatusCode::NOT_FOUND,
                    Json(serde_json::json!({"detail": "no passport matches that identity"})),
                )
                    .into_response(),
            }
        }

        async fn note_id(
            State(state): State<Arc<State_>>,
            request: axum::extract::Request,
            next: axum::middleware::Next,
        ) -> Response {
            let id = request
                .headers()
                .get("x-request-id")
                .and_then(|v| v.to_str().ok())
                .map(str::to_owned);
            state.request_ids.lock().unwrap().push(id);
            next.run(request).await
        }

        pub(super) async fn spawn() -> (String, Arc<State_>) {
            let state = Arc::new(State_::default());
            let app = Router::new()
                .route("/api/v1/dpps", get(verify_handler))
                .route("/api/v1/whoami", get(whoami_handler))
                .route("/api/v1/dpp", post(create_handler))
                .route("/api/v1/dpp/by-identity", get(find_by_identity_handler))
                .route("/api/v1/dpp/{id}", put(update_handler))
                .layer(axum::middleware::from_fn_with_state(state.clone(), note_id))
                .with_state(state.clone());
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            tokio::spawn(async move {
                axum::serve(listener, app).await.unwrap();
            });
            (format!("http://{addr}"), state)
        }
    }

    async fn live_vault_state() -> (AppState, Arc<mock_vault::State_>) {
        let (base_url, mock_state) = mock_vault::spawn().await;
        let state = AppState {
            vault_client: Arc::new(VaultHttpClient::new(&base_url)),
            job_store: Arc::new(InMemoryJobStore::new()),
            batch_concurrency: 4,
            import_slots: Arc::new(tokio::sync::Semaphore::new(2)),
            events: Arc::new(dpp_common::event::NoOpEventBus),
            idempotency: None,
        };
        (state, mock_state)
    }

    fn build_router(state: AppState) -> Router {
        crate::router::build(state)
    }

    /// Every call an import makes to the vault carries the import's id, whether the
    /// batch runs while the upload waits or after it is answered, so that what
    /// the vault logs, audits and sends for the rows is found under it.
    #[tokio::test]
    async fn an_imports_calls_to_the_vault_carry_its_request_id() {
        // 101 rows is past the point where the batch runs as a job.
        for rows in [1, 101] {
            let (state, mock) = live_vault_state().await;
            let app = build_router(state);
            let body = multipart_body("X", "battery.csv", &battery_csv(rows), None);
            let mut request = import_request("battery", body);
            request
                .headers_mut()
                .insert("x-request-id", "import-1".parse().unwrap());
            app.oneshot(request).await.unwrap();

            tokio::time::timeout(Duration::from_secs(10), async {
                while mock.create_hits.load(Ordering::SeqCst) < rows {
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
            })
            .await
            .expect("every row reaches the vault");

            let ids = mock.request_ids.lock().unwrap();
            assert!(ids.len() > rows, "{rows} rows made {} calls", ids.len());
            assert!(
                ids.iter().all(|id| id.as_deref() == Some("import-1")),
                "{rows} rows: {ids:?}"
            );
        }
    }

    #[tokio::test]
    async fn sync_import_creates_passports_for_valid_rows() {
        let (state, mock) = live_vault_state().await;
        let app = build_router(state);

        let body = multipart_body("X", "battery.csv", &battery_csv(3), None);
        let resp = app.oneshot(import_request("battery", body)).await.unwrap();
        assert_eq!(resp.status(), axum::http::StatusCode::OK);

        let json = response_json(resp).await;
        assert_eq!(json["totalRows"], 3);
        assert_eq!(json["successCount"], 3);
        assert_eq!(json["errorCount"], 0);
        assert_eq!(mock.create_hits.load(Ordering::SeqCst), 3);
    }

    /// A battery placed from 18 August 2027 reaches the vault with the placing
    /// date and the operator's declaration, which is what core needs to publish
    /// it. Whether it publishes is the node suite's question, against the real
    /// vault.
    #[tokio::test]
    async fn a_battery_placed_from_the_due_diligence_date_is_created_with_its_declaration() {
        let (state, mock) = live_vault_state().await;
        let app = build_router(state);

        let csv = format!(
            "productName,gtin,batchId,manufacturerName,manufacturerCountry,batteryChemistry,\
             nominalVoltageV,nominalCapacityAh,expectedLifetimeCycles,co2ePerUnitKg,batteryType,\
             placedOnMarketDate,dueDiligenceUrl,dueDiligenceOperatorScope\n\
             EV Battery 48V,{VALID_GTIN},BATCH-1,Acme Energy,DE,LFP,48.0,100.0,3000,85.4,ev,\
             2027-09-01,https://acme.example/due-diligence/ACME-1,belowTurnoverThreshold\n"
        );
        let body = multipart_body("X", "battery.csv", &csv, None);
        let resp = app.oneshot(import_request("battery", body)).await.unwrap();
        assert_eq!(resp.status(), axum::http::StatusCode::OK);
        let json = response_json(resp).await;
        assert_eq!(json["errorCount"], 0, "{json}");

        let passports = mock.passports.lock().unwrap();
        let sent = passports
            .first()
            .expect("the vault was asked to create one");
        assert_eq!(sent["placedOnMarketDate"], "2027-09-01");
        assert_eq!(
            sent["productGroupData"]["dueDiligenceUrl"],
            "https://acme.example/due-diligence/ACME-1"
        );
        assert_eq!(
            sent["productGroupData"]["dueDiligenceOperatorScope"],
            "belowTurnoverThreshold"
        );
    }

    #[tokio::test]
    async fn dry_run_validates_without_creating_anything() {
        let (state, mock) = live_vault_state().await;
        let app = build_router(state);

        let body = multipart_body("X", "battery.csv", &battery_csv(2), Some("dry_run"));
        let resp = app.oneshot(import_request("battery", body)).await.unwrap();
        assert_eq!(resp.status(), axum::http::StatusCode::OK);

        let json = response_json(resp).await;
        assert_eq!(json["successCount"], 0);
        assert_eq!(json["created"].as_array().unwrap().len(), 0);
        assert_eq!(
            mock.create_hits.load(Ordering::SeqCst),
            0,
            "dry run must never call the vault"
        );
    }

    #[tokio::test]
    async fn dry_run_counts_rejected_rows_with_multiple_field_errors_once() {
        let (state, mock) = live_vault_state().await;
        let app = build_router(state);
        let csv = format!(
            "{BATTERY_CSV_HEADER},batteryStatus\n{},waste\n",
            battery_csv_row("not-a-gtin")
        );

        let body = multipart_body("X", "battery.csv", &csv, Some("dry_run"));
        let resp = app.oneshot(import_request("battery", body)).await.unwrap();
        assert_eq!(resp.status(), axum::http::StatusCode::OK);

        let json = response_json(resp).await;
        assert_eq!(json["totalRows"], 1, "{json}");
        assert_eq!(json["errorCount"], 1, "{json}");
        assert_eq!(json["errors"].as_array().unwrap().len(), 2, "{json}");
        assert_eq!(json["errors"][0]["field"], "gtin", "{json}");
        assert_eq!(json["errors"][1]["field"], "batteryStatus", "{json}");
        assert_eq!(mock.create_hits.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn battery_waste_status_is_row_addressed_on_import_dry_run() {
        let (state, mock) = live_vault_state().await;
        let app = build_router(state);
        let csv = format!(
            "{BATTERY_CSV_HEADER},batteryStatus\n{},waste\n",
            battery_csv_row(VALID_GTIN)
        );

        let body = multipart_body("X", "battery.csv", &csv, Some("dry_run"));
        let resp = app.oneshot(import_request("battery", body)).await.unwrap();
        assert_eq!(resp.status(), axum::http::StatusCode::OK);

        let json = response_json(resp).await;
        assert_eq!(json["totalRows"], 1, "{json}");
        assert_eq!(json["errorCount"], 1, "{json}");
        assert_eq!(json["errors"][0]["row"], 1, "{json}");
        assert_eq!(json["errors"][0]["field"], "batteryStatus", "{json}");
        assert!(
            json["errors"][0]["message"]
                .as_str()
                .unwrap_or_default()
                .contains("wasteHandover"),
            "{json}"
        );
        assert_eq!(mock.create_hits.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn battery_waste_status_is_row_addressed_on_import_apply() {
        let (state, mock) = live_vault_state().await;
        let app = build_router(state);
        let csv = format!(
            "{BATTERY_CSV_HEADER},batteryStatus\n{},waste\n",
            battery_csv_row(VALID_GTIN)
        );

        let body = multipart_body("X", "battery.csv", &csv, None);
        let resp = app.oneshot(import_request("battery", body)).await.unwrap();
        assert_eq!(resp.status(), axum::http::StatusCode::OK);

        let json = response_json(resp).await;
        assert_eq!(json["totalRows"], 1, "{json}");
        assert_eq!(json["errorCount"], 1, "{json}");
        assert_eq!(json["errors"][0]["row"], 1, "{json}");
        assert_eq!(json["errors"][0]["field"], "batteryStatus", "{json}");
        assert!(
            json["errors"][0]["message"]
                .as_str()
                .unwrap_or_default()
                .contains("wasteHandover"),
            "{json}"
        );
        assert_eq!(mock.create_hits.load(Ordering::SeqCst), 0);
    }

    /// GS1 mod-10 check digit for a 13-digit data prefix — lets tests mint
    /// several distinct, individually valid GTIN-14s (battery's row
    /// validator runs a real checksum, not just a length check).
    fn nth_valid_gtin(n: u32) -> String {
        let data13 = format!("{n:013}");
        let digits: Vec<u8> = data13.bytes().map(|b| b - b'0').collect();
        let check = dpp_domain::gs1_check_digit(&digits);
        format!("{data13}{check}")
    }

    /// Golden CSV pair — S3's own gate: dry-run names every action correctly
    /// with zero writes, against real prior state (created through the same
    /// import path, not hand-built fixtures).
    #[tokio::test]
    async fn golden_csv_pair_classifies_every_action_correctly() {
        let (state, mock) = live_vault_state().await;
        let job_store = state.job_store.clone();
        let app = build_router(state);

        let unchanged_gtin = nth_valid_gtin(1);
        let edited_gtin = nth_valid_gtin(2);
        let published_gtin = nth_valid_gtin(3);
        let new_gtin = nth_valid_gtin(4);

        fn row(product_name: &str, gtin: &str, batch: &str) -> String {
            format!(
                "{product_name},{gtin},{batch},Acme Energy,DE,LFP,48.0,100.0,3000,85.4,industrial,2027-02-18"
            )
        }

        // ── "v1 sheet": apply-mode import creates three draft passports ──────
        let mut v1 = String::from(BATTERY_CSV_HEADER);
        v1.push('\n');
        v1.push_str(&row("Steady Battery", &unchanged_gtin, "BATCH-1"));
        v1.push('\n');
        v1.push_str(&row("Original Name", &edited_gtin, "BATCH-2"));
        v1.push('\n');
        v1.push_str(&row("Published Original", &published_gtin, "BATCH-3"));
        v1.push('\n');

        let body = multipart_body("X", "v1.csv", &v1, None);
        let resp = app
            .clone()
            .oneshot(import_request("battery", body))
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            axum::http::StatusCode::OK,
            "v1 import must succeed"
        );
        assert_eq!(mock.create_hits.load(Ordering::SeqCst), 3);

        // Simulate that BATCH-3 was published since the v1 import.
        {
            let mut passports = mock.passports.lock().unwrap();
            let published = passports
                .iter_mut()
                .find(|p| {
                    p["productGroupData"]["productIdentifier"]["gtin"].as_str()
                        == Some(published_gtin.as_str())
                })
                .expect("BATCH-3 passport must exist after v1 import");
            published["status"] = serde_json::json!("active");
        }

        // ── "v2 sheet": one unchanged, one edited, one conflicting-published,
        //    one brand new ────────────────────────────────────────────────
        let mut v2 = String::from(BATTERY_CSV_HEADER);
        v2.push('\n');
        v2.push_str(&row("Steady Battery", &unchanged_gtin, "BATCH-1")); // identical
        v2.push('\n');
        v2.push_str(&row("Edited Name", &edited_gtin, "BATCH-2")); // draft, changed
        v2.push('\n');
        v2.push_str(&row("Published Edited", &published_gtin, "BATCH-3")); // published, changed
        v2.push('\n');
        v2.push_str(&row("Brand New Battery", &new_gtin, "BATCH-4")); // no match
        v2.push('\n');

        let body = multipart_body("X", "v2.csv", &v2, Some("dry_run"));
        let resp = app.oneshot(import_request("battery", body)).await.unwrap();
        assert_eq!(resp.status(), axum::http::StatusCode::OK);
        assert_eq!(
            mock.create_hits.load(Ordering::SeqCst),
            3,
            "dry run must not create anything — v1's 3 creates must be the only ones"
        );

        let json = response_json(resp).await;
        let job_id = uuid::Uuid::parse_str(json["jobId"].as_str().unwrap()).unwrap();
        let job = job_store
            .get(job_id)
            .await
            .expect("v2 job must be retrievable");
        let report = job.report.expect("v2 report must be persisted");
        assert_eq!(report.rows.len(), 4, "one report row per v2 row");

        assert_eq!(
            report.rows[0].action,
            Some(RowAction::Unchanged),
            "identical content against a draft match must be Unchanged"
        );
        assert_eq!(
            report.rows[1].action,
            Some(RowAction::UpdateDraft),
            "changed content against a draft match must be UpdateDraft"
        );
        assert_eq!(
            report.rows[2].action,
            Some(RowAction::ConflictPublished),
            "changed content against a published match must be ConflictPublished, never mutated"
        );
        assert_eq!(
            report.rows[3].action,
            Some(RowAction::Create),
            "no existing match must be Create"
        );
    }

    /// S5's own gate: apply acts on the matcher's classification instead of
    /// unconditionally creating — same v1/v2 setup as the golden pair, but
    /// "v2" runs in apply mode and asserts the actual vault calls made.
    #[tokio::test]
    async fn apply_acts_on_classification_instead_of_always_creating() {
        let (state, mock) = live_vault_state().await;
        let job_store = state.job_store.clone();
        let app = build_router(state);

        let unchanged_gtin = nth_valid_gtin(11);
        let edited_gtin = nth_valid_gtin(12);
        let published_gtin = nth_valid_gtin(13);
        let new_gtin = nth_valid_gtin(14);

        fn row(product_name: &str, gtin: &str, batch: &str) -> String {
            format!(
                "{product_name},{gtin},{batch},Acme Energy,DE,LFP,48.0,100.0,3000,85.4,industrial,2027-02-18"
            )
        }

        let mut v1 = String::from(BATTERY_CSV_HEADER);
        v1.push('\n');
        v1.push_str(&row("Steady Battery", &unchanged_gtin, "BATCH-1"));
        v1.push('\n');
        v1.push_str(&row("Original Name", &edited_gtin, "BATCH-2"));
        v1.push('\n');
        v1.push_str(&row("Published Original", &published_gtin, "BATCH-3"));
        v1.push('\n');

        let body = multipart_body("X", "v1.csv", &v1, None);
        let resp = app
            .clone()
            .oneshot(import_request("battery", body))
            .await
            .unwrap();
        assert_eq!(resp.status(), axum::http::StatusCode::OK);
        assert_eq!(mock.create_hits.load(Ordering::SeqCst), 3);

        {
            let mut passports = mock.passports.lock().unwrap();
            let published = passports
                .iter_mut()
                .find(|p| {
                    p["productGroupData"]["productIdentifier"]["gtin"].as_str()
                        == Some(published_gtin.as_str())
                })
                .expect("BATCH-3 passport must exist after v1 import");
            published["status"] = serde_json::json!("active");
        }

        let mut v2 = String::from(BATTERY_CSV_HEADER);
        v2.push('\n');
        v2.push_str(&row("Steady Battery", &unchanged_gtin, "BATCH-1")); // identical
        v2.push('\n');
        v2.push_str(&row("Edited Name", &edited_gtin, "BATCH-2")); // draft, changed
        v2.push('\n');
        v2.push_str(&row("Published Edited", &published_gtin, "BATCH-3")); // published, changed
        v2.push('\n');
        v2.push_str(&row("Brand New Battery", &new_gtin, "BATCH-4")); // no match
        v2.push('\n');

        // Apply mode this time (mode omitted — apply is the default).
        let body = multipart_body("X", "v2.csv", &v2, None);
        let resp = app
            .clone()
            .oneshot(import_request("battery", body))
            .await
            .unwrap();
        assert_eq!(resp.status(), axum::http::StatusCode::OK);

        let json = response_json(resp).await;
        assert_eq!(json["totalRows"], 4);
        assert_eq!(json["errorCount"], 0);
        assert_eq!(
            json["successCount"], 4,
            "no row errored — created/updated/unchanged/conflict all count as success"
        );
        assert_eq!(
            json["created"].as_array().unwrap().len(),
            1,
            "only the brand-new row should be created"
        );
        assert_eq!(
            json["updated"].as_array().unwrap().len(),
            1,
            "only the edited-draft row should be updated"
        );

        assert_eq!(
            mock.create_hits.load(Ordering::SeqCst),
            4,
            "v1's 3 creates plus exactly 1 new create from v2 — not 4 more"
        );
        assert_eq!(
            mock.update_hits.load(Ordering::SeqCst),
            1,
            "exactly one PUT — the edited draft row — unchanged and conflict rows must never call update"
        );

        // ── S6: re-submit the identical v2 sheet a third time ────────────────
        // Proves idempotence through a real state transition, not just against
        // a hand-set fixture: BATCH-2 and BATCH-4 were just mutated by the call
        // above, so this checks the matcher correctly treats its own prior
        // output as the new baseline, not that "unchanged rows stay unchanged"
        // (already covered by the golden pair and by BATCH-1 above).
        let body = multipart_body("X", "v2.csv", &v2, None);
        let resp = app.oneshot(import_request("battery", body)).await.unwrap();
        assert_eq!(resp.status(), axum::http::StatusCode::OK);

        let json = response_json(resp).await;
        assert_eq!(
            json["created"].as_array().unwrap().len(),
            0,
            "re-applying the same sheet must create nothing new"
        );
        assert_eq!(
            json["updated"].as_array().unwrap().len(),
            0,
            "re-applying the same sheet must update nothing — BATCH-2 is now identical to its own draft"
        );
        assert_eq!(
            mock.create_hits.load(Ordering::SeqCst),
            4,
            "zero additional creates on re-apply"
        );
        assert_eq!(
            mock.update_hits.load(Ordering::SeqCst),
            1,
            "zero additional updates on re-apply"
        );

        let job_id = uuid::Uuid::parse_str(json["jobId"].as_str().unwrap()).unwrap();
        let report = job_store
            .get(job_id)
            .await
            .expect("third-call job must be retrievable")
            .report
            .expect("third-call report must be persisted");
        assert_eq!(
            report.rows[0].action,
            Some(RowAction::Unchanged),
            "BATCH-1 was already unchanged and stays that way"
        );
        assert_eq!(
            report.rows[1].action,
            Some(RowAction::Unchanged),
            "BATCH-2's prior update is now the baseline — re-submitting it must read as Unchanged, not UpdateDraft again"
        );
        assert_eq!(
            report.rows[2].action,
            Some(RowAction::ConflictPublished),
            "BATCH-3 never resolves itself — the published passport was never mutated, so this conflict recurs on every resubmission"
        );
        assert_eq!(
            report.rows[3].action,
            Some(RowAction::Unchanged),
            "BATCH-4's prior create is now the baseline — re-submitting it must read as Unchanged, not Create again"
        );
    }

    /// S7's own gate: the XLSX parser must feed the exact same downstream
    /// pipeline as CSV. Same v1/v2 golden pair as S3's own gate, but "v2" is
    /// uploaded as a hand-built XLSX workbook (`build_xlsx_from_csv`) instead
    /// of CSV text, asserting the matcher classifies every row identically.
    #[tokio::test]
    async fn xlsx_upload_classifies_identically_to_the_csv_golden_pair() {
        let (state, mock) = live_vault_state().await;
        let job_store = state.job_store.clone();
        let app = build_router(state);

        let unchanged_gtin = nth_valid_gtin(21);
        let edited_gtin = nth_valid_gtin(22);
        let published_gtin = nth_valid_gtin(23);
        let new_gtin = nth_valid_gtin(24);

        fn row(product_name: &str, gtin: &str, batch: &str) -> String {
            format!(
                "{product_name},{gtin},{batch},Acme Energy,DE,LFP,48.0,100.0,3000,85.4,industrial,2027-02-18"
            )
        }

        let mut v1 = String::from(BATTERY_CSV_HEADER);
        v1.push('\n');
        v1.push_str(&row("Steady Battery", &unchanged_gtin, "BATCH-1"));
        v1.push('\n');
        v1.push_str(&row("Original Name", &edited_gtin, "BATCH-2"));
        v1.push('\n');
        v1.push_str(&row("Published Original", &published_gtin, "BATCH-3"));
        v1.push('\n');

        let body = multipart_body("X", "v1.csv", &v1, None);
        let resp = app
            .clone()
            .oneshot(import_request("battery", body))
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            axum::http::StatusCode::OK,
            "v1 import must succeed"
        );
        assert_eq!(mock.create_hits.load(Ordering::SeqCst), 3);

        // Simulate that BATCH-3 was published since the v1 import.
        {
            let mut passports = mock.passports.lock().unwrap();
            let published = passports
                .iter_mut()
                .find(|p| {
                    p["productGroupData"]["productIdentifier"]["gtin"].as_str()
                        == Some(published_gtin.as_str())
                })
                .expect("BATCH-3 passport must exist after v1 import");
            published["status"] = serde_json::json!("active");
        }

        let mut v2 = String::from(BATTERY_CSV_HEADER);
        v2.push('\n');
        v2.push_str(&row("Steady Battery", &unchanged_gtin, "BATCH-1")); // identical
        v2.push('\n');
        v2.push_str(&row("Edited Name", &edited_gtin, "BATCH-2")); // draft, changed
        v2.push('\n');
        v2.push_str(&row("Published Edited", &published_gtin, "BATCH-3")); // published, changed
        v2.push('\n');
        v2.push_str(&row("Brand New Battery", &new_gtin, "BATCH-4")); // no match
        v2.push('\n');

        // Same v2 row content as the CSV golden pair, byte-sourced from the
        // same string, but encoded as a real XLSX workbook — proves the
        // parser front-end doesn't change the matcher's behaviour, not just
        // that XLSX "parses" in isolation (that's xlsx_parser's own tests).
        let xlsx_bytes = build_xlsx_from_csv(&v2);
        let body = multipart_body_bytes(
            "X",
            "v2.xlsx",
            &xlsx_bytes,
            "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
            Some("dry_run"),
        );
        let resp = app.oneshot(import_request("battery", body)).await.unwrap();
        assert_eq!(resp.status(), axum::http::StatusCode::OK);
        assert_eq!(
            mock.create_hits.load(Ordering::SeqCst),
            3,
            "dry run must not create anything, XLSX or not — v1's 3 creates must be the only ones"
        );

        let json = response_json(resp).await;
        let job_id = uuid::Uuid::parse_str(json["jobId"].as_str().unwrap()).unwrap();
        let job = job_store
            .get(job_id)
            .await
            .expect("xlsx job must be retrievable");
        let report = job.report.expect("xlsx report must be persisted");
        assert_eq!(report.rows.len(), 4, "one report row per xlsx row");

        assert_eq!(
            report.rows[0].action,
            Some(RowAction::Unchanged),
            "identical content against a draft match must be Unchanged, same as CSV"
        );
        assert_eq!(
            report.rows[1].action,
            Some(RowAction::UpdateDraft),
            "changed content against a draft match must be UpdateDraft, same as CSV"
        );
        assert_eq!(
            report.rows[2].action,
            Some(RowAction::ConflictPublished),
            "changed content against a published match must be ConflictPublished, same as CSV"
        );
        assert_eq!(
            report.rows[3].action,
            Some(RowAction::Create),
            "no existing match must be Create, same as CSV"
        );
    }

    #[tokio::test]
    async fn sync_apply_persists_a_retrievable_report() {
        let (state, _mock) = live_vault_state().await;
        let job_store = state.job_store.clone();
        let app = build_router(state);

        let mut csv = String::from(BATTERY_CSV_HEADER);
        csv.push('\n');
        csv.push_str(&battery_csv_row(VALID_GTIN));
        csv.push('\n');
        // GTIN too short — fails the row-level checksum/length check.
        // Carries a valid `batteryType` so the bad GTIN stays the only defect —
        // the assertions below count errors, and a second one would pass the test
        // for the wrong reason.
        csv.push_str(
            "EV Battery Bad,1234,BATCH-2,Acme Energy,DE,LFP,48.0,100.0,3000,85.4,industrial,2027-02-18\n",
        );

        let body = multipart_body("X", "battery.csv", &csv, None);
        let resp = app.oneshot(import_request("battery", body)).await.unwrap();
        assert_eq!(resp.status(), axum::http::StatusCode::OK);
        let json = response_json(resp).await;
        let job_id = uuid::Uuid::parse_str(json["jobId"].as_str().unwrap()).unwrap();

        let job = job_store
            .get(job_id)
            .await
            .expect("job must be retrievable");
        assert!(matches!(job.status, JobStatus::Completed));
        let report = job.report.expect("report must be persisted");
        assert!(matches!(report.mode, ImportMode::Apply));
        assert_eq!(report.product_group.as_deref(), Some("battery"));
        assert_eq!(report.rows.len(), 2, "one report row per input row");
        assert!(report.rows[0].valid);
        assert!(!report.rows[1].valid);
        assert_eq!(report.rows[1].findings[0].field, "gtin");
    }

    #[tokio::test]
    async fn dry_run_persists_a_retrievable_report() {
        let (state, _mock) = live_vault_state().await;
        let job_store = state.job_store.clone();
        let app = build_router(state);

        let body = multipart_body("X", "battery.csv", &battery_csv(2), Some("dry_run"));
        let resp = app.oneshot(import_request("battery", body)).await.unwrap();
        let json = response_json(resp).await;
        let job_id = uuid::Uuid::parse_str(json["jobId"].as_str().unwrap()).unwrap();

        let job = job_store
            .get(job_id)
            .await
            .expect("job must be retrievable");
        let report = job.report.expect("report must be persisted");
        assert!(matches!(report.mode, ImportMode::DryRun));
        assert_eq!(report.rows.len(), 2);
        assert!(report.rows.iter().all(|r| r.valid));
    }

    /// The answer is complete without the job, so the caller gets it, and the log says why the
    /// job still looks unfinished.
    #[tokio::test]
    async fn a_dry_run_whose_job_cannot_be_completed_answers_and_says_so_in_the_log() {
        let (mut state, _mock) = live_vault_state().await;
        state.job_store = Arc::new(super::job_outcome_tests::CannotComplete(
            InMemoryJobStore::new(),
        ));
        #[derive(Clone, Default)]
        struct Log(Arc<std::sync::Mutex<Vec<u8>>>);
        impl std::io::Write for Log {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(bytes);
                Ok(bytes.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let log = Log::default();
        let writer = log.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_writer(move || writer.clone())
            .finish();
        let logging = tracing::subscriber::set_default(subscriber);

        let body = multipart_body("X", "battery.csv", &battery_csv(2), Some("dry_run"));
        let resp = build_router(state)
            .oneshot(import_request("battery", body))
            .await
            .unwrap();
        drop(logging);

        assert_eq!(resp.status(), axum::http::StatusCode::OK);
        let json = response_json(resp).await;
        assert_eq!(
            (&json["totalRows"], &json["errorCount"]),
            (&2.into(), &0.into())
        );
        let log = String::from_utf8(log.0.lock().unwrap().clone()).expect("text");
        assert!(log.contains("could not be marked completed"), "{log}");
        assert!(log.contains("the database went away"), "{log}");
    }

    #[tokio::test]
    async fn dry_run_surfaces_lint_findings_alongside_validation() {
        let (state, mock) = live_vault_state().await;
        let job_store = state.job_store.clone();
        let app = build_router(state);

        // repairScore >= 8 with neither disassemblyInstructions nor
        // sparePartsAvailable=true triggers textile.repair_score_high_without_support
        // (dpp-rules::lint::textile) — and the CSV path never sets either of
        // those two fields, so this is a deterministic, always-firing trigger.
        let header = "productName,gtin,batchId,manufacturerName,manufacturerCountry,fibreComposition,countryOfOrigin,careInstructions,chemicalComplianceStandard,recycledContentPct,repairScore,carbonFootprintKgCo2e";
        let row = format!(
            "Organic Cotton Tee,{VALID_GTIN},BATCH-T-1,EcoWear,BD,\"[{{\"\"fibre\"\":\"\"cotton\"\",\"\"pct\"\":100}}]\",BD,30C wash,OEKO-TEX 100,,9.0,"
        );
        let csv = format!("{header}\n{row}\n");

        let body = multipart_body("X", "textile.csv", &csv, Some("dry_run"));
        let resp = app.oneshot(import_request("textile", body)).await.unwrap();
        assert_eq!(resp.status(), axum::http::StatusCode::OK);
        let json = response_json(resp).await;
        let job_id = uuid::Uuid::parse_str(json["jobId"].as_str().unwrap()).unwrap();

        let job = job_store
            .get(job_id)
            .await
            .expect("job must be retrievable");
        let report = job.report.expect("report must be persisted");
        assert_eq!(report.rows.len(), 1);
        assert!(
            report.rows[0].valid,
            "a lint finding is advisory — it must not block the row"
        );
        let lint = report.rows[0]
            .findings
            .iter()
            .find(|f| matches!(f.kind, FindingKind::Lint))
            .expect("lint finding must surface in the dry-run report");
        assert_eq!(lint.field, "repairScore");
        assert_eq!(
            mock.create_hits.load(Ordering::SeqCst),
            0,
            "dry run must never call the vault"
        );
    }

    /// The `404` is the handler's, so it is answered to a caller admission has
    /// let through. An unauthenticated caller gets `401` first, whatever the
    /// product group (`an_unknown_product_group_does_not_reveal_itself_to_an_unauthenticated_caller`).
    #[tokio::test]
    async fn an_unknown_product_group_is_refused_with_404_and_writes_nothing() {
        let (state, mock) = live_vault_state().await;
        let app = build_router(state);

        let body = multipart_body("X", "x.csv", "a,b\n1,2\n", None);
        let resp = app
            .oneshot(import_request("not-a-real-product_group", body))
            .await
            .unwrap();
        assert_eq!(resp.status(), axum::http::StatusCode::NOT_FOUND);
        assert_eq!(mock.create_hits.load(Ordering::SeqCst), 0);
    }

    /// Admission runs ahead of the handler's product group check, so a request
    /// the vault does not recognise is told so, not which groups exist.
    #[tokio::test]
    async fn an_unknown_product_group_does_not_reveal_itself_to_an_unauthenticated_caller() {
        let (state, mock) = live_vault_state().await;
        mock.accepts_tokens.store(false, Ordering::SeqCst);
        let app = build_router(state);

        let body = multipart_body("X", "x.csv", "a,b\n1,2\n", None);
        let resp = app
            .oneshot(import_request("not-a-real-product_group", body))
            .await
            .unwrap();
        assert_eq!(resp.status(), axum::http::StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn missing_file_field_is_rejected() {
        let (state, _mock) = live_vault_state().await;
        let app = build_router(state);

        let body =
            "--X\r\nContent-Disposition: form-data; name=\"dry_run\"\r\n\r\ntrue\r\n--X--\r\n"
                .to_owned()
                .into_bytes();
        let resp = app.oneshot(import_request("battery", body)).await.unwrap();
        assert_eq!(resp.status(), axum::http::StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn invalid_row_reports_error_and_lets_valid_rows_through() {
        let (state, mock) = live_vault_state().await;
        let app = build_router(state);

        let mut csv = String::from(BATTERY_CSV_HEADER);
        csv.push('\n');
        csv.push_str(&battery_csv_row(VALID_GTIN));
        csv.push('\n');
        // GTIN too short — fails the row-level checksum/length check.
        // Carries a valid `batteryType` so the bad GTIN stays the only defect —
        // the assertions below count errors, and a second one would pass the test
        // for the wrong reason.
        csv.push_str(
            "EV Battery Bad,1234,BATCH-2,Acme Energy,DE,LFP,48.0,100.0,3000,85.4,industrial,2027-02-18\n",
        );

        let body = multipart_body("X", "battery.csv", &csv, None);
        let resp = app.oneshot(import_request("battery", body)).await.unwrap();
        assert_eq!(resp.status(), axum::http::StatusCode::OK);

        let json = response_json(resp).await;
        assert_eq!(json["successCount"], 1);
        assert_eq!(json["errorCount"], 1);
        assert_eq!(json["errors"][0]["field"], "gtin");
        assert_eq!(mock.create_hits.load(Ordering::SeqCst), 1);
    }

    /// Rows are created concurrently, so two that state one serial under one GTIN
    /// could both pass the vault's uniqueness check and print one label for two
    /// passports. The repeat is refused as a row error naming the column and the
    /// first row, and only the first row reaches the vault.
    #[tokio::test]
    async fn a_carrier_serial_repeated_in_one_file_is_a_row_error() {
        let (state, mock) = live_vault_state().await;
        let app = build_router(state);

        let mut csv = format!("{BATTERY_CSV_HEADER},carrierSerial\n");
        for batch in ["BATCH-1", "BATCH-2"] {
            csv.push_str(&format!(
                "EV Battery 48V,{VALID_GTIN},{batch},Acme Energy,DE,LFP,48.0,100.0,3000,85.4,\
                 industrial,2027-02-18,SN-1\n"
            ));
        }
        // The same serial under another GTIN is another product's label.
        csv.push_str(
            "EV Battery 48V,01234567890128,BATCH-1,Acme Energy,DE,LFP,48.0,100.0,3000,85.4,\
             industrial,2027-02-18,SN-1\n",
        );

        let body = multipart_body("X", "battery.csv", &csv, None);
        let resp = app.oneshot(import_request("battery", body)).await.unwrap();
        assert_eq!(resp.status(), axum::http::StatusCode::OK);

        let json = response_json(resp).await;
        assert_eq!(json["errorCount"], 1, "{json}");
        assert_eq!(json["errors"][0]["row"], 2, "{json}");
        assert_eq!(json["errors"][0]["field"], "carrierSerial", "{json}");
        assert!(
            json["errors"][0]["message"]
                .as_str()
                .is_some_and(|m| m.contains("row 1")),
            "the refusal names the row that stated it first: {json}"
        );
        assert_eq!(mock.create_hits.load(Ordering::SeqCst), 2);
    }

    /// A row can fail more than one check, and every existing fixture fails at
    /// most one — which is why `success_count: total_rows - all_errors.len()`
    /// survived. With two errors on one row of two, that subtraction is `2 - 3`,
    /// and `usize` wraps in release builds rather than panicking, so the API
    /// reported roughly `usize::MAX` successes.
    #[tokio::test]
    async fn a_row_failing_two_checks_does_not_underflow_the_success_count() {
        let (state, _mock) = live_vault_state().await;
        let app = build_router(state);

        let mut csv = String::from(BATTERY_CSV_HEADER);
        csv.push('\n');
        csv.push_str(&battery_csv_row(VALID_GTIN));
        csv.push('\n');
        // Two defects on one row: the GTIN is too short *and* the battery type
        // is not one Annex VI Part A recognises.
        csv.push_str(
            "EV Battery Bad,1234,BATCH-2,Acme Energy,DE,LFP,48.0,100.0,3000,85.4,banana\n",
        );

        let body = multipart_body("X", "battery.csv", &csv, None);
        let resp = app.oneshot(import_request("battery", body)).await.unwrap();
        assert_eq!(resp.status(), axum::http::StatusCode::OK);

        let json = response_json(resp).await;
        assert!(
            json["errors"].as_array().unwrap().len() >= 2,
            "this fixture must produce more errors than the row count to be the \
             regression it claims: {json}"
        );
        assert_eq!(json["totalRows"], 2, "{json}");
        // One row in, one row out — counted per row, not per error entry.
        assert_eq!(json["successCount"], 1, "{json}");
        assert_eq!(json["errorCount"], 1, "{json}");
    }

    #[tokio::test]
    async fn async_path_processes_the_job_in_the_background() {
        let (state, mock) = live_vault_state().await;
        let app = build_router(state.clone());

        // SYNC_THRESHOLD is 100 — 101 valid rows forces the async path.
        let body = multipart_body("X", "battery.csv", &battery_csv(101), None);
        let resp = app.oneshot(import_request("battery", body)).await.unwrap();
        assert_eq!(resp.status(), axum::http::StatusCode::ACCEPTED);

        let json = response_json(resp).await;
        assert_eq!(json["status"], "queued");
        assert_eq!(json["totalRows"], 101);
        let job_id = uuid::Uuid::parse_str(json["jobId"].as_str().unwrap()).unwrap();

        let job = tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                if let Some(job) = state.job_store.get(job_id).await
                    && matches!(job.status, JobStatus::Completed)
                {
                    return job;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("import job must complete within 10s");

        let result = job.result.expect("completed job must carry a result");
        assert_eq!(result.created.len(), 101);
        assert_eq!(mock.create_hits.load(Ordering::SeqCst), 101);
    }

    /// A job's result is what `odal passport import` prints and counts. A row that
    /// validation refused before the batch has to be in it, or a file with a bad
    /// row reads as imported whole once it is large enough to run as a job.
    #[tokio::test]
    async fn a_job_result_lists_the_rows_refused_before_the_batch() {
        let (state, mock) = live_vault_state().await;
        let app = build_router(state.clone());

        let mut csv = battery_csv(101);
        csv.push_str(&battery_csv_row("123"));
        csv.push('\n');
        let body = multipart_body("X", "battery.csv", &csv, None);
        let resp = app.oneshot(import_request("battery", body)).await.unwrap();
        assert_eq!(resp.status(), axum::http::StatusCode::ACCEPTED);
        let json = response_json(resp).await;
        let job_id = uuid::Uuid::parse_str(json["jobId"].as_str().unwrap()).unwrap();

        let job = tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                if let Some(job) = state.job_store.get(job_id).await
                    && matches!(job.status, JobStatus::Completed)
                {
                    return job;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("import job must complete within 10s");

        let result = job.result.expect("completed job must carry a result");
        assert_eq!(result.created.len(), 101);
        assert_eq!(mock.create_hits.load(Ordering::SeqCst), 101);
        assert!(!result.errors.is_empty(), "row 102 is not in the result");
        assert!(
            result.errors.iter().all(|e| e.row == 102),
            "{:?}",
            result.errors
        );
    }

    /// 🚨 With every slot taken the import is refused before its body is read,
    /// and told when to come back. The vault is never called.
    #[tokio::test]
    async fn an_import_is_refused_when_no_slot_is_free() {
        let (mut state, mock) = live_vault_state().await;
        state.import_slots = Arc::new(tokio::sync::Semaphore::new(1));
        let _taken = state.import_slots.clone().try_acquire_owned().unwrap();
        let app = build_router(state);

        let body = multipart_body("X", "battery.csv", &battery_csv(1), None);
        let resp = app.oneshot(import_request("battery", body)).await.unwrap();

        assert_eq!(resp.status(), axum::http::StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(
            resp.headers()["retry-after"],
            crate::admission::IMPORT_BUSY_RETRY_AFTER_SECS
        );
        assert_eq!(mock.create_hits.load(Ordering::SeqCst), 0);
    }

    /// The slot goes back when a synchronous import returns, so one import
    /// does not lock the node for the next.
    #[tokio::test]
    async fn a_finished_import_gives_its_slot_back() {
        let (mut state, _mock) = live_vault_state().await;
        state.import_slots = Arc::new(tokio::sync::Semaphore::new(1));
        let slots = state.import_slots.clone();
        let app = build_router(state);

        for _ in 0..2 {
            let body = multipart_body("X", "battery.csv", &battery_csv(1), None);
            let resp = app
                .clone()
                .oneshot(import_request("battery", body))
                .await
                .unwrap();
            assert_eq!(resp.status(), axum::http::StatusCode::OK);
            assert_eq!(slots.available_permits(), 1);
        }
    }

    /// 🚨 The `202` is not the end of an import: the background job still
    /// writes rows, so it keeps the slot until it is done. Releasing at the
    /// `202` would let the cap protect nothing for any import over the
    /// synchronous threshold.
    #[tokio::test]
    async fn an_async_job_keeps_its_slot_until_it_finishes() {
        let (mut state, mock) = live_vault_state().await;
        state.import_slots = Arc::new(tokio::sync::Semaphore::new(1));
        let slots = state.import_slots.clone();
        let app = build_router(state.clone());

        mock.gate.send_replace(false);
        let body = multipart_body("X", "battery.csv", &battery_csv(101), None);
        let resp = app
            .clone()
            .oneshot(import_request("battery", body))
            .await
            .unwrap();
        assert_eq!(resp.status(), axum::http::StatusCode::ACCEPTED);
        let json = response_json(resp).await;
        let job_id = uuid::Uuid::parse_str(json["jobId"].as_str().unwrap()).unwrap();

        // The job is running, held at its first create.
        assert_eq!(slots.available_permits(), 0);
        let body = multipart_body("X", "battery.csv", &battery_csv(1), None);
        let second = app.oneshot(import_request("battery", body)).await.unwrap();
        assert_eq!(second.status(), axum::http::StatusCode::TOO_MANY_REQUESTS);

        mock.gate.send_replace(true);
        tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                let done = state
                    .job_store
                    .get(job_id)
                    .await
                    .is_some_and(|job| matches!(job.status, JobStatus::Completed));
                if done && slots.available_permits() == 1 {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("the job must finish and give its slot back within 10s");
    }

    /// 🚨 The slot is held while the upload is read, so a caller that sends its
    /// headers and some of the body and then stops must not keep it: the read
    /// has a deadline, and giving up hands the slot back.
    #[tokio::test]
    async fn a_stalled_upload_gives_its_slot_back() {
        use futures::StreamExt;

        let (mut state, mock) = live_vault_state().await;
        state.import_slots = Arc::new(tokio::sync::Semaphore::new(1));
        let slots = state.import_slots.clone();
        let app = build_router(state);

        // The first half of a valid upload, then nothing, ever.
        let full = multipart_body("X", "battery.csv", &battery_csv(1), None);
        let first_half = axum::body::Bytes::from(full[..full.len() / 2].to_vec());
        let stalled = futures::stream::once(async move { Ok::<_, std::io::Error>(first_half) })
            .chain(futures::stream::pending());
        let (parts, _) = import_request("battery", Vec::new()).into_parts();
        let request = Request::from_parts(parts, Body::from_stream(stalled));

        let resp = tokio::time::timeout(Duration::from_secs(30), app.oneshot(request))
            .await
            .expect("the handler must give up on a stalled upload")
            .unwrap();

        assert_eq!(resp.status(), axum::http::StatusCode::BAD_REQUEST);
        assert_eq!(slots.available_permits(), 1);
        assert_eq!(mock.create_hits.load(Ordering::SeqCst), 0);
    }

    // ── Keyed imports ─────────────────────────────────────────────────────────
    //
    // A request with an `Idempotency-Key` goes through the idempotency layer,
    // which reads its body whole before the handler runs. Each test below sends
    // a request that layer would otherwise have read, and pins that it is
    // turned away first. The router is nested under `/integrator` as the node
    // does, since that is the template the policy table keys the route by.

    /// What the idempotency layer asked of its store. Every claim succeeds, so a
    /// request that reaches the layer reaches the handler.
    #[derive(Default)]
    struct CountingStore {
        claims: AtomicUsize,
        completes: AtomicUsize,
        releases: AtomicUsize,
    }

    #[async_trait::async_trait]
    impl IdempotencyStore for CountingStore {
        async fn claim(
            &self,
            _: &RequestKey,
            _: &str,
            _: Duration,
            _: Duration,
        ) -> Result<Claim, IdempotencyError> {
            self.claims.fetch_add(1, Ordering::SeqCst);
            Ok(Claim::Claimed(ClaimToken::mint()))
        }
        async fn complete(
            &self,
            _: &RequestKey,
            _: &ClaimToken,
            _: &StoredResponse,
        ) -> Result<Settled, IdempotencyError> {
            self.completes.fetch_add(1, Ordering::SeqCst);
            Ok(Settled::Applied)
        }
        async fn release(
            &self,
            _: &RequestKey,
            _: &ClaimToken,
        ) -> Result<Settled, IdempotencyError> {
            self.releases.fetch_add(1, Ordering::SeqCst);
            Ok(Settled::Applied)
        }
        async fn purge_expired(&self) -> Result<u64, IdempotencyError> {
            Ok(0)
        }
    }

    /// A keyed-import state: one slot, a store that counts, and the router as
    /// the node mounts it.
    async fn keyed_node(
        slots: usize,
    ) -> (
        Router,
        Arc<tokio::sync::Semaphore>,
        Arc<CountingStore>,
        Arc<mock_vault::State_>,
    ) {
        let (mut state, mock) = live_vault_state().await;
        state.import_slots = Arc::new(tokio::sync::Semaphore::new(slots));
        let slots = state.import_slots.clone();
        let store = Arc::new(CountingStore::default());
        state.idempotency = Some(store.clone());
        let app = Router::new().nest("/integrator", crate::router::build(state));
        (app, slots, store, mock)
    }

    fn keyed_import_request(key: &str, body: Body) -> Request<Body> {
        Request::builder()
            .method("POST")
            .uri("/integrator/api/v1/import/battery")
            .header("authorization", "Bearer test-token")
            .header("content-type", "multipart/form-data; boundary=X")
            .header("idempotency-key", key)
            .body(body)
            .unwrap()
    }

    fn keyed_csv_request(key: &str, rows: usize) -> Request<Body> {
        let body = multipart_body("X", "battery.csv", &battery_csv(rows), None);
        keyed_import_request(key, Body::from(body))
    }

    /// A body that says so if anything reads it, and then fails the read, so an
    /// ordering mistake shows as a failed assertion and not as a hang.
    fn unread_body(polled: Arc<AtomicBool>) -> Body {
        Body::from_stream(futures::stream::once(async move {
            polled.store(true, Ordering::SeqCst);
            Err::<axum::body::Bytes, std::io::Error>(std::io::Error::other(
                "this body must not be read",
            ))
        }))
    }

    /// 🚨 With every slot taken, a keyed import is refused before anything reads
    /// its body, and before the idempotency layer claims its key.
    #[tokio::test]
    async fn a_keyed_import_is_refused_with_429_before_its_body_is_read() {
        let (app, slots, store, mock) = keyed_node(1).await;
        let _taken = slots.clone().try_acquire_owned().unwrap();
        let polled = Arc::new(AtomicBool::new(false));

        let resp = app
            .oneshot(keyed_import_request("k-1", unread_body(polled.clone())))
            .await
            .unwrap();

        assert_eq!(resp.status(), axum::http::StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(
            resp.headers()["retry-after"],
            crate::admission::IMPORT_BUSY_RETRY_AFTER_SECS
        );
        assert!(!polled.load(Ordering::SeqCst), "the body was read");
        assert_eq!(store.claims.load(Ordering::SeqCst), 0);
        assert_eq!(mock.create_hits.load(Ordering::SeqCst), 0);
    }

    /// 🚨 A token the vault does not accept costs a keyed request nothing: its
    /// body is not read and its key is not claimed. The node is full here too,
    /// and the answer is still `401`, which pins the order: the token is
    /// checked before a slot is looked at.
    #[tokio::test]
    async fn an_invalid_token_on_a_keyed_import_is_refused_without_reading_the_body() {
        let (app, slots, store, mock) = keyed_node(1).await;
        let _taken = slots.clone().try_acquire_owned().unwrap();
        mock.accepts_tokens.store(false, Ordering::SeqCst);
        let polled = Arc::new(AtomicBool::new(false));

        let resp = app
            .oneshot(keyed_import_request("k-1", unread_body(polled.clone())))
            .await
            .unwrap();

        assert_eq!(resp.status(), axum::http::StatusCode::UNAUTHORIZED);
        assert!(!polled.load(Ordering::SeqCst), "the body was read");
        assert_eq!(store.claims.load(Ordering::SeqCst), 0);
        assert_eq!(mock.create_hits.load(Ordering::SeqCst), 0);
    }

    /// A valid key without write scope is refused for what it is. The row-level
    /// message used to be "Not authorised — check your Bearer token", which sent
    /// an operator to a credential that was fine; the refusal names the scope.
    #[tokio::test]
    async fn a_valid_key_without_write_scope_is_refused_by_saying_so() {
        let (app, _slots, store, mock) = keyed_node(1).await;
        *mock.scope.lock().unwrap() = "read";

        let resp = app.oneshot(keyed_csv_request("k-1", 1)).await.unwrap();

        assert_eq!(resp.status(), axum::http::StatusCode::FORBIDDEN);
        let body = response_json(resp).await;
        let detail = body["detail"].as_str().unwrap_or_default();
        assert!(detail.contains("read-only"), "{body}");
        assert!(!detail.contains("Bearer token"), "{body}");
        assert_eq!(store.claims.load(Ordering::SeqCst), 0);
        assert_eq!(mock.create_hits.load(Ordering::SeqCst), 0);
    }

    /// A busy refusal never claims the key, so there is nothing to record or
    /// replay: once a slot is free the same key runs.
    #[tokio::test]
    async fn a_keyed_import_turned_away_for_lack_of_a_slot_can_be_retried_under_its_key() {
        let (app, slots, store, mock) = keyed_node(1).await;
        let taken = slots.clone().try_acquire_owned().unwrap();

        let first = app
            .clone()
            .oneshot(keyed_csv_request("k-1", 1))
            .await
            .unwrap();
        assert_eq!(first.status(), axum::http::StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(store.claims.load(Ordering::SeqCst), 0);

        drop(taken);
        let retry = app.oneshot(keyed_csv_request("k-1", 1)).await.unwrap();

        assert_eq!(retry.status(), axum::http::StatusCode::OK);
        assert!(retry.headers().get("idempotency-replayed").is_none());
        assert_eq!(store.claims.load(Ordering::SeqCst), 1);
        assert_eq!(mock.create_hits.load(Ordering::SeqCst), 1);
    }

    /// 🚨 The slot is held while a keyed upload is read, so a caller that stops
    /// sending must not keep it. Admission reads the body under the deadline;
    /// left to the idempotency layer the read would have none, and one stalled
    /// upload would lock every other import out.
    #[tokio::test]
    async fn a_stalled_keyed_upload_gives_its_slot_back() {
        use futures::StreamExt;

        let (app, slots, store, mock) = keyed_node(1).await;

        let full = multipart_body("X", "battery.csv", &battery_csv(1), None);
        let first_half = axum::body::Bytes::from(full[..full.len() / 2].to_vec());
        let stalled = futures::stream::once(async move { Ok::<_, std::io::Error>(first_half) })
            .chain(futures::stream::pending());

        let resp = tokio::time::timeout(
            Duration::from_secs(30),
            app.oneshot(keyed_import_request("k-1", Body::from_stream(stalled))),
        )
        .await
        .expect("a stalled upload must be given up on")
        .unwrap();

        assert_eq!(resp.status(), axum::http::StatusCode::BAD_REQUEST);
        assert_eq!(slots.available_permits(), 1);
        assert_eq!(store.claims.load(Ordering::SeqCst), 0);
        assert_eq!(mock.create_hits.load(Ordering::SeqCst), 0);
    }

    /// A keyed upload over the size cap is refused where it is read, with the
    /// same `400` an unkeyed one gets, and its key is never claimed. The
    /// idempotency layer's own buffer is larger than the cap, so without this
    /// a keyed upload between the two would be read in full first.
    #[tokio::test]
    async fn an_upload_over_the_cap_is_refused_with_400_keyed_or_not() {
        let (app, slots, store, mock) = keyed_node(1).await;
        let big = "a".repeat(crate::admission::IMPORT_BODY_LIMIT);
        let body = multipart_body("X", "battery.csv", &big, None);

        let keyed = app
            .clone()
            .oneshot(keyed_import_request("k-1", Body::from(body.clone())))
            .await
            .unwrap();
        let unkeyed = Request::builder()
            .method("POST")
            .uri("/integrator/api/v1/import/battery")
            .header("authorization", "Bearer test-token")
            .header("content-type", "multipart/form-data; boundary=X")
            .body(Body::from(body))
            .unwrap();
        let unkeyed = app.oneshot(unkeyed).await.unwrap();

        assert_eq!(keyed.status(), axum::http::StatusCode::BAD_REQUEST);
        assert_eq!(unkeyed.status(), axum::http::StatusCode::BAD_REQUEST);
        assert_eq!(slots.available_permits(), 1);
        assert_eq!(store.claims.load(Ordering::SeqCst), 0);
        assert_eq!(mock.create_hits.load(Ordering::SeqCst), 0);
    }

    /// An upload between axum's own default limit for a multipart body (2 MiB)
    /// and the cap is a valid one, and is read through. Admission lets it by, so
    /// the `Multipart` extractor must not stop it: that takes the route setting
    /// its own limit, which is easy to read as redundant with the cap admission
    /// enforces and is not.
    #[tokio::test]
    async fn a_valid_upload_over_axums_default_limit_is_accepted() {
        let (state, _mock) = live_vault_state().await;
        let app = build_router(state);

        // One row whose name is long enough to take the file past 2 MiB. The row
        // is refused for it, which is beside the point: the answer is `200` only
        // if the whole body was read.
        let long_name = "x".repeat(3 * 1024 * 1024);
        let csv = format!(
            "{BATTERY_CSV_HEADER}\n{}\n",
            battery_csv_row(VALID_GTIN).replacen("EV Battery 48V", &long_name, 1)
        );
        let body = multipart_body("X", "battery.csv", &csv, None);
        assert!(body.len() > 2 * 1024 * 1024 && body.len() < crate::admission::IMPORT_BODY_LIMIT);

        let resp = app.oneshot(import_request("battery", body)).await.unwrap();

        assert_eq!(resp.status(), axum::http::StatusCode::OK);
        assert_eq!(response_json(resp).await["totalRows"], 1);
    }

    /// 🚨 A request whose `Content-Type` is no usable `multipart/form-data` is
    /// refused before it takes a slot or has its body read, as it was when the
    /// `Multipart` extractor was the only thing looking. The node is full here,
    /// and the answer is `400`, not `429`, which pins the order.
    #[tokio::test]
    async fn an_unusable_content_type_is_refused_before_a_slot_is_taken() {
        for content_type in [
            None,
            Some("text/plain"),
            Some("multipart/form-data"),
            Some("application/json; boundary=X"),
        ] {
            let (app, slots, store, mock) = keyed_node(1).await;
            let _taken = slots.clone().try_acquire_owned().unwrap();
            let polled = Arc::new(AtomicBool::new(false));

            let mut probe = Request::new(Body::empty());
            if let Some(content_type) = content_type {
                probe
                    .headers_mut()
                    .insert("content-type", content_type.parse().unwrap());
            }
            let expected_detail = axum::extract::Multipart::from_request(probe, &())
                .await
                .expect_err("an unusable content type is rejected by Multipart")
                .body_text();

            let mut request = keyed_import_request("k-1", unread_body(polled.clone()));
            request.headers_mut().remove("content-type");
            if let Some(content_type) = content_type {
                request
                    .headers_mut()
                    .insert("content-type", content_type.parse().unwrap());
            }
            let resp = app.oneshot(request).await.unwrap();

            assert_eq!(
                resp.status(),
                axum::http::StatusCode::BAD_REQUEST,
                "content-type {content_type:?}"
            );
            assert_eq!(
                resp.headers()
                    .get("content-type")
                    .and_then(|value| value.to_str().ok()),
                Some("application/problem+json"),
                "content-type {content_type:?} must be an RFC 9457 problem"
            );
            let problem = response_json(resp).await;
            assert_eq!(
                problem["detail"], expected_detail,
                "content-type {content_type:?} must preserve the Multipart rejection detail"
            );
            assert!(!polled.load(Ordering::SeqCst), "the body was read");
            assert_eq!(store.claims.load(Ordering::SeqCst), 0);
            assert_eq!(mock.create_hits.load(Ordering::SeqCst), 0);
        }
    }

    /// 🚨 The slot has to cross the idempotency layer: a keyed import over the
    /// synchronous threshold keeps it for as long as its background job runs,
    /// and gives it back when the job ends, so the `202` does not free it and
    /// nothing leaks it.
    #[tokio::test]
    async fn a_keyed_async_import_keeps_its_slot_until_its_job_ends() {
        let (app, slots, store, mock) = keyed_node(1).await;

        mock.gate.send_replace(false);
        let resp = app
            .clone()
            .oneshot(keyed_csv_request("k-1", 101))
            .await
            .unwrap();
        assert_eq!(resp.status(), axum::http::StatusCode::ACCEPTED);
        assert_eq!(store.claims.load(Ordering::SeqCst), 1);

        // The job is running, held at its first create, and the node is full.
        assert_eq!(slots.available_permits(), 0);
        let second = app
            .clone()
            .oneshot(keyed_csv_request("k-2", 1))
            .await
            .unwrap();
        assert_eq!(second.status(), axum::http::StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(store.claims.load(Ordering::SeqCst), 1);

        mock.gate.send_replace(true);
        tokio::time::timeout(Duration::from_secs(10), async {
            while slots.available_permits() != 1 {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("the job must finish and give its slot back within 10s");

        // The `202` was recorded under the key; the refusal was not.
        assert_eq!(store.completes.load(Ordering::SeqCst), 1);
        assert_eq!(store.releases.load(Ordering::SeqCst), 0);
    }

    /// A keyed synchronous import gives its slot back when it returns, and is
    /// claimed once.
    #[tokio::test]
    async fn a_finished_keyed_import_gives_its_slot_back() {
        let (app, slots, store, _mock) = keyed_node(1).await;

        let resp = app.oneshot(keyed_csv_request("k-1", 1)).await.unwrap();

        assert_eq!(resp.status(), axum::http::StatusCode::OK);
        assert_eq!(slots.available_permits(), 1);
        assert_eq!(store.claims.load(Ordering::SeqCst), 1);
        assert_eq!(store.completes.load(Ordering::SeqCst), 1);
    }

    /// The `detail` of a refusal, after checking the status it came with.
    async fn refusal_detail(
        resp: axum::response::Response,
        expected: axum::http::StatusCode,
    ) -> String {
        assert_eq!(resp.status(), expected);
        assert_eq!(
            resp.headers()
                .get("content-type")
                .and_then(|value| value.to_str().ok()),
            Some("application/problem+json"),
            "a refusal must be an RFC 9457 problem"
        );
        response_json(resp).await["detail"]
            .as_str()
            .expect("a refusal carries a detail")
            .to_owned()
    }

    #[tokio::test]
    async fn a_file_named_xlsx_that_is_not_a_workbook_is_refused_as_unprocessable() {
        let (state, mock) = live_vault_state().await;
        let app = build_router(state);

        let body = multipart_body_bytes(
            "X",
            "batteries.xlsx",
            b"this is not a zip archive",
            "application/octet-stream",
            None,
        );
        let resp = app.oneshot(import_request("battery", body)).await.unwrap();

        let detail = refusal_detail(resp, axum::http::StatusCode::UNPROCESSABLE_ENTITY).await;
        assert!(detail.starts_with("XLSX parse error"), "{detail}");
        assert_eq!(mock.create_hits.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn an_empty_csv_file_is_refused_as_unprocessable() {
        let (state, mock) = live_vault_state().await;
        let app = build_router(state);

        let body = multipart_body("X", "battery.csv", "", None);
        let resp = app.oneshot(import_request("battery", body)).await.unwrap();

        let detail = refusal_detail(resp, axum::http::StatusCode::UNPROCESSABLE_ENTITY).await;
        assert!(detail.starts_with("CSV parse error"), "{detail}");
        assert_eq!(mock.create_hits.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn a_csv_with_a_header_and_no_rows_is_refused_as_unprocessable() {
        let (state, mock) = live_vault_state().await;
        let app = build_router(state);

        let body = multipart_body("X", "battery.csv", &battery_csv(0), None);
        let resp = app.oneshot(import_request("battery", body)).await.unwrap();

        let detail = refusal_detail(resp, axum::http::StatusCode::UNPROCESSABLE_ENTITY).await;
        assert_eq!(detail, "The uploaded file contains no data rows.");
        assert_eq!(mock.create_hits.load(Ordering::SeqCst), 0);
    }

    /// The file field ends where the stream does, with no closing boundary: the
    /// multipart reader cannot say where the file stops, so the upload is refused
    /// rather than imported as far as it got.
    #[tokio::test]
    async fn an_upload_cut_off_inside_the_file_is_a_bad_request() {
        let (state, mock) = live_vault_state().await;
        let app = build_router(state);

        let body = format!(
            "--X\r\nContent-Disposition: form-data; name=\"file\"; filename=\"battery.csv\"\r\n\
             Content-Type: text/csv\r\n\r\n{}",
            battery_csv(2)
        )
        .into_bytes();
        let resp = app.oneshot(import_request("battery", body)).await.unwrap();

        let detail = refusal_detail(resp, axum::http::StatusCode::BAD_REQUEST).await;
        assert!(
            detail.starts_with("Failed to read uploaded file"),
            "{detail}"
        );
        assert_eq!(mock.create_hits.load(Ordering::SeqCst), 0);
    }

    /// A body that opens with something other than the boundary the header
    /// declared is not a multipart message at all.
    #[tokio::test]
    async fn a_body_that_is_not_multipart_is_a_bad_request() {
        let (state, mock) = live_vault_state().await;
        let app = build_router(state);

        let body = b"productName,gtin\r\nWidget,09506000134352\r\n".to_vec();
        let resp = app.oneshot(import_request("battery", body)).await.unwrap();

        let detail = refusal_detail(resp, axum::http::StatusCode::BAD_REQUEST).await;
        assert!(detail.starts_with("Multipart read error"), "{detail}");
        assert_eq!(mock.create_hits.load(Ordering::SeqCst), 0);
    }

    fn job_request(job_id: &str) -> Request<Body> {
        Request::builder()
            .method("GET")
            .uri(format!("/api/v1/imports/{job_id}"))
            .header("authorization", "Bearer test-token")
            .body(Body::empty())
            .unwrap()
    }

    #[tokio::test]
    async fn a_job_id_that_is_not_a_uuid_is_a_bad_request() {
        let (state, _mock) = live_vault_state().await;
        let app = build_router(state);

        let resp = app.oneshot(job_request("not-a-job-id")).await.unwrap();

        let detail = refusal_detail(resp, axum::http::StatusCode::BAD_REQUEST).await;
        assert_eq!(detail, "Invalid job ID format.");
    }

    #[tokio::test]
    async fn a_job_id_no_import_was_given_is_not_found() {
        let (state, _mock) = live_vault_state().await;
        let app = build_router(state);

        let resp = app
            .oneshot(job_request(&uuid::Uuid::now_v7().to_string()))
            .await
            .unwrap();

        let detail = refusal_detail(resp, axum::http::StatusCode::NOT_FOUND).await;
        assert_eq!(detail, "Job not found.");
    }
}

#[cfg(test)]
mod job_outcome_tests {
    //! What an import job's outcome records, and what it tells subscribers.

    use std::sync::Mutex;

    use async_trait::async_trait;
    use dpp_common::event::{DppEvent, EventBus, EventBusError, subjects};

    use super::*;
    use crate::domain::batch_runner::CreatedItem;
    use crate::infra::job_store::{ImportJob, InMemoryJobStore, JobStatus, JobStore};

    #[derive(Default)]
    struct RecordingBus(Mutex<Vec<DppEvent>>);

    #[async_trait]
    impl EventBus for RecordingBus {
        async fn publish(&self, event: &DppEvent) -> Result<(), EventBusError> {
            self.0.lock().unwrap().push(event.clone());
            Ok(())
        }
    }

    impl RecordingBus {
        fn only(&self) -> DppEvent {
            let events = self.0.lock().unwrap();
            assert_eq!(events.len(), 1, "expected exactly one event: {events:?}");
            events[0].clone()
        }
    }

    /// Completes nothing: the store a result, or the end of a job, cannot reach.
    pub(super) struct CannotComplete(pub(super) InMemoryJobStore);

    #[async_trait]
    impl JobStore for CannotComplete {
        async fn insert(&self, job: ImportJob) -> anyhow::Result<()> {
            self.0.insert(job).await
        }
        async fn get(&self, id: Uuid) -> Option<ImportJob> {
            self.0.get(id).await
        }
        async fn set_status(&self, _id: Uuid, _status: JobStatus) -> anyhow::Result<()> {
            anyhow::bail!("the database went away")
        }
        async fn complete(
            &self,
            _id: Uuid,
            _result: BatchResult,
            _notify: Option<WebhookEvent>,
        ) -> anyhow::Result<()> {
            anyhow::bail!("the database went away")
        }
        async fn fail(
            &self,
            id: Uuid,
            reason: String,
            notify: Option<WebhookEvent>,
        ) -> anyhow::Result<()> {
            self.0.fail(id, reason, notify).await
        }
        async fn record_report(&self, id: Uuid, report: ImportReport) -> anyhow::Result<()> {
            self.0.record_report(id, report).await
        }
        async fn unfinished(&self) -> anyhow::Result<Vec<ImportJob>> {
            self.0.unfinished().await
        }
        async fn cleanup(&self, max_age: chrono::Duration) {
            self.0.cleanup(max_age).await;
        }
    }

    async fn job(store: &dyn JobStore) -> JobSummary {
        let job_id = Uuid::now_v7();
        store
            .insert(ImportJob::new(job_id, 3))
            .await
            .expect("insert");
        JobSummary {
            job_id,
            product_group: Some("battery".into()),
            total_rows: 3,
        }
    }

    #[tokio::test]
    async fn a_batch_that_panics_ends_as_a_failed_job() {
        let store = InMemoryJobStore::new();
        let bus = RecordingBus::default();
        let summary = job(&store).await;

        let outcome = run_to_outcome(async { panic!("a row the batch could not handle") }).await;
        let reason = outcome.expect_err("a panic is an outcome, not an unwind");
        fail_job(&store, &bus, &summary, reason).await;

        assert!(matches!(
            store.get(summary.job_id).await.unwrap().status,
            JobStatus::Failed(_)
        ));
        let event = bus.only();
        assert_eq!(event.event_type, subjects::IMPORT_FAILED);
        assert_eq!(event.data["jobId"], summary.job_id.to_string());
        assert!(event.data["reason"].as_str().unwrap().contains("panicked"));
    }

    #[tokio::test]
    async fn a_finished_batch_completes_the_job_and_counts_what_it_did() {
        let store = InMemoryJobStore::new();
        let bus = RecordingBus::default();
        let summary = job(&store).await;
        let batch = BatchResult {
            created: vec![CreatedItem {
                row: 1,
                passport_id: Uuid::now_v7().to_string(),
            }],
            updated: vec![],
            errors: vec![RowError {
                row: 3,
                field: "gtin".into(),
                message: "refused by the vault".into(),
            }],
        };

        // Row 2 was refused by validation and never reached the batch.
        let refused = vec![RowError {
            row: 2,
            field: "gtin".into(),
            message: "\"12\0\" is not a GTIN".into(),
        }];
        complete_job(&store, &bus, &summary, batch, refused).await;

        let job = store.get(summary.job_id).await.unwrap();
        assert!(matches!(job.status, JobStatus::Completed));
        let errors = job.result.unwrap().errors;
        let rows: Vec<usize> = errors.iter().map(|e| e.row).collect();
        assert_eq!(rows, [2, 3], "each refused row once, in either place");
        // PostgreSQL refuses a NUL in JSON, and the whole result with it.
        assert_eq!(errors[0].message, "\"12\\0\" is not a GTIN");
        let event = bus.only();
        assert_eq!(event.event_type, subjects::IMPORT_COMPLETED);
        assert_eq!(event.data["productGroup"], "battery");
        assert_eq!(event.data["totalRows"], 3);
        assert_eq!(event.data["created"], 1);
        assert_eq!(event.data["updated"], 0);
        assert_eq!(event.data["failedRows"], 2);
    }

    #[tokio::test]
    async fn a_result_that_cannot_be_recorded_fails_the_job() {
        let store = CannotComplete(InMemoryJobStore::new());
        let bus = RecordingBus::default();
        let summary = job(&store).await;
        let batch = BatchResult {
            created: vec![],
            updated: vec![],
            errors: vec![],
        };

        complete_job(&store, &bus, &summary, batch, vec![]).await;

        assert!(matches!(
            store.get(summary.job_id).await.unwrap().status,
            JobStatus::Failed(_)
        ));
        let event = bus.only();
        assert_eq!(event.event_type, subjects::IMPORT_FAILED);
        assert!(
            event.data["reason"]
                .as_str()
                .unwrap()
                .contains("could not be recorded")
        );
    }

    /// A job as a stop leaves it, with the report a `mode` run writes before the
    /// first row is sent.
    async fn cut_off(store: &dyn JobStore, status: JobStatus, mode: Option<ImportMode>) -> Uuid {
        let job_id = job(store).await.job_id;
        if let Some(mode) = mode {
            let report = ImportReport {
                mode,
                product_group: Some("battery".into()),
                total_rows: 3,
                rows: vec![],
            };
            store.record_report(job_id, report).await.expect("report");
        }
        store.set_status(job_id, status).await.expect("status");
        job_id
    }

    #[tokio::test]
    async fn an_apply_import_a_stop_cut_off_is_failed_and_subscribers_are_told() {
        for status in [JobStatus::Queued, JobStatus::Processing] {
            let store = InMemoryJobStore::new();
            let bus = RecordingBus::default();
            let job_id = cut_off(&store, status, Some(ImportMode::Apply)).await;

            assert_eq!(end_unfinished_jobs(&store, &bus).await.unwrap(), 1);

            let JobStatus::Failed(reason) = store.get(job_id).await.unwrap().status else {
                panic!("the job is not failed");
            };
            assert!(reason.contains("the node stopped"), "{reason}");
            assert!(reason.contains("new Idempotency-Key"), "{reason}");
            let event = bus.only();
            assert_eq!(event.event_type, subjects::IMPORT_FAILED);
            assert_eq!(event.data["jobId"], job_id.to_string());
            assert_eq!(event.data["productGroup"], "battery");
            assert_eq!(event.data["totalRows"], 3);
            assert_eq!(event.data["reason"], reason);
        }
    }

    #[tokio::test]
    async fn a_dry_run_a_stop_cut_off_after_its_report_is_completed() {
        let store = InMemoryJobStore::new();
        let bus = RecordingBus::default();
        let job_id = cut_off(&store, JobStatus::Queued, Some(ImportMode::DryRun)).await;

        assert_eq!(end_unfinished_jobs(&store, &bus).await.unwrap(), 1);

        assert!(matches!(
            store.get(job_id).await.unwrap().status,
            JobStatus::Completed
        ));
        assert!(bus.0.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn a_job_a_stop_cut_off_before_its_report_is_failed_with_no_event() {
        let store = InMemoryJobStore::new();
        let bus = RecordingBus::default();
        let job_id = cut_off(&store, JobStatus::Queued, None).await;

        assert_eq!(end_unfinished_jobs(&store, &bus).await.unwrap(), 1);

        assert!(matches!(
            store.get(job_id).await.unwrap().status,
            JobStatus::Failed(_)
        ));
        assert!(bus.0.lock().unwrap().is_empty());
    }

    /// An import goes on when its report cannot be stored, and its `202` named the
    /// job. Only an apply job is ever `processing`.
    #[tokio::test]
    async fn a_running_import_whose_report_was_not_stored_still_tells_its_subscribers() {
        let store = InMemoryJobStore::new();
        let bus = RecordingBus::default();
        let job_id = cut_off(&store, JobStatus::Processing, None).await;

        assert_eq!(end_unfinished_jobs(&store, &bus).await.unwrap(), 1);

        assert!(matches!(
            store.get(job_id).await.unwrap().status,
            JobStatus::Failed(_)
        ));
        let event = bus.only();
        assert_eq!(event.data["jobId"], job_id.to_string());
        assert_eq!(event.data["productGroup"], serde_json::Value::Null);
    }

    /// PostgreSQL refuses a NUL in JSON, and the whole report with it.
    #[test]
    fn a_report_holds_no_nul_out_of_a_cell() {
        let error = ErrorEntry {
            row: 1,
            field: "gtin".into(),
            message: "\"12\0\" is not a GTIN".into(),
        };

        let rows = build_report_rows(1, &[], &[error], HashMap::new(), &HashMap::new());

        assert_eq!(rows[0].findings[0].message, "\"12\\0\" is not a GTIN");
    }

    #[tokio::test]
    async fn a_finished_job_is_left_as_it_was_at_start() {
        let store = InMemoryJobStore::new();
        let bus = RecordingBus::default();
        let completed = cut_off(&store, JobStatus::Completed, Some(ImportMode::Apply)).await;
        let failed = cut_off(&store, JobStatus::Failed("its batch panicked".into()), None).await;

        assert_eq!(end_unfinished_jobs(&store, &bus).await.unwrap(), 0);

        assert!(matches!(
            store.get(completed).await.unwrap().status,
            JobStatus::Completed
        ));
        assert!(matches!(
            store.get(failed).await.unwrap().status,
            JobStatus::Failed(reason) if reason == "its batch panicked"
        ));
        assert!(bus.0.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn a_report_of_an_earlier_release_leaves_the_product_group_null() {
        let store = InMemoryJobStore::new();
        let bus = RecordingBus::default();
        let job_id = job(&store).await.job_id;
        let report: ImportReport = serde_json::from_value(
            serde_json::json!({"mode": "apply", "totalRows": 3, "rows": []}),
        )
        .expect("a report without a product group is still read");
        store.record_report(job_id, report).await.expect("report");

        assert_eq!(end_unfinished_jobs(&store, &bus).await.unwrap(), 1);

        let event = bus.only();
        assert_eq!(
            event.data.get("productGroup"),
            Some(&serde_json::Value::Null)
        );
    }
}
