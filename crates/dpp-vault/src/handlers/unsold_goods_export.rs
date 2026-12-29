//! The archive an authority asks for: a period's discard records with their documents.
//!
//! The archive is written while it is sent, and holds one document in memory at a time.
//! A document may be 25 MiB and a period may have hundreds, so an archive put together
//! first could take the memory the node serves passports with.

use std::{
    collections::HashMap,
    io::{self, BufWriter, Write},
};

use axum::{
    body::{Body, Bytes},
    extract::State,
    http::header::{CONTENT_DISPOSITION, CONTENT_TYPE},
    response::{IntoResponse as _, Response},
};
use chrono::{DateTime, NaiveDate, Utc};
use dpp_domain::{
    DppError,
    unsold_goods::{DeliveryFigure, DiscardRecord, EvidenceKind},
};
use dpp_types::EvidenceContent;
use serde::{Deserialize, Serialize};
use tokio::{runtime::Handle, sync::mpsc};
use uuid::Uuid;
use zip::{CompressionMethod, ZipWriter, write::SimpleFileOptions};

use crate::{
    handlers::error::{internal_error, validation_error},
    middleware::scope::RequireAdmin,
    state::AppState,
};
use dpp_common::{extract::Query, request_id::carry_blocking};

/// One piece of the archive as it is sent.
const CHUNK_BYTES: usize = 64 * 1024;

/// How many pieces may wait for a slow reader before the archive waits for it.
const CHUNKS_AHEAD: usize = 16;

/// Inclusive discard-date range for an authority export.
#[derive(Debug, Deserialize, Serialize)]
pub struct ExportQuery {
    /// First discard date to include.
    pub from: NaiveDate,
    /// Last discard date to include.
    pub to: NaiveDate,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct ExportManifest {
    from: NaiveDate,
    to: NaiveDate,
    generated_at: DateTime<Utc>,
    records: Vec<ExportRecord>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct ExportRecord {
    id: Uuid,
    schema_version: String,
    record: DiscardRecord,
    passport_ids: Vec<Uuid>,
    evidence: Vec<ExportEvidence>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct ExportEvidence {
    sha256: String,
    kind: EvidenceKind,
    attached_at: DateTime<Utc>,
    figure: Option<DeliveryFigure>,
    #[serde(skip_serializing_if = "Option::is_none")]
    erased_on: Option<DateTime<Utc>>,
}

/// Export the inclusive discard-date range and its distinct evidence files.
///
/// What the manifest says is read before the answer starts, so a failure there is still a
/// problem document. The documents are read as the archive is sent. A failure among them
/// breaks the answer off, and the client is left with a download that did not finish.
pub async fn discard_record_export_handler(
    State(state): State<AppState>,
    RequireAdmin(_auth): RequireAdmin,
    Query(query): Query<ExportQuery>,
) -> Response {
    if query.from > query.to {
        return validation_error("`from` must be on or before `to`.");
    }
    let manifest = match read_manifest(&state, &query).await {
        Ok(manifest) => manifest,
        Err(error) => return internal_error(error),
    };

    let (sender, mut receiver) = mpsc::channel(CHUNKS_AHEAD);
    let documents = state.evidence_store.clone();
    let runtime = Handle::current();
    tokio::task::spawn_blocking(carry_blocking(move || {
        let out = BufWriter::with_capacity(CHUNK_BYTES, ToReader(sender.clone()));
        let read = |sha256: &str| runtime.block_on(documents.get(sha256));
        if let Err(error) = write_archive(out, manifest, read) {
            tracing::warn!(%error, "a discard-record export was broken off");
            // Without this the client would take a cut archive for a whole one.
            if sender.blocking_send(Err(error)).is_err() {
                tracing::debug!("the client had left before the export broke off");
            }
        }
    }));
    let archive = Body::from_stream(futures::stream::poll_fn(move |cx| receiver.poll_recv(cx)));
    (
        [
            (CONTENT_TYPE, "application/zip".to_owned()),
            (
                CONTENT_DISPOSITION,
                format!(
                    "attachment; filename=\"discard-records-{}-{}.zip\"",
                    query.from, query.to
                ),
            ),
        ],
        archive,
    )
        .into_response()
}

/// Everything the archive says about the period, without the documents themselves.
async fn read_manifest(state: &AppState, query: &ExportQuery) -> Result<ExportManifest, DppError> {
    let stored = state
        .discard_records
        .list_between(query.from, query.to)
        .await?;
    let mut records = Vec::with_capacity(stored.len());
    let mut figures = HashMap::new();
    for record in stored {
        let mut evidence = Vec::new();
        for citation in state.discard_records.evidence_citations(record.id).await? {
            let stated = state.evidence_store.figure(&citation.sha256);
            evidence.push(ExportEvidence {
                figure: read_once(&mut figures, &citation.sha256, stated).await?,
                sha256: citation.sha256,
                kind: citation.kind,
                attached_at: citation.attached_at,
                erased_on: None,
            });
        }
        records.push(ExportRecord {
            id: record.id,
            schema_version: record.schema_version,
            record: record.record,
            passport_ids: record.passport_ids,
            evidence,
        });
    }
    Ok(ExportManifest {
        from: query.from,
        to: query.to,
        generated_at: Utc::now(),
        records,
    })
}

/// The figure of a document, read for its first citation and known for the others. One can
/// be stated while the manifest is put together, and a document has one figure in it.
async fn read_once(
    known: &mut HashMap<String, Option<DeliveryFigure>>,
    sha256: &str,
    stated: impl Future<Output = Result<Option<DeliveryFigure>, DppError>>,
) -> Result<Option<DeliveryFigure>, DppError> {
    if let Some(figure) = known.get(sha256) {
        return Ok(*figure);
    }
    let figure = stated.await?;
    known.insert(sha256.to_owned(), figure);
    Ok(figure)
}

/// Write each distinct document under its SHA-256, and the manifest after them.
///
/// Each document is read once. Every citation of it says what that reading found, so the
/// manifest names a day of erasure exactly where the archive has no document.
fn write_archive(
    out: impl Write,
    mut manifest: ExportManifest,
    read: impl Fn(&str) -> Result<Option<EvidenceContent>, DppError>,
) -> io::Result<()> {
    let options = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);
    let mut archive = ZipWriter::new_stream(out);
    let mut erased_on = HashMap::new();
    for evidence in manifest
        .records
        .iter_mut()
        .flat_map(|record| &mut record.evidence)
    {
        let sha256 = evidence.sha256.as_str();
        evidence.erased_on = match erased_on.get(sha256) {
            Some(known) => *known,
            None => {
                let content = read(sha256).map_err(io::Error::other)?;
                let found = match content {
                    Some(EvidenceContent::Held(bytes)) => {
                        archive.start_file(format!("files/{sha256}"), options)?;
                        archive.write_all(&bytes)?;
                        None
                    }
                    Some(EvidenceContent::Erased(erasure)) => Some(erasure.erased_at),
                    None => {
                        let missing = format!("evidence file {sha256} is missing");
                        return Err(io::Error::other(missing));
                    }
                };
                erased_on.insert(sha256.to_owned(), found);
                found
            }
        };
    }
    archive.start_file("manifest.json", options)?;
    serde_json::to_writer(&mut archive, &manifest)?;
    archive.finish()?.into_inner().flush()
}

/// Hands what is written to whoever reads the answer.
struct ToReader(mpsc::Sender<io::Result<Bytes>>);

impl Write for ToReader {
    fn write(&mut self, piece: &[u8]) -> io::Result<usize> {
        self.0
            .blocking_send(Ok(Bytes::copy_from_slice(piece)))
            .map_err(|_| io::Error::from(io::ErrorKind::BrokenPipe))?;
        Ok(piece.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A figure stated between two citations of a document is in neither, not in one.
    #[tokio::test]
    async fn every_citation_of_a_document_has_the_same_figure() {
        let mut known = HashMap::new();
        let stated = Some(DeliveryFigure::default());
        for (sha256, now, expected) in [
            ("a", None, None),
            ("a", stated, None),
            ("b", stated, stated),
            ("b", None, stated),
        ] {
            let figure = read_once(&mut known, sha256, async { Ok(now) })
                .await
                .expect("a figure or none");
            assert_eq!(figure, expected, "{sha256}");
        }
    }

    /// A document that is not there ends the archive with an error, and not with an
    /// archive that lacks it.
    #[test]
    fn a_missing_document_breaks_the_archive_off() {
        let sha256 = "a".repeat(64);
        let manifest = || ExportManifest {
            from: NaiveDate::MIN,
            to: NaiveDate::MAX,
            generated_at: Utc::now(),
            records: vec![ExportRecord {
                id: Uuid::nil(),
                schema_version: "1.0.0".to_owned(),
                record: serde_json::from_value(serde_json::json!({
                    "discardedOn": "2026-08-01",
                    "cnCodes": ["420300"],
                    "description": "Jackets",
                    "units": { "value": 1 },
                    "weight": { "grams": 1000 },
                    "packagingIncluded": false,
                    "treatment": "recycling",
                    "receiver": { "name": "Recycler" },
                    "reason": "damagedOrContaminated"
                }))
                .expect("a discard record"),
                passport_ids: Vec::new(),
                evidence: vec![ExportEvidence {
                    sha256: sha256.clone(),
                    kind: EvidenceKind::DeliveryDocumentation,
                    attached_at: Utc::now(),
                    figure: None,
                    erased_on: None,
                }],
            }],
        };

        let mut whole = Vec::new();
        write_archive(&mut whole, manifest(), |_| {
            Ok(Some(EvidenceContent::Held(b"a note".to_vec())))
        })
        .expect("the document is there");
        assert!(!whole.is_empty());

        let refused = write_archive(io::sink(), manifest(), |_| Ok(None))
            .expect_err("the document is missing");
        assert!(refused.to_string().contains(&sha256), "{refused}");
    }
}
