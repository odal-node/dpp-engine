//! Explicit retention checks and erasure of evidence bytes.

use std::collections::{BTreeSet, HashMap};

use axum::{extract::State, response::IntoResponse as _};
use chrono::{DateTime, NaiveDate, TimeDelta, Utc};
use dpp_domain::{DppError, unsold_goods::EnterpriseSize};
use dpp_types::{
    DiscardRecordStore, ErasableFile, EvidenceErasureBasis, EvidenceFileCitation, EvidenceStore,
    StoredUnsoldGoodsDisclosure, UnsoldGoodsDisclosureStore,
};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use dpp_common::extract::Json;

use crate::{
    handlers::error::{internal_error, validation_error},
    middleware::scope::RequireAdmin,
    state::AppState,
};

/// How long a file nothing cites is kept, for whoever is about to attach it.
const UNCITED_GRACE: TimeDelta = TimeDelta::days(7);

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct EvidenceFileCitationView {
    /// Citation source, such as `discardRecord`.
    pub source: String,
    /// Record or other source identifier that cites the file.
    pub cited_by: Uuid,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ErasableEvidenceFileView {
    /// Content-addressed hash whose bytes may be removed.
    pub sha256: String,
    /// Why the file is eligible for erasure.
    pub basis: String,
    /// The citations considered by the retention check; empty for an uncited file.
    pub cited_by: Vec<EvidenceFileCitationView>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ErasedEvidenceFileView {
    /// Content-addressed hash whose bytes were removed.
    pub sha256: String,
    /// Why the file was eligible for erasure.
    pub basis: String,
    /// The citations retained after erasure.
    pub cited_by: Vec<EvidenceFileCitationView>,
    /// When the content row was removed.
    pub erased_at: chrono::DateTime<Utc>,
}

/// The files an admin decided to erase.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct EraseEvidenceFilesRequest {
    /// Their hashes, out of the list of erasable files.
    pub sha256: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct EvidenceErasureView {
    /// The named files whose bytes are gone, by this request or an earlier one.
    pub erased: Vec<ErasedEvidenceFileView>,
    /// The named files that may not be erased, or that the node does not know.
    pub kept: Vec<String>,
}

/// Determine which files may be erased at `now`, using core's retention calculation.
///
/// The function takes its time explicitly so retention boundaries can be tested
/// without changing the node clock.
pub async fn find_erasable_files(
    evidence_store: &dyn EvidenceStore,
    discard_records: &dyn DiscardRecordStore,
    disclosures: &dyn UnsoldGoodsDisclosureStore,
    size: EnterpriseSize,
    now: DateTime<Utc>,
) -> Result<Vec<ErasableFile>, DppError> {
    let today = now.date_naive();
    let files = evidence_store.list_files().await?;
    let publications = disclosures.list().await?;
    let mut erasable = Vec::new();

    for file in files {
        if file.erased_at.is_some() {
            continue;
        }
        let citations = evidence_store.citations(&file.sha256).await?;
        let basis = if citations.is_empty() {
            (now - file.created_at > UNCITED_GRACE).then_some(EvidenceErasureBasis::Uncited)
        } else if citations
            .iter()
            .all(|citation| citation.source == "discardRecord")
        {
            let mut all_keep_until_passed = true;
            for citation in &citations {
                let record = discard_records
                    .get(citation.cited_by)
                    .await?
                    .ok_or_else(|| {
                        DppError::Internal(format!(
                            "evidence citation references missing discard record {}",
                            citation.cited_by
                        ))
                    })?;
                let disclosed_on =
                    latest_disclosure_date(&publications, record.record.discarded_on);
                if !record
                    .record
                    .keep_until(size, disclosed_on)
                    .permits_deletion_on(today)
                {
                    all_keep_until_passed = false;
                    break;
                }
            }
            all_keep_until_passed.then_some(EvidenceErasureBasis::KeepUntilPassed)
        } else {
            None
        };

        if let Some(basis) = basis {
            erasable.push(ErasableFile {
                sha256: file.sha256,
                basis,
                citations,
                publications: publications.len(),
            });
        }
    }
    Ok(erasable)
}

/// The day of the latest disclosure of the year `discarded_on` is in.
///
/// The latest day and not the latest version: every version is a disclosure that was
/// made, and its documents are kept for five years after it. A correction that states an
/// earlier day therefore never lets a document go sooner.
fn latest_disclosure_date(
    publications: &[StoredUnsoldGoodsDisclosure],
    discarded_on: NaiveDate,
) -> Option<NaiveDate> {
    publications
        .iter()
        .filter(|publication| {
            publication.financial_year.start <= discarded_on
                && discarded_on <= publication.financial_year.end
        })
        .map(|publication| publication.published_on)
        .max()
}

fn citation_views(citations: &[EvidenceFileCitation]) -> Vec<EvidenceFileCitationView> {
    citations
        .iter()
        .map(|citation| EvidenceFileCitationView {
            source: citation.source.clone(),
            cited_by: citation.cited_by,
        })
        .collect()
}

/// List all evidence files whose bytes may be erased by an explicit admin action.
pub async fn evidence_files_erasable_handler(
    State(state): State<AppState>,
    RequireAdmin(_auth): RequireAdmin,
) -> axum::response::Response {
    let size = match state.service.enterprise_size().await {
        Ok(size) => size,
        Err(error) => return internal_error(error),
    };
    let files = match find_erasable_files(
        state.evidence_store.as_ref(),
        state.discard_records.as_ref(),
        state.unsold_goods_disclosures.as_ref(),
        size,
        Utc::now(),
    )
    .await
    {
        Ok(files) => files,
        Err(error) => return internal_error(error),
    };
    Json(
        files
            .iter()
            .map(|file| ErasableEvidenceFileView {
                sha256: file.sha256.clone(),
                basis: file.basis.as_db_value().to_owned(),
                cited_by: citation_views(&file.citations),
            })
            .collect::<Vec<_>>(),
    )
    .into_response()
}

/// Erase the files the request names, those of them that may be erased.
///
/// The caller names them so that nothing goes which nobody looked at: a file that became
/// erasable after the list was read is not in the request.
pub async fn evidence_files_erase_handler(
    State(state): State<AppState>,
    RequireAdmin(_auth): RequireAdmin,
    Json(request): Json<EraseEvidenceFilesRequest>,
) -> axum::response::Response {
    if request.sha256.is_empty() {
        return validation_error("`sha256` has to name at least one file.");
    }
    let size = match state.service.enterprise_size().await {
        Ok(size) => size,
        Err(error) => return internal_error(error),
    };
    let erasable: HashMap<_, _> = match find_erasable_files(
        state.evidence_store.as_ref(),
        state.discard_records.as_ref(),
        state.unsold_goods_disclosures.as_ref(),
        size,
        Utc::now(),
    )
    .await
    {
        Ok(files) => files
            .into_iter()
            .map(|file| (file.sha256.clone(), file))
            .collect(),
        Err(error) => return internal_error(error),
    };
    let mut answer = EvidenceErasureView {
        erased: Vec::new(),
        kept: Vec::new(),
    };
    for sha256 in request.sha256.into_iter().collect::<BTreeSet<_>>() {
        match erase_named(
            state.evidence_store.as_ref(),
            &sha256,
            erasable.get(&sha256),
        )
        .await
        {
            Ok(Some(erased)) => answer.erased.push(erased),
            Ok(None) => answer.kept.push(sha256),
            Err(error) => return internal_error(error),
        }
    }
    Json(answer).into_response()
}

/// The erasure of one file, made now or earlier. A request whose answer was lost can be
/// sent again and is told of everything it erased.
async fn erase_named(
    store: &dyn EvidenceStore,
    sha256: &str,
    erasable: Option<&ErasableFile>,
) -> Result<Option<ErasedEvidenceFileView>, DppError> {
    let made_now = match erasable {
        Some(file) => store.erase(file).await?,
        None => None,
    };
    let erasure = match made_now {
        Some(erasure) => Some(erasure),
        None => store.erasure(sha256).await?,
    };
    let Some(erasure) = erasure else {
        return Ok(None);
    };
    Ok(Some(ErasedEvidenceFileView {
        sha256: sha256.to_owned(),
        basis: erasure.basis.as_db_value().to_owned(),
        cited_by: citation_views(&store.citations(sha256).await?),
        erased_at: erasure.erased_at,
    }))
}
