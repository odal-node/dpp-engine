//! Explicit retention checks and erasure of evidence bytes.

use axum::{extract::State, response::IntoResponse as _};
use chrono::{Days, NaiveDate, Utc};
use dpp_domain::{DppError, unsold_goods::EnterpriseSize};
use dpp_types::{
    DiscardRecordStore, EvidenceErasureBasis, EvidenceFileCitation, EvidenceStore,
    StoredUnsoldGoodsDisclosure, UnsoldGoodsDisclosureStore,
};
use serde::Serialize;
use uuid::Uuid;

use crate::{
    extract::Json, handlers::error::internal_error, middleware::scope::RequireAdmin,
    state::AppState,
};

/// A candidate plus the exact citations used to decide it, rechecked on erase.
#[derive(Debug, Clone)]
pub struct ErasableFile {
    /// Content-addressed hash whose bytes may be removed.
    pub sha256: String,
    /// Why the file is eligible for erasure.
    pub basis: EvidenceErasureBasis,
    /// Citations observed while calculating eligibility.
    pub citations: Vec<EvidenceFileCitation>,
}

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

/// Determine which files may be erased on `today`, using core's retention calculation.
///
/// The function takes its date explicitly so retention boundaries can be tested
/// without changing the node clock.
pub async fn find_erasable_files(
    evidence_store: &dyn EvidenceStore,
    discard_records: &dyn DiscardRecordStore,
    disclosures: &dyn UnsoldGoodsDisclosureStore,
    size: EnterpriseSize,
    today: NaiveDate,
) -> Result<Vec<ErasableFile>, DppError> {
    let files = evidence_store.list_files().await?;
    let publications = disclosures.list().await?;
    let uncited_cutoff = today
        .checked_sub_days(Days::new(7))
        .unwrap_or(NaiveDate::MIN);
    let mut erasable = Vec::new();

    for file in files {
        if file.erased_at.is_some() {
            continue;
        }
        let citations = evidence_store.citations(&file.sha256).await?;
        let basis = if citations.is_empty() {
            (file.created_at.date_naive() < uncited_cutoff).then_some(EvidenceErasureBasis::Uncited)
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
            });
        }
    }
    Ok(erasable)
}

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
        Utc::now().date_naive(),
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

/// Erase every currently eligible file, requiring an explicit admin POST.
pub async fn evidence_files_erase_handler(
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
        Utc::now().date_naive(),
    )
    .await
    {
        Ok(files) => files,
        Err(error) => return internal_error(error),
    };
    let mut erased = Vec::new();
    for file in files {
        let erasure = match state
            .evidence_store
            .erase(&file.sha256, file.basis, &file.citations)
            .await
        {
            Ok(Some(erasure)) => erasure,
            Ok(None) => continue,
            Err(error) => return internal_error(error),
        };
        erased.push(ErasedEvidenceFileView {
            sha256: file.sha256,
            basis: file.basis.as_db_value().to_owned(),
            cited_by: citation_views(&file.citations),
            erased_at: erasure.erased_at,
        });
    }
    Json(erased).into_response()
}
