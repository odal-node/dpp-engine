//! `GET /api/v1/dpp/{dppId}/versions` — the passport's archived versions.
//!
//! ✅ COMPLIANCE-PIN: EN 18221:2026 clause 4.2 — an authenticated, authorised
//! reader can retrieve the passport as it stood at any given moment.
//!
//! 🚨 **Not `POST .../retire`**, which moves a passport to the terminal
//! `retired` lifecycle state after its retention period. That route was called
//! `/archive` and the status was `archived`, which made this route look like a
//! duplicate of something already built. It never was: this is the standard's
//! sense of the word — historical versions of a passport that is still live —
//! and it is now the only thing here that wears it.
//! `scripts/vocabulary-check.sh` keeps it that way.

use axum::{
    extract::{Extension, Path, State},
    http::StatusCode,
    response::IntoResponse,
};
use serde::Deserialize;

use crate::{
    domain::service::{StateAt, VersionAt},
    middleware::auth::AuthContext,
    state::AppState,
};
use dpp_common::extract::{Json, Query};

use super::error::{internal_error, not_found_error, parse_passport_id, validation_error};

/// `?asOf=<RFC 3339>` — which moment to reconstitute.
#[derive(Debug, Deserialize, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AsOf {
    /// The instant to answer for. Absent lists every archived version instead.
    pub as_of: Option<String>,
}

/// `GET /api/v1/dpp/{dppId}/versions` — list archived versions, or reconstitute one.
///
/// Without `asOf`, returns every archived version oldest first. With it, returns
/// the single version that was current at that instant — as a one-element array,
/// so the route answers with one shape rather than two.
///
/// # What `asOf` answers when nothing is archived for it
///
/// `404` in all cases, but **not with the same sentence**, because they are not
/// the same fact:
///
/// - the passport had not changed by then, or the moment is after its most
///   recent change — the live record is the state at that time, and the caller
///   already has a route for it;
/// - the moment is **before the passport was created**, where nothing was its
///   state, not even the live record.
///
/// 🚨 The third one is why this is not an `Option`. The store answers "the
/// earliest version that stopped being current after `at`", which for any
/// instant before the first change is the initial version — including instants
/// before the passport existed. Left alone, asking what a passport said in 1990
/// returned `200` and the initial record, asserting it existed in 1990.
///
/// # Access
///
/// Bearer, like every other operator route. The clause restricts an archived
/// attribute exactly as the same attribute is restricted in the current
/// passport, and for the operator reading its own passport those restrictions
/// are none — so the whole record is the correct answer here.
///
/// ⚠️ That equivalence is what makes this route simple, and it does **not**
/// extend to a credential-scoped reader. That reader is served by `asOf` on the
/// audience read ([`super::audience_read`]), which never runs a redaction over
/// an archived document: it serves the version's own publish-time view for the
/// caller's disclosure set, the payload the live read serves for the same
/// credential. A published passport's views are frozen when it is signed, so
/// that is the current passport's restriction on the attribute and the one the
/// version was published with at once; a policy run over the archived record
/// instead would give a body no proof covers. A version taken before the
/// passport was published has no signed view at all, and the archive holds the
/// operator's unpublished drafts: no credential reads one.
pub async fn versions_handler(
    State(state): State<AppState>,
    Extension(_auth): Extension<AuthContext>,
    Path(dpp_id): Path<String>,
    Query(query): Query<AsOf>,
) -> impl IntoResponse {
    let passport_id = match parse_passport_id(&dpp_id) {
        Ok(id) => id,
        Err(e) => return e,
    };

    match query.as_of {
        None => match state.service.versions(passport_id).await {
            Ok(versions) => (StatusCode::OK, Json(versions)).into_response(),
            Err(dpp_domain::DppError::NotFound(_)) => not_found_error("DPP not found."),
            Err(e) => internal_error(e),
        },
        Some(raw) => {
            let Ok(at) = chrono::DateTime::parse_from_rfc3339(&raw) else {
                return validation_error("asOf must be an RFC 3339 timestamp.");
            };
            let version = match state
                .service
                .state_at(passport_id, at.with_timezone(&chrono::Utc))
                .await
            {
                Ok(StateAt::Known { version, .. }) => version,
                // A moment no change has reached yet could still be stamped by
                // one, so answering it now could be contradicted later.
                Ok(StateAt::NotYet) => {
                    return validation_error(
                        "asOf must not be in the future: nothing is yet its state then.",
                    );
                }
                Err(dpp_domain::DppError::NotFound(_)) => return not_found_error("DPP not found."),
                Err(e) => return internal_error(e),
            };
            match version {
                // A one-element array, not the bare object. `200` is one shape
                // on this route whether `asOf` was given or not, so a client
                // parses the body the same way either way and the description
                // has one schema rather than a `oneOf` the caller has to
                // discriminate by recalling what it sent.
                VersionAt::Found(version) => (StatusCode::OK, Json(vec![version])).into_response(),
                VersionAt::Live => not_found_error(
                    "No archived version covers that moment — the passport had not changed by \
                     then, or the moment is after its most recent change. The live record is \
                     the state at that time.",
                ),
                // A different 404, and the wording is the whole point: the
                // sentence above would tell a caller that the live record is the
                // state at a moment when there was no record at all.
                VersionAt::BeforeItExisted => not_found_error(
                    "That moment is before this passport was created, so nothing was its state \
                     then — not the archive, and not the live record either.",
                ),
            }
        }
    }
}
