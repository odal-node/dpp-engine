//! Reading the node's trusted-list cache back into a verdict's inputs.

use super::model::UnverifiedTrustedList;
use super::verify::VerifiedTrustedList;
use dpp_types::{
    qualification::{TrustedListCoverage, TrustedListCoverageState, UncheckedTerritory},
    trust::{CachedTrustedList, TrustedListCache},
};

/// The longest a verified trusted list is relied on without being verified again.
/// Past this, the copy is treated as unverified until a refresh succeeds. The
/// value is a policy choice, not a figure from the regulation.
pub const MAX_CACHED_LIST_AGE: chrono::Duration = chrono::Duration::days(14);

/// The lists, qualification uncertainty and wire coverage from one cache read.
#[derive(Debug, Default)]
pub struct TrustedListSnapshot {
    /// Verified national lists a verdict may consult.
    pub lists: Vec<VerifiedTrustedList>,
    /// Every named territory that is not currently consultable.
    pub unchecked: Vec<UncheckedTerritory>,
    /// The public account of the same expected set and cache entries.
    pub coverage: TrustedListCoverage,
}

/// Turn a node's trusted-list cache into what [`crate::qualification::qualify`]
/// consults.
///
/// ✅ Reg. (EU) No 910/2014 Art. 22 — the lists are what Art. 32(1)(a)–(b),
/// reached for seals by Art. 40, is answered from.
///
/// 🚨 **Both halves come out together, and that is the point.** The verified
/// lists are what gets searched; the unavailable territories are what stops
/// `IssuerStanding::NotListed` overclaiming. A caller that took only the first
/// would answer "this issuer is on no list" for a perfectly qualified provider
/// in a Member State whose list could not be read, and nothing in the verdict
/// would distinguish that from a genuine miss. `TrustedListStore::load` returns
/// them together for the same reason.
///
/// A cached entry whose stored content will not deserialize is reported as
/// **unavailable**, not dropped: dropping it would make the territory *absent*,
/// and absent means the list of trusted lists never named it. The cache is this
/// node's own writing, so this should not happen — and if it does, the verdict
/// says the territory could not be consulted rather than quietly narrowing.
///
/// A verified copy older than [`MAX_CACHED_LIST_AGE`] is reported unavailable as
/// well. The list is evidence only as fresh as its verification, and a refresh
/// that keeps failing must not let a service withdrawn since then keep qualifying.
#[must_use]
pub fn from_cache(cached: &TrustedListCache) -> TrustedListSnapshot {
    from_cache_at(cached, chrono::Utc::now())
}

/// [`from_cache`] judged at `now`, so the age limit can be tested.
#[must_use]
pub fn from_cache_at(
    cached: &TrustedListCache,
    now: chrono::DateTime<chrono::Utc>,
) -> TrustedListSnapshot {
    let mut snapshot = TrustedListSnapshot::default();
    let Some(expected_territories) = &cached.expected_territories else {
        return snapshot;
    };

    for territory in expected_territories {
        let entry = cached.entries.get(territory);
        match entry {
            Some(CachedTrustedList::Verified { verified_at, .. })
                if now - *verified_at > MAX_CACHED_LIST_AGE =>
            {
                let age = (now - *verified_at).num_days();
                unavailable(
                    &mut snapshot,
                    territory,
                    format!(
                        "the cached copy was verified {age} days ago, past the {}-day limit",
                        MAX_CACHED_LIST_AGE.num_days(),
                    ),
                );
            }
            Some(CachedTrustedList::Verified {
                content, signed_by, ..
            }) => match serde_json::from_value::<UnverifiedTrustedList>(content.clone()) {
                Ok(parsed) => {
                    snapshot
                        .lists
                        .push(VerifiedTrustedList::from_store(parsed, signed_by.clone()));
                    snapshot.coverage.verified.push(territory.clone());
                }
                Err(e) => unavailable(
                    &mut snapshot,
                    territory,
                    format!("the cached copy could not be read back: {e}"),
                ),
            },
            Some(CachedTrustedList::Unavailable { reason }) => {
                unavailable(&mut snapshot, territory, reason.clone());
            }
            Some(CachedTrustedList::Pending) | None => {
                snapshot.coverage.not_yet_read.push(territory.clone());
                snapshot.unchecked.push(UncheckedTerritory {
                    territory: territory.clone(),
                    reason: "named by the verified list of trusted lists and not yet read"
                        .to_owned(),
                });
            }
        }
    }

    snapshot.coverage.state = if snapshot.coverage.not_yet_read.is_empty() {
        TrustedListCoverageState::Settled
    } else {
        TrustedListCoverageState::Filling
    };
    snapshot
}

fn unavailable(snapshot: &mut TrustedListSnapshot, territory: &str, reason: String) {
    let entry = UncheckedTerritory {
        territory: territory.to_owned(),
        reason,
    };
    snapshot.coverage.unavailable.push(entry.clone());
    snapshot.unchecked.push(entry);
}

#[cfg(test)]
#[path = "cache_tests.rs"]
mod tests;
