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

/// Whether a list verified at `verified_at` may still be relied on at `now`.
///
/// The one statement of the freshness rule: the cache read and every verdict
/// that holds a list call this, so the boundary cannot differ between them.
pub(crate) fn is_fresh(
    verified_at: chrono::DateTime<chrono::Utc>,
    now: chrono::DateTime<chrono::Utc>,
) -> bool {
    now - verified_at <= MAX_CACHED_LIST_AGE
}

/// Why a list verified at `verified_at` is no longer relied on.
///
/// States the instant rather than a count of days: a whole-day count rounds
/// down, so a list fourteen days and some hours old would read as "verified 14
/// days ago, past the 14-day limit".
pub(crate) fn stale_reason(verified_at: chrono::DateTime<chrono::Utc>) -> String {
    format!(
        "the cached copy was verified at {}, more than {} days ago",
        verified_at.to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
        MAX_CACHED_LIST_AGE.num_days(),
    )
}

/// The lists, qualification uncertainty and wire coverage from one cache read.
#[derive(Debug, Default)]
pub struct TrustedListSnapshot {
    /// Verified national lists a verdict may consult.
    pub lists: Vec<VerifiedTrustedList>,
    /// Every named territory that is not currently consultable: the union of
    /// `coverage.unavailable` and `coverage.not_yet_read`.
    pub unchecked: Vec<UncheckedTerritory>,
    /// The public account of the same expected set and cache entries.
    pub coverage: TrustedListCoverage,
}

/// `coverage` as it stands at `now`, for the `lists` it was published with.
///
/// A snapshot is published once and held, and a refresh that keeps failing
/// leaves it in place while its lists age past [`MAX_CACHED_LIST_AGE`]. The
/// verdict then stops consulting an expired list, so the coverage reported
/// beside it must stop calling that territory verified.
pub(crate) fn coverage_at(
    coverage: &TrustedListCoverage,
    lists: &[VerifiedTrustedList],
    now: chrono::DateTime<chrono::Utc>,
) -> TrustedListCoverage {
    let mut coverage = coverage.clone();
    for expired in lists.iter().filter_map(|list| list.unchecked_at(now)) {
        coverage
            .verified
            .retain(|territory| territory != &expired.territory);
        coverage
            .unavailable
            .retain(|entry| entry.territory != expired.territory);
        coverage.unavailable.push(expired);
    }
    coverage
        .unavailable
        .sort_by(|left, right| left.territory.cmp(&right.territory));
    coverage.settle_state();
    coverage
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
                if !is_fresh(*verified_at, now) =>
            {
                unavailable(&mut snapshot, territory, stale_reason(*verified_at));
            }
            Some(CachedTrustedList::Verified {
                content,
                signed_by,
                verified_at,
            }) => match serde_json::from_value::<UnverifiedTrustedList>(content.clone()) {
                Ok(parsed) => {
                    snapshot.lists.push(VerifiedTrustedList::from_store(
                        parsed,
                        signed_by.clone(),
                        *verified_at,
                        territory,
                    ));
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

    // The expected set is known from here on, so the state is decided by what is
    // left unattempted, and by nothing else.
    snapshot.coverage.state = TrustedListCoverageState::Filling;
    snapshot.coverage.settle_state();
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
