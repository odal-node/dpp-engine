//! Unit tests for `cache.rs`.

use super::*;
use dpp_types::{
    qualification::TrustedListCoverageState,
    trust::{CachedTrustedList, TrustedListCache},
};

fn cache(entries: Vec<(&str, CachedTrustedList)>) -> TrustedListCache {
    let entries: std::collections::BTreeMap<_, _> = entries
        .into_iter()
        .map(|(territory, entry)| (territory.to_owned(), entry))
        .collect();
    TrustedListCache {
        expected_territories: Some(entries.keys().cloned().collect()),
        entries,
    }
}

fn verified(territory: &str) -> CachedTrustedList {
    CachedTrustedList::Verified {
        content: serde_json::json!({ "territory": territory, "providers": [] }),
        signed_by: "a base64 digest".to_owned(),
        verified_at: chrono::Utc::now(),
    }
}

/// A verified entry becomes a list to search.
#[test]
fn a_verified_entry_is_a_list_the_verdict_consults() {
    let snapshot = from_cache(&cache(vec![("FI", verified("FI"))]));

    assert_eq!(snapshot.lists.len(), 1);
    assert_eq!(snapshot.lists[0].territory(), Some("FI"));
    assert!(snapshot.unchecked.is_empty());
    assert_eq!(snapshot.coverage.state, TrustedListCoverageState::Settled);
    assert_eq!(snapshot.coverage.verified, ["FI"]);
}

/// Restoring a cache row does not make an old verification look new.
#[test]
fn a_verified_entry_keeps_its_original_verification_time() {
    let verified_at = chrono::Utc::now();
    let now = verified_at + chrono::Duration::days(1);
    let entry = CachedTrustedList::Verified {
        content: serde_json::json!({ "territory": "FI", "providers": [] }),
        signed_by: "a base64 digest".to_owned(),
        verified_at,
    };

    let crate::trustlist::TrustedListSnapshot {
        lists, unchecked, ..
    } = from_cache_at(&cache(vec![("FI", entry)]), now);

    assert_eq!(lists.len(), 1);
    assert!(unchecked.is_empty());
    assert_eq!(lists[0].verified_at(), verified_at);
    assert!(
        !lists[0].is_fresh_at(verified_at + MAX_CACHED_LIST_AGE + chrono::Duration::seconds(1))
    );
}

/// An unavailable entry becomes a territory the verdict admits it missed.
///
/// 🚨 It must not simply be absent. Absent means the list of trusted lists
/// never named the territory, which is a different fact — and the one that
/// would let `notListed` claim a completeness it does not have.
#[test]
fn an_unavailable_entry_is_a_territory_the_verdict_admits_it_missed() {
    let snapshot = from_cache(&cache(vec![(
        "DE",
        CachedTrustedList::Unavailable {
            reason: "did not verify".to_owned(),
        },
    )]));

    assert!(snapshot.lists.is_empty());
    assert_eq!(snapshot.unchecked.len(), 1);
    assert_eq!(snapshot.unchecked[0].territory, "DE");
    assert_eq!(
        snapshot.unchecked[0].reason, "did not verify",
        "and the reason survives to the operator"
    );
    assert_eq!(snapshot.coverage.unavailable.len(), 1);
    assert_eq!(snapshot.coverage.state, TrustedListCoverageState::Settled);
}

/// 🚨 A cached entry that will not read back is **unavailable**, not dropped.
///
/// This is the rule this function turns on, and it had no test. Dropping a
/// malformed entry would narrow `consulted` by one with no matching
/// `unchecked` — so the verdict would look *more* complete than it is, which
/// is precisely the overclaim the two counts exist to prevent.
///
/// The cache is this node's own writing, so it should not happen; a rule
/// that only matters when something has already gone wrong is a rule that
/// gets tested only if somebody writes the test.
#[test]
fn a_cached_entry_that_will_not_read_back_is_unavailable_rather_than_dropped() {
    let snapshot = from_cache(&cache(vec![(
        "FR",
        CachedTrustedList::Verified {
            content: serde_json::json!({ "providers": "not an array" }),
            signed_by: "a base64 digest".to_owned(),
            verified_at: chrono::Utc::now(),
        },
    )]));

    assert!(
        snapshot.lists.is_empty(),
        "an entry that will not deserialize is not a list to search"
    );
    assert_eq!(
        snapshot.unchecked.len(),
        1,
        "and it is admitted rather than quietly narrowing the verdict"
    );
    assert_eq!(snapshot.unchecked[0].territory, "FR");
    assert!(
        snapshot.unchecked[0]
            .reason
            .contains("could not be read back"),
        "naming the cache as the problem, not the Member State: {}",
        snapshot.unchecked[0].reason
    );
}

/// Both halves come out of one pass over the cache.
#[test]
fn a_mixed_cache_yields_both_halves() {
    let snapshot = from_cache(&cache(vec![
        ("FI", verified("FI")),
        (
            "DE",
            CachedTrustedList::Unavailable {
                reason: "over the parser ceiling".to_owned(),
            },
        ),
        ("EE", verified("EE")),
    ]));

    assert_eq!(snapshot.lists.len(), 2);
    assert_eq!(snapshot.unchecked.len(), 1);
    assert_eq!(snapshot.coverage.verified.len(), 2);
    assert_eq!(snapshot.coverage.unavailable.len(), 1);
    assert_eq!(snapshot.coverage.state, TrustedListCoverageState::Settled);
}

/// A verified copy past the age limit is not relied on, and the territory is
/// reported unchecked rather than dropped.
#[test]
fn a_verified_copy_past_the_age_limit_is_unchecked() {
    let now = chrono::Utc::now();
    let stale = CachedTrustedList::Verified {
        content: serde_json::json!({ "territory": "FI", "providers": [] }),
        signed_by: "a base64 digest".to_owned(),
        verified_at: now - MAX_CACHED_LIST_AGE - chrono::Duration::days(1),
    };
    let snapshot = from_cache_at(&cache(vec![("FI", stale)]), now);

    assert!(snapshot.lists.is_empty());
    assert_eq!(snapshot.unchecked.len(), 1);
    assert_eq!(snapshot.unchecked[0].territory, "FI");
    assert_eq!(snapshot.coverage.unavailable.len(), 1);
}

/// A cold cache does not mean the expected set is empty or complete.
#[test]
fn a_cold_cache_reports_unknown_coverage() {
    let snapshot = from_cache(&TrustedListCache::default());

    assert_eq!(snapshot.coverage.state, TrustedListCoverageState::Unknown);
    assert!(snapshot.coverage.verified.is_empty());
    assert!(snapshot.coverage.unavailable.is_empty());
    assert!(snapshot.coverage.not_yet_read.is_empty());
}

/// A partially read scope retains useful answers without looking settled.
#[test]
fn a_filling_cache_reports_verified_unavailable_and_not_yet_read_separately() {
    let snapshot = from_cache(&TrustedListCache {
        expected_territories: Some(["DE", "FI", "FR"].into_iter().map(str::to_owned).collect()),
        entries: [
            ("DE".to_owned(), CachedTrustedList::Pending),
            (
                "FI".to_owned(),
                CachedTrustedList::Unavailable {
                    reason: "fetch failed".to_owned(),
                },
            ),
            ("FR".to_owned(), verified("FR")),
        ]
        .into_iter()
        .collect(),
    });

    assert_eq!(snapshot.coverage.state, TrustedListCoverageState::Filling);
    assert_eq!(snapshot.coverage.verified, ["FR"]);
    assert_eq!(snapshot.coverage.unavailable[0].territory, "FI");
    assert_eq!(snapshot.coverage.not_yet_read, ["DE"]);
    assert_eq!(snapshot.unchecked.len(), 2);
}

/// A fully attempted but partly unavailable scope is settled, not fully covered.
#[test]
fn a_settled_partial_cache_is_distinct_from_a_filling_cache() {
    let snapshot = from_cache(&cache(vec![
        (
            "DE",
            CachedTrustedList::Unavailable {
                reason: "failed".into(),
            },
        ),
        ("FI", verified("FI")),
    ]));

    assert_eq!(snapshot.coverage.state, TrustedListCoverageState::Settled);
    assert_eq!(snapshot.coverage.verified, ["FI"]);
    assert_eq!(snapshot.coverage.unavailable.len(), 1);
    assert!(snapshot.coverage.not_yet_read.is_empty());
}

/// A list whose content names no territory is still reported once it expires,
/// under the key the cache kept it by.
///
/// Restored while fresh, it is held and consulted. Judged after the limit, it
/// must move to `unchecked`: dropped instead, it would leave both counts and
/// the verdict would read as covering more than it did.
#[test]
fn an_expired_list_without_its_own_territory_is_reported_under_its_cache_key() {
    let verified_at = chrono::Utc::now();
    let entry = CachedTrustedList::Verified {
        content: serde_json::json!({ "providers": [] }),
        signed_by: "a base64 digest".to_owned(),
        verified_at,
    };

    let crate::trustlist::TrustedListSnapshot {
        lists, unchecked, ..
    } = from_cache_at(&cache(vec![("FI", entry)]), verified_at);
    assert_eq!(lists.len(), 1, "restored while fresh");
    assert!(unchecked.is_empty());
    assert_eq!(lists[0].territory(), None, "the content names no territory");

    let expired = lists[0]
        .unchecked_at(verified_at + MAX_CACHED_LIST_AGE + chrono::Duration::seconds(1))
        .expect("an expired list is always reported");
    assert_eq!(expired.territory, "FI");
}

/// The reason names the verification instant, not a rounded-down day count.
#[test]
fn the_expiry_reason_does_not_contradict_the_limit() {
    let verified_at: chrono::DateTime<chrono::Utc> =
        "2026-11-30T10:00:00Z".parse().expect("an instant");

    let reason = stale_reason(verified_at);

    assert_eq!(
        reason,
        "the cached copy was verified at 2026-11-30T10:00:00Z, more than 14 days ago"
    );
}

/// A list that grows too old takes its own country out of what was verified, and leaves
/// every other country where it was.
#[test]
fn a_list_that_expires_moves_its_own_country_and_no_other() {
    let now = chrono::Utc::now();
    let age = |entry: CachedTrustedList, at| match entry {
        CachedTrustedList::Verified {
            content, signed_by, ..
        } => CachedTrustedList::Verified {
            content,
            signed_by,
            verified_at: at,
        },
        other => other,
    };
    let unavailable = CachedTrustedList::Unavailable {
        reason: "did not verify".to_owned(),
    };
    let snapshot = from_cache_at(
        &cache(vec![
            ("DE", unavailable),
            ("FI", age(verified("FI"), now - MAX_CACHED_LIST_AGE)),
            ("SE", age(verified("SE"), now)),
        ]),
        now - chrono::Duration::hours(1),
    );
    assert_eq!(snapshot.coverage.verified, ["FI", "SE"]);

    let later = coverage_at(
        &snapshot.coverage,
        &snapshot.lists,
        now + chrono::Duration::hours(1),
    );
    let unavailable: Vec<_> = later.unavailable.iter().map(|u| &u.territory).collect();
    assert_eq!(later.verified, ["SE"]);
    assert_eq!(unavailable, ["DE", "FI"]);
}
