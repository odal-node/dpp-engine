//! Postgres-backed tests for the qualified-seal outbox (`ops/pg/0028`).
//!
//! These cover the claims that unit tests structurally cannot, because they are
//! claims about the *database*, not about Rust:
//!
//! 1. **The retention guard permits the seal write.** This is the one most likely
//!    to be silently wrong. The drain writes `seal` onto a passport that is
//!    already published and already `retention_locked`, so if `seal` is not in
//!    the guard's `mutable_keys` every seal in production fails with
//!    `ODAL_RETENTION` — and nothing else in the suite would notice.
//! 2. **The guard still refuses everything else.** Adding a key to that array is
//!    exactly the kind of change that can widen it by accident.
//! 3. **`(passport_id, payload_hash)` behaves as designed** — a retried enqueue
//!    of the same digest is free; a re-publish's new digest is a new row. Each
//!    drained row is a paid QTSP call, so this key is a billing control.
//! 4. **`mark_sealed` is atomic** and lands the envelope on the right passport.
//! 5. **The `payload_hash` CHECK** refuses anything that is not a SHA-256 digest.
//! 6. **The sealed digest survives the row being closed**, and follows the newest
//!    seal across a re-publish. `SealedEnvelope` records no preimage, so this row
//!    is the only thing that lets the node tell a current seal from a stale one
//!    without an external validator — and it is only worth anything if it keeps
//!    pointing at the seal actually on the passport.

#![cfg(feature = "integration-tests")]

use chrono::Utc;
use dpp_dal::pg::{PgPassportRepo, PgSealOutboxRepo};
use dpp_dal::test_harness::start_pg;
use dpp_domain::passport::{ManufacturerInfo, Passport, PassportId};
use dpp_domain::ports::passport_repo::PassportRepository;
use dpp_domain::product_group::ProductGroup;
use dpp_domain::seal::{SealFormat, SealedEnvelope};
use dpp_domain::status::PassportStatus;
use dpp_types::{SealOutbox, UnsealedCounts};

/// A passport in the state the drain actually finds one in: published, signed,
/// and retention-locked. The lock is the whole point — an unlocked row would
/// slip past the guard and prove nothing.
fn published_passport(jws: &str) -> Passport {
    Passport {
        id: PassportId::new(),
        batch_id: None,
        serial_number: None,
        product_name: "Seal Test Battery".into(),
        product_group: ProductGroup::Battery,
        applicable_instruments: Vec::new(),
        granularity: None,
        manufacturer: ManufacturerInfo {
            name: "TestCorp GmbH".into(),
            address: "Berlin, DE".into(),
            registered_trade_name: None,
            electronic_address: None,
            country: None,
            did_web_url: None,
            registered_trade_mark: None,
            website: None,
            email: None,
            telephone: None,
            identifier: None,
        },
        materials: vec![],
        co2e_per_unit: None,
        repairability_score: None,
        compliance_result: None,
        lint_result: None,
        product_group_data: None,
        status: PassportStatus::Published,
        qr_code_url: None,
        jws_signature: Some(jws.to_owned()),
        public_jws_signature: None,
        disclosure_signatures: Default::default(),
        created_at: Utc::now(),
        updated_at: Utc::now(),
        published_at: Some(Utc::now()),
        placed_on_market_date: None,
        schema_version: "2.0.0".into(),
        retention_locked: true,
        version: 1,
        supersedes_id: None,
        derived_from: Vec::new(),
        component_refs: Vec::new(),
        life_status: None,
        personal_data: Default::default(),
        retention_until: None,
        product_id: None,
        commodity_code: None,
        operator_identifier: None,
        responsible_operator: None,
        facility: None,
        seal: None,
        carrier_serial: None,
        content_specifications: Default::default(),
        left_out: Default::default(),
    }
}

fn digest_of(jws: &str) -> String {
    use sha2::{Digest, Sha256};
    hex::encode(Sha256::digest(jws.as_bytes()))
}

fn envelope(seal_value: &str) -> SealedEnvelope {
    SealedEnvelope {
        format: SealFormat::Cades,
        seal_value: seal_value.to_owned(),
        signing_cert_ref: None,
        // Not recorded: this fixture asserts nothing about the level.
        conformance_level: None,
        sealed_at: Utc::now(),
        placeholder: false,
    }
}

/// The load-bearing one: publish → enqueue → drain → seal on the passport, with
/// the retention guard armed the whole way.
#[tokio::test]
async fn a_seal_lands_on_a_retention_locked_published_passport() {
    let pg = start_pg().await;
    let repo = PgPassportRepo::new(pg.dal.clone());
    let outbox = PgSealOutboxRepo::new(pg.dal.clone());

    // Deliberately not JWT-shaped: the seal digest is `SHA-256` over these bytes
    // whatever they are, so a realistic-looking compact JWS here would buy
    // nothing and trips secret scanners on a literal that is not a credential.
    let jws = "header.payload.signature";
    let passport = published_passport(jws);
    let id = passport.id;
    repo.create(passport.clone())
        .await
        .expect("insert passport");

    let hash = digest_of(jws);
    outbox.enqueue(id, &hash).await.expect("enqueue");

    let due = outbox.due(10).await.expect("due");
    assert_eq!(due.len(), 1, "the enqueued digest should be drainable");
    assert_eq!(due[0].payload_hash, hash);
    assert_eq!(due[0].passport_id, id);

    // This is the call the retention guard would reject if `seal` were missing
    // from `mutable_keys`.
    outbox
        .mark_sealed(due[0].id, &envelope("BASE64-CADES-P7S"))
        .await
        .expect("the retention guard must permit writing `seal` onto a locked row");

    let sealed = repo
        .find_by_id(id)
        .await
        .expect("read back")
        .expect("passport still exists");
    let seal = sealed.seal.expect("seal was written onto the passport");
    assert_eq!(seal.seal_value, "BASE64-CADES-P7S");
    assert_eq!(seal.format, SealFormat::Cades);
    assert!(!seal.placeholder);

    // And the row is closed, so the next pass does not buy a second seal.
    assert!(
        outbox.due(10).await.expect("due").is_empty(),
        "a sealed row must not be drained again — every drain costs money"
    );
    let counts = outbox.status_counts().await.expect("counts");
    assert_eq!(counts.sealed, 1);
    assert_eq!(counts.pending, 0);
}

/// The preimage survives the drain, so a stale seal is detectable without a
/// validator.
///
/// This is the whole point of reading it back out of the outbox: `SealedEnvelope`
/// records no preimage, but the row that bought the seal does and is never
/// deleted. Without this the node cannot distinguish a current seal from one
/// taken over a signature the passport no longer carries.
#[tokio::test]
async fn the_sealed_digest_is_recoverable_after_the_row_is_closed() {
    let pg = start_pg().await;
    let repo = PgPassportRepo::new(pg.dal.clone());
    let outbox = PgSealOutboxRepo::new(pg.dal.clone());

    let jws = "header.payload.signature";
    let passport = published_passport(jws);
    let id = passport.id;
    repo.create(passport).await.expect("insert passport");

    assert_eq!(
        outbox.sealed_digest(id).await.expect("lookup"),
        None,
        "nothing is sealed yet, so there is nothing to report"
    );

    let hash = digest_of(jws);
    outbox.enqueue(id, &hash).await.expect("enqueue");
    let due = outbox.due(10).await.expect("due");
    outbox
        .mark_sealed(due[0].id, &envelope("BASE64-CADES-P7S"))
        .await
        .expect("seal");

    assert_eq!(
        outbox.sealed_digest(id).await.expect("lookup"),
        Some(hash),
        "the digest that was sealed must outlive the row being closed"
    );
}

/// After a re-publish, the answer is the seal that is actually on the passport.
///
/// A re-published passport accumulates one `sealed` row per signature it has
/// carried. Returning the older one would report a current seal as stale and a
/// stale one as current — worse than returning nothing.
#[tokio::test]
async fn the_sealed_digest_follows_the_newest_seal() {
    let pg = start_pg().await;
    let repo = PgPassportRepo::new(pg.dal.clone());
    let outbox = PgSealOutboxRepo::new(pg.dal.clone());

    let passport = published_passport("a.b.first");
    let id = passport.id;
    repo.create(passport).await.expect("insert passport");

    let first = digest_of("a.b.first");
    outbox.enqueue(id, &first).await.expect("first publish");
    let due = outbox.due(10).await.expect("due");
    outbox
        .mark_sealed(due[0].id, &envelope("SEAL-OVER-FIRST"))
        .await
        .expect("seal the first signature");

    let second = digest_of("a.b.second");
    outbox.enqueue(id, &second).await.expect("re-publish");
    let due = outbox.due(10).await.expect("due");
    assert_eq!(due.len(), 1, "only the new digest is due");
    outbox
        .mark_sealed(due[0].id, &envelope("SEAL-OVER-SECOND"))
        .await
        .expect("seal the new signature");

    assert_eq!(
        outbox.sealed_digest(id).await.expect("lookup"),
        Some(second),
        "the reported digest must match the envelope now on the passport"
    );
}

/// One passport's seal is never reported for another.
#[tokio::test]
async fn the_sealed_digest_does_not_leak_across_passports() {
    let pg = start_pg().await;
    let repo = PgPassportRepo::new(pg.dal.clone());
    let outbox = PgSealOutboxRepo::new(pg.dal.clone());

    let sealed = published_passport("a.b.sealed");
    let sealed_id = sealed.id;
    repo.create(sealed).await.expect("insert sealed");
    let unsealed = published_passport("a.b.unsealed");
    let unsealed_id = unsealed.id;
    repo.create(unsealed).await.expect("insert unsealed");

    let hash = digest_of("a.b.sealed");
    outbox.enqueue(sealed_id, &hash).await.expect("enqueue");
    let due = outbox.due(10).await.expect("due");
    outbox
        .mark_sealed(due[0].id, &envelope("SEAL"))
        .await
        .expect("seal");

    assert_eq!(
        outbox.sealed_digest(sealed_id).await.expect("lookup"),
        Some(hash)
    );
    assert_eq!(
        outbox.sealed_digest(unsealed_id).await.expect("lookup"),
        None,
        "an unsealed passport must not inherit a neighbour's digest"
    );
}

/// Widening `mutable_keys` must not have widened it for anything else.
#[tokio::test]
async fn the_retention_guard_still_refuses_content_changes() {
    let pg = start_pg().await;
    let repo = PgPassportRepo::new(pg.dal.clone());

    let mut passport = published_passport("a.b.c");
    let id = passport.id;
    repo.create(passport.clone())
        .await
        .expect("insert passport");

    passport.product_name = "Renamed After Lock".into();
    let err = repo
        .update(passport)
        .await
        .expect_err("a locked passport's content must stay immutable");
    // The DAL maps the trigger's `ODAL_RETENTION` to this variant, so match the
    // variant rather than the raw SQL string — the mapping is what callers see.
    assert!(
        matches!(err, dpp_domain::DppError::RetentionLocked),
        "expected the retention guard to fire, got: {err:?}"
    );

    let unchanged = repo.find_by_id(id).await.unwrap().unwrap();
    assert_eq!(unchanged.product_name, "Seal Test Battery");
}

/// The key is a billing control: the same digest twice is one row, so a retried
/// publish of unchanged content cannot buy two seals for one attestation.
#[tokio::test]
async fn enqueueing_the_same_digest_twice_is_one_row() {
    let pg = start_pg().await;
    let repo = PgPassportRepo::new(pg.dal.clone());
    let outbox = PgSealOutboxRepo::new(pg.dal.clone());

    let jws = "a.b.c";
    let passport = published_passport(jws);
    let id = passport.id;
    repo.create(passport.clone())
        .await
        .expect("insert passport");

    let hash = digest_of(jws);
    outbox.enqueue(id, &hash).await.expect("first enqueue");
    outbox.enqueue(id, &hash).await.expect("second enqueue");

    assert_eq!(
        outbox.due(10).await.expect("due").len(),
        1,
        "a duplicate enqueue must not stack a second billable row"
    );
}

/// A re-publish re-signs, so the new signature is a new statement and needs its
/// own attestation — the one case where a second row is correct.
#[tokio::test]
async fn a_republish_digest_is_a_separate_row() {
    let pg = start_pg().await;
    let repo = PgPassportRepo::new(pg.dal.clone());
    let outbox = PgSealOutboxRepo::new(pg.dal.clone());

    let passport = published_passport("a.b.first");
    let id = passport.id;
    repo.create(passport.clone())
        .await
        .expect("insert passport");

    outbox
        .enqueue(id, &digest_of("a.b.first"))
        .await
        .expect("first publish");
    outbox
        .enqueue(id, &digest_of("a.b.second"))
        .await
        .expect("re-publish");

    let due = outbox.due(10).await.expect("due");
    assert_eq!(
        due.len(),
        2,
        "a re-published passport's new signature needs its own seal"
    );
}

/// The CHECK constraint is the last line before a malformed digest reaches a
/// paid endpoint.
#[tokio::test]
async fn a_non_digest_payload_hash_is_refused_by_the_database() {
    let pg = start_pg().await;
    let repo = PgPassportRepo::new(pg.dal.clone());
    let outbox = PgSealOutboxRepo::new(pg.dal.clone());

    let passport = published_passport("a.b.c");
    let id = passport.id;
    repo.create(passport.clone())
        .await
        .expect("insert passport");

    for bad in [
        "not-a-digest",
        "ABCDEF",         // uppercase
        &"ab".repeat(31), // too short
        &"ab".repeat(33), // too long
    ] {
        assert!(
            outbox.enqueue(id, bad).await.is_err(),
            "the payload_hash CHECK accepted {bad:?}"
        );
    }
}

/// The recovery path. A passport whose seal exhausted its retries during a
/// provider outage must be sealable again — otherwise it is published and
/// permanently unsealed, with no way back except re-publishing, which changes
/// the very signature the seal attests to.
#[tokio::test]
async fn an_exhausted_row_is_re_armed_by_a_later_enqueue() {
    let pg = start_pg().await;
    let repo = PgPassportRepo::new(pg.dal.clone());
    let outbox = PgSealOutboxRepo::new(pg.dal.clone());

    let jws = "a.b.c";
    let passport = published_passport(jws);
    let id = passport.id;
    repo.create(passport.clone())
        .await
        .expect("insert passport");

    let hash = digest_of(jws);
    outbox.enqueue(id, &hash).await.expect("enqueue");
    let row = outbox.due(10).await.expect("due").remove(0);
    outbox
        .mark_exhausted(row.id, "provider unreachable for 8 attempts".into())
        .await
        .expect("exhaust");
    assert_eq!(outbox.status_counts().await.unwrap().exhausted, 1);
    assert!(outbox.due(10).await.unwrap().is_empty());

    // Re-enqueueing the same digest revives it.
    outbox.enqueue(id, &hash).await.expect("re-enqueue");
    let revived = outbox.due(10).await.expect("due");
    assert_eq!(revived.len(), 1, "an exhausted row must be recoverable");
    assert_eq!(revived[0].payload_hash, hash);
    assert_eq!(revived[0].attempts, 0, "the retry budget is reset");

    let counts = outbox.status_counts().await.unwrap();
    assert_eq!(counts.pending, 1);
    assert_eq!(counts.exhausted, 0);
}

/// The other half of that clause: a row that already has a paid-for seal must
/// never be revived, or the same attestation gets bought twice.
#[tokio::test]
async fn a_sealed_row_is_never_re_armed() {
    let pg = start_pg().await;
    let repo = PgPassportRepo::new(pg.dal.clone());
    let outbox = PgSealOutboxRepo::new(pg.dal.clone());

    let jws = "a.b.c";
    let passport = published_passport(jws);
    let id = passport.id;
    repo.create(passport.clone())
        .await
        .expect("insert passport");

    let hash = digest_of(jws);
    outbox.enqueue(id, &hash).await.expect("enqueue");
    let row = outbox.due(10).await.expect("due").remove(0);
    outbox
        .mark_sealed(row.id, &envelope("PAID-FOR-P7S"))
        .await
        .expect("seal");

    // A duplicated publish, a replayed event, an operator retry — none may
    // re-queue an attestation that has already been bought.
    outbox
        .enqueue(id, &hash)
        .await
        .expect("re-enqueue is a no-op");
    assert!(
        outbox.due(10).await.expect("due").is_empty(),
        "a sealed row was re-queued — this buys the same seal twice"
    );

    let counts = outbox.status_counts().await.unwrap();
    assert_eq!(counts.sealed, 1);
    assert_eq!(counts.pending, 0);
}

/// Hole one: publish committed, the after-commit enqueue never ran. Without the
/// sweep this passport is published and unsealed with no row, and nothing would
/// ever notice.
#[tokio::test]
async fn the_sweep_queues_a_passport_whose_enqueue_was_lost() {
    let pg = start_pg().await;
    let repo = PgPassportRepo::new(pg.dal.clone());
    let outbox = PgSealOutboxRepo::new(pg.dal.clone());

    let jws = "a.b.lost-enqueue";
    let passport = published_passport(jws);
    let id = passport.id;
    repo.create(passport.clone())
        .await
        .expect("insert passport");
    // Note: no enqueue — that is the crash being simulated.
    assert!(outbox.due(10).await.unwrap().is_empty());

    let queued = outbox.enqueue_unsealed(100, 0).await.expect("sweep");
    assert_eq!(queued, 1);

    let due = outbox.due(10).await.expect("due");
    assert_eq!(due.len(), 1);
    assert_eq!(
        due[0].payload_hash,
        digest_of(jws),
        "the sweep must derive the same digest the vault would have"
    );
    assert_eq!(due[0].passport_id, id);
}

/// Hole two: the row gave up during a provider outage. The cooldown holds it
/// back while the outage is fresh, then the sweep revives it.
#[tokio::test]
async fn the_sweep_revives_an_exhausted_row_after_the_cooldown() {
    let pg = start_pg().await;
    let repo = PgPassportRepo::new(pg.dal.clone());
    let outbox = PgSealOutboxRepo::new(pg.dal.clone());

    let jws = "a.b.exhausted";
    let passport = published_passport(jws);
    let id = passport.id;
    repo.create(passport.clone())
        .await
        .expect("insert passport");
    outbox.enqueue(id, &digest_of(jws)).await.expect("enqueue");
    let row = outbox.due(10).await.expect("due").remove(0);
    outbox
        .mark_exhausted(row.id, "provider down".into())
        .await
        .expect("exhaust");

    // A long cooldown means "the failure is still fresh" — leave it alone.
    assert_eq!(
        outbox.enqueue_unsealed(100, 3600).await.expect("sweep"),
        0,
        "a recently-failed row must not be retried immediately"
    );
    assert!(outbox.due(10).await.unwrap().is_empty());

    // Past the cooldown, it comes back.
    assert_eq!(outbox.enqueue_unsealed(100, 0).await.expect("sweep"), 1);
    assert_eq!(outbox.due(10).await.unwrap().len(), 1);
}

/// The sweep must be free on a converged deployment, and must never re-buy a
/// seal that exists.
#[tokio::test]
async fn the_sweep_ignores_sealed_and_pending_passports() {
    let pg = start_pg().await;
    let repo = PgPassportRepo::new(pg.dal.clone());
    let outbox = PgSealOutboxRepo::new(pg.dal.clone());

    // One already sealed.
    let sealed_jws = "a.b.sealed";
    let sealed = published_passport(sealed_jws);
    let sealed_id = sealed.id;
    repo.create(sealed.clone()).await.expect("insert");
    outbox
        .enqueue(sealed_id, &digest_of(sealed_jws))
        .await
        .expect("enqueue");
    let row = outbox.due(10).await.expect("due").remove(0);
    outbox
        .mark_sealed(row.id, &envelope("ALREADY-PAID-FOR"))
        .await
        .expect("seal");

    // One still queued.
    let pending_jws = "a.b.pending";
    let pending = published_passport(pending_jws);
    let pending_id = pending.id;
    repo.create(pending.clone()).await.expect("insert");
    outbox
        .enqueue(pending_id, &digest_of(pending_jws))
        .await
        .expect("enqueue");

    assert_eq!(
        outbox.enqueue_unsealed(100, 0).await.expect("sweep"),
        0,
        "a converged deployment must sweep to zero work and buy nothing"
    );
    assert_eq!(outbox.status_counts().await.unwrap().sealed, 1);
}

/// A draft has no signature to countersign, so it must never be swept in.
#[tokio::test]
async fn the_sweep_ignores_unpublished_passports() {
    let pg = start_pg().await;
    let repo = PgPassportRepo::new(pg.dal.clone());
    let outbox = PgSealOutboxRepo::new(pg.dal.clone());

    let mut draft = published_passport("a.b.c");
    draft.status = PassportStatus::Draft;
    draft.published_at = None;
    draft.jws_signature = None;
    draft.retention_locked = false;
    repo.create(draft).await.expect("insert draft");

    assert_eq!(outbox.enqueue_unsealed(100, 0).await.expect("sweep"), 0);
}

/// **A passport at the end of its life is counted apart from a live one, and
/// the sweep still seals it.**
///
/// The two halves are one decision and pull in opposite directions, which is
/// why they are pinned together. The count splits because "3 unsealed" cannot
/// say whether those are live products or records that ended last year. The
/// sweep does not split because a retired, superseded or deactivated passport
/// keeps serving at its public URL, so a seal on it is still a seal on
/// something a verifier can fetch.
///
/// The sealed retired passport is in neither count: ending a passport's life
/// does not make a seal it already carries any less there.
#[tokio::test]
async fn terminal_passports_are_counted_apart_but_still_swept() {
    let pg = start_pg().await;
    let repo = PgPassportRepo::new(pg.dal.clone());
    let outbox = PgSealOutboxRepo::new(pg.dal.clone());

    // Two that can still change, three that cannot. `Suspended` is the live one
    // that could be mistaken for the other kind: a suspension is a hold, and it
    // lifts.
    for (jws, status) in [
        ("a.b.published", PassportStatus::Published),
        ("a.b.suspended", PassportStatus::Suspended),
        ("a.b.retired", PassportStatus::Retired),
        ("a.b.superseded", PassportStatus::Superseded),
        ("a.b.deactivated", PassportStatus::Deactivated),
    ] {
        let mut passport = published_passport(jws);
        passport.status = status;
        repo.create(passport).await.expect("insert");
    }
    let mut sealed = published_passport("a.b.retired-and-sealed");
    sealed.status = PassportStatus::Retired;
    sealed.seal = Some(envelope("ALREADY-PAID-FOR"));
    repo.create(sealed).await.expect("insert sealed");

    assert_eq!(
        outbox.unsealed_published_counts().await.expect("counts"),
        UnsealedCounts {
            live: 2,
            terminal: 3
        }
    );

    assert_eq!(
        outbox.enqueue_unsealed(100, 0).await.expect("sweep"),
        5,
        "the sweep seals terminal passports like any other, and not the one that is sealed"
    );
}

/// A transient failure keeps the row drainable rather than dropping a passport's
/// seal on the floor.
#[tokio::test]
async fn a_failed_attempt_backs_off_and_stays_pending() {
    let pg = start_pg().await;
    let repo = PgPassportRepo::new(pg.dal.clone());
    let outbox = PgSealOutboxRepo::new(pg.dal.clone());

    let jws = "a.b.c";
    let passport = published_passport(jws);
    let id = passport.id;
    repo.create(passport.clone())
        .await
        .expect("insert passport");
    outbox.enqueue(id, &digest_of(jws)).await.expect("enqueue");

    let row = outbox.due(10).await.expect("due").remove(0);
    outbox
        .mark_attempt_failed(row.id, "qtsp unreachable".into())
        .await
        .expect("mark failed");

    let counts = outbox.status_counts().await.expect("counts");
    assert_eq!(counts.pending, 1, "the row must stay pending for retry");
    assert_eq!(counts.sealed, 0);
    // Backed off, so not immediately due again.
    assert!(
        outbox.due(10).await.expect("due").is_empty(),
        "backoff must actually delay the next attempt"
    );
}

/// Seal a freshly published passport with `seal_value`, the way the drain does.
async fn sealed_passport(
    repo: &PgPassportRepo,
    outbox: &PgSealOutboxRepo,
    jws: &str,
    seal_value: &str,
) -> PassportId {
    let passport = published_passport(jws);
    let id = passport.id;
    repo.create(passport).await.expect("insert passport");
    outbox.enqueue(id, &digest_of(jws)).await.expect("enqueue");
    let row = outbox.due(10).await.expect("due").remove(0);
    outbox
        .mark_sealed(row.id, &envelope(seal_value))
        .await
        .expect("seal");
    id
}

/// **A renewal replaces the seal it was made from, and touches nothing else.**
///
/// The seal is written onto a published, retention-locked passport, so this is the
/// retention guard's question again — and it must answer yes for the renewal as it
/// does for the first seal. And because a renewal buys no seal, the outbox must not
/// move: the row that bought the original is still the answer to "what was this
/// seal requested over".
#[tokio::test]
async fn a_renewed_seal_replaces_the_one_it_was_made_from_and_touches_nothing_else() {
    let pg = start_pg().await;
    let repo = PgPassportRepo::new(pg.dal.clone());
    let outbox = PgSealOutboxRepo::new(pg.dal.clone());
    let jws = "renew.me.please";
    let id = sealed_passport(&repo, &outbox, jws, "SEAL-V1").await;
    let before = repo.find_by_id(id).await.unwrap().unwrap();

    let replaced = outbox
        .replace_seal(id, &envelope("SEAL-V1"), &envelope("SEAL-V2"))
        .await
        .expect("the retention guard must permit a renewal as it permits a seal");

    assert!(replaced, "the stored seal was the one that was read");
    let after = repo.find_by_id(id).await.unwrap().unwrap();
    assert_eq!(after.seal.expect("sealed").seal_value, "SEAL-V2");
    assert_eq!(after.jws_signature, before.jws_signature);
    assert_eq!(after.status, before.status);
    assert_eq!(after.version, before.version);

    // The outbox did not move: no row to close, and the digest is still the one
    // the original seal was bought over.
    let counts = outbox.status_counts().await.expect("counts");
    assert_eq!((counts.sealed, counts.pending), (1, 0));
    assert_eq!(
        outbox.sealed_digest(id).await.unwrap(),
        Some(digest_of(jws)),
        "a renewal changes what a seal was requested over not at all"
    );
}

/// **A renewal that lost a race writes nothing.**
///
/// The seal was replaced — a re-publish, a repair — while the authority was being
/// asked. The renewed copy is of yesterday's seal, and writing it would put it
/// over today's.
#[tokio::test]
async fn a_renewal_made_from_a_replaced_seal_is_refused() {
    let pg = start_pg().await;
    let repo = PgPassportRepo::new(pg.dal.clone());
    let outbox = PgSealOutboxRepo::new(pg.dal.clone());
    let id = sealed_passport(&repo, &outbox, "race.the.seal", "SEAL-V1").await;

    // Something else replaced the seal after the renewal read it.
    assert!(
        outbox
            .replace_seal(id, &envelope("SEAL-V1"), &envelope("SEAL-REPAIRED"))
            .await
            .unwrap()
    );

    let applied = outbox
        .replace_seal(id, &envelope("SEAL-V1"), &envelope("SEAL-V1-RENEWED"))
        .await
        .expect("a lost race is not an error");

    assert!(!applied);
    assert_eq!(
        repo.find_by_id(id)
            .await
            .unwrap()
            .unwrap()
            .seal
            .expect("sealed")
            .seal_value,
        "SEAL-REPAIRED",
        "the seal that landed in between is untouched"
    );
}

/// A passport with no seal has nothing to replace, and a seal on another passport
/// is never touched.
#[tokio::test]
async fn a_renewal_is_scoped_to_its_own_passport() {
    let pg = start_pg().await;
    let repo = PgPassportRepo::new(pg.dal.clone());
    let outbox = PgSealOutboxRepo::new(pg.dal.clone());
    let a = sealed_passport(&repo, &outbox, "passport.a.jws", "SEAL-V1").await;
    // Same seal value on a different passport: only the id can tell them apart.
    let b = sealed_passport(&repo, &outbox, "passport.b.jws", "SEAL-V1").await;

    assert!(
        outbox
            .replace_seal(a, &envelope("SEAL-V1"), &envelope("SEAL-A-RENEWED"))
            .await
            .unwrap()
    );
    assert_eq!(
        repo.find_by_id(b)
            .await
            .unwrap()
            .unwrap()
            .seal
            .expect("sealed")
            .seal_value,
        "SEAL-V1",
        "renewing one passport's seal must not reach another's"
    );

    // No seal at all: nothing to compare against, so nothing is written.
    let unsealed = published_passport("never.sealed.jws");
    let unsealed_id = unsealed.id;
    repo.create(unsealed).await.expect("insert");
    assert!(
        !outbox
            .replace_seal(unsealed_id, &envelope("SEAL-V1"), &envelope("SEAL-NEW"))
            .await
            .unwrap()
    );
    assert!(
        repo.find_by_id(unsealed_id)
            .await
            .unwrap()
            .unwrap()
            .seal
            .is_none(),
        "a renewal must never create a seal where there is none"
    );
}
