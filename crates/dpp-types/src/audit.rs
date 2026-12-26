//! Audit trail wire type, hash-chain verification, and persistence port.
//!
//! Entries are append-only; the DB trigger raises `ODAL_AUDIT` on any UPDATE
//! or DELETE attempt, making the trail tamper-evident at the DB layer.

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use dpp_domain::DppError;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// The `prev_hash` of the first (genesis) entry in a passport's chain.
pub const GENESIS_PREV_HASH: &str = "";

/// A single immutable audit record for a passport state change.
///
/// `#[serde(deny_unknown_fields)]` — an unknown field here must fail loudly,
/// not silently vanish from an otherwise-valid content hash.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PassportAuditEntry {
    /// Unique identifier for this audit record.
    pub id: Uuid,
    /// The passport this entry is for (stringified UUID for forward-compat).
    pub passport_id: String,
    /// Who triggered this change, stamped from `AuthContext` at the call site.
    pub actor: String,
    /// Machine-readable action code, e.g. `"create"`, `"publish"`, `"retired"`.
    pub action: String,
    /// Passport status before the transition, if applicable.
    pub previous_status: Option<String>,
    /// Passport status after the transition, if applicable.
    pub new_status: Option<String>,
    /// Optional structured metadata (e.g. field diffs, a stamped EOL event,
    /// or — for a `"published"` entry — the exact payloads that were signed;
    /// see `dpp-vault`'s `publish.rs`/`evidence.rs`).
    pub metadata: Option<serde_json::Value>,
    /// Wall-clock timestamp of the operation (UUIDv7 source; sub-millisecond ordered).
    /// The store sets it when it appends the entry, always later than the one before
    /// it, so that the order of the trail is the order of its links.
    pub timestamp: DateTime<Utc>,
    /// The `x-request-id` of the HTTP request that produced this entry, when
    /// there was one. Stamped by the storage layer on append, like the two
    /// hash columns below; `None` for an entry written outside a request (a
    /// background sweep) or built in memory and not yet persisted.
    ///
    /// # Why it is not in [`chain_hash`]
    ///
    /// Two reasons, and either alone would be enough.
    ///
    /// The column predates this field by thirty migrations — `0005` declared
    /// `request_id TEXT` and nothing ever wrote it — so every entry already on
    /// disk has `NULL` here. Folding it into the hash would change the input
    /// for entries whose `entry_hash` is already committed, and
    /// [`verify_audit_chain`] would report every existing chain as tampered.
    ///
    /// And it is not a claim about the passport. The chain exists to make a
    /// *state change* tamper-evident; a correlation handle for a support
    /// conversation is diagnostic metadata about the transport that carried it.
    /// Signing it would assert something the audit trail does not mean.
    ///
    /// `skip_serializing_if` is load-bearing for the same reason: an entry read
    /// back with `NULL` here serialises byte-identically to one written before
    /// this field existed, so no evidence dossier's content hash moves.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_id: Option<String>,
    /// Hash-chain link to the previous entry in this passport's chain.
    /// `""`/`None` for the genesis entry. Set by the storage layer on append.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prev_hash: Option<String>,
    /// SHA-256 (hex) over the JCS-canonicalised content of this entry folded
    /// with `prev_hash` — the chain link the next entry points back to. Set
    /// by the storage layer on append; `None` on an in-memory entry not yet
    /// persisted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entry_hash: Option<String>,
}

impl PassportAuditEntry {
    /// Construct an audit entry from an action and its actor.
    ///
    /// `id` is a new UUIDv7 so entries are time-ordered within a passport.
    /// Takes a plain actor string — `AuthContext`-aware call sites pass
    /// `&auth.user_id` (single-tenant: no operator scope to include,
    /// DECISION-0002).
    pub fn new(
        passport_id: &str,
        action: &str,
        actor: impl Into<String>,
        previous_status: Option<&str>,
        new_status: Option<&str>,
    ) -> Self {
        Self {
            id: Uuid::now_v7(),
            passport_id: passport_id.to_owned(),
            actor: actor.into(),
            action: action.to_owned(),
            previous_status: previous_status.map(|s| s.to_owned()),
            new_status: new_status.map(|s| s.to_owned()),
            metadata: None,
            timestamp: Utc::now(),
            request_id: None,
            prev_hash: None,
            entry_hash: None,
        }
    }

    /// Attach structured metadata to this entry (builder-style).
    pub fn with_metadata(mut self, metadata: serde_json::Value) -> Self {
        self.metadata = Some(metadata);
        self
    }

    /// Stamp the request id that produced this entry (builder-style).
    ///
    /// A `None` argument leaves the field alone rather than clearing it, so a
    /// caller outside a request context can pass the ambient value through
    /// unconditionally without erasing one an earlier layer already set.
    #[must_use]
    pub fn with_request_id(mut self, request_id: Option<String>) -> Self {
        if let Some(id) = request_id {
            self.request_id = Some(id);
        }
        self
    }

    /// The chain hash for this entry given its predecessor's hash: SHA-256 (hex)
    /// over the JCS-canonicalised content **and** `prev_hash`. Excludes the
    /// `prev_hash`/`entry_hash` columns themselves (prev is folded in as
    /// `prevHash`), and excludes `request_id` — see that field for why.
    /// Deterministic — the same content + prev always hashes equal.
    ///
    /// # Errors
    ///
    /// The refusal of [`dpp_rules::canonical::content_hash`], which decides
    /// whether a value can be hashed. `metadata` is free JSON, and a value
    /// parsed from it can be one the hasher refuses: dpp-core 0.24.0 refuses an
    /// integer whose magnitude is beyond 2^53 − 1, which `serde_json` parses
    /// without complaint. An entry whose metadata holds one has no chain hash.
    pub fn chain_hash(&self, prev_hash: &str) -> Result<String, serde_json::Error> {
        let canonical = serde_json::json!({
            "id": self.id,
            "passportId": self.passport_id,
            "actor": self.actor,
            "action": self.action,
            "previousStatus": self.previous_status,
            "newStatus": self.new_status,
            "metadata": self.metadata,
            "timestamp": self.timestamp,
            "prevHash": prev_hash,
        });
        // Same canonical hasher the evidence dossier and the signed-ruleset
        // channel use — one JCS implementation across both repos, so an audit
        // chain and a dossier can never disagree about what a value hashes to.
        dpp_rules::canonical::content_hash(&canonical)
    }
}

/// The first broken link found while verifying a passport's audit chain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditChainBreak {
    /// 0-based position of the offending entry in the ordered chain.
    pub index: usize,
    /// The passport whose chain broke.
    pub passport_id: String,
    /// Human-readable reason (prev-link mismatch vs. content tamper).
    pub reason: String,
}

/// Verify a passport's audit entries form an intact hash chain.
///
/// `entries` must be in chain order (ascending timestamp). Returns the first
/// break: either a `prev_hash` that doesn't point at the prior entry, or an
/// `entry_hash` that doesn't match the entry's recomputed content hash (a
/// tampered row), or an entry whose content cannot be hashed at all. `Ok(())`
/// means every link verifies.
///
/// This detects any tamper that does not re-hash the *entire forward chain*;
/// pinning the head with a signed checkpoint is what makes a full re-hash
/// detectable by a third party without access to the issuing node.
///
/// # Errors
/// [`AuditChainBreak`] at the first inconsistent entry.
pub fn verify_audit_chain(entries: &[PassportAuditEntry]) -> Result<(), AuditChainBreak> {
    let mut expected_prev = GENESIS_PREV_HASH.to_owned();
    for (index, entry) in entries.iter().enumerate() {
        let stored_prev = entry.prev_hash.as_deref().unwrap_or(GENESIS_PREV_HASH);
        if stored_prev != expected_prev {
            return Err(AuditChainBreak {
                index,
                passport_id: entry.passport_id.clone(),
                reason: format!(
                    "prev_hash link broken: stored {stored_prev:?}, expected {expected_prev:?}"
                ),
            });
        }
        let recomputed = match entry.chain_hash(&expected_prev) {
            Ok(hash) => hash,
            Err(e) => {
                return Err(AuditChainBreak {
                    index,
                    passport_id: entry.passport_id.clone(),
                    reason: format!("entry content cannot be hashed: {e}"),
                });
            }
        };
        let stored_hash = entry.entry_hash.as_deref().unwrap_or("");
        if stored_hash != recomputed {
            return Err(AuditChainBreak {
                index,
                passport_id: entry.passport_id.clone(),
                reason: "entry_hash mismatch — content tampered".to_owned(),
            });
        }
        expected_prev = recomputed;
    }
    Ok(())
}

/// Port trait for audit trail persistence.
#[async_trait]
pub trait AuditRepository: Send + Sync {
    /// Append a new audit entry. The DB trigger prevents any update or delete.
    async fn append(&self, entry: PassportAuditEntry) -> Result<(), DppError>;
    /// Retrieve the full audit trail for a passport, ordered by timestamp ascending.
    async fn list_by_passport(
        &self,
        passport_id: &str,
    ) -> Result<Vec<PassportAuditEntry>, DppError>;
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Utc;
    use uuid::Uuid;

    /// Golden value: the chain hash of a fixed entry must never change.
    ///
    /// `chain_hash` output is **persisted** as `entry_hash` and every stored
    /// audit chain is verified by recomputing it. A change to the hasher — a
    /// different JCS implementation, a different SHA family, a reordered
    /// canonical object — would silently invalidate every chain already in a
    /// customer's database, and the other tests here would not notice because
    /// they only assert relative properties (determinism, prev-sensitivity).
    ///
    /// If this test fails, the on-disk format changed. That is a migration, not
    /// a patch.
    #[test]
    fn chain_hash_matches_its_persisted_golden_value() {
        let fixed = PassportAuditEntry {
            id: Uuid::parse_str("019f7f0a-1077-7de0-b6c2-f03168422cbd").unwrap(),
            passport_id: "019f7f0a-1077-7de0-b6c2-f03168422cbd".into(),
            actor: "operator@example.com".into(),
            action: "published".into(),
            previous_status: Some("draft".into()),
            new_status: Some("active".into()),
            metadata: None,
            timestamp: "2026-07-20T10:19:53.888797800Z".parse().unwrap(),
            // Deliberately `Some`, against a golden value computed before this
            // field existed: the assertion below is what proves `request_id`
            // stays out of the hash. Set it to `None` and the test still
            // passes while asserting nothing.
            request_id: Some("019f7f0a-1077-7de0-b6c2-f03168422cbd".into()),
            prev_hash: None,
            entry_hash: None,
        };
        assert_eq!(
            fixed.chain_hash(GENESIS_PREV_HASH).unwrap(),
            "0592182c5db2456feb341752f9fb1e8f667ca1a8c25784f52d4bb005d0a05347"
        );
    }

    /// The wire shape of an unstamped entry is byte-identical to the shape that
    /// existed before `request_id` did — which is what keeps every already-signed
    /// evidence dossier verifying.
    #[test]
    fn an_unstamped_entry_does_not_serialise_the_field() {
        let json = serde_json::to_value(entry("created")).unwrap();
        assert!(
            json.get("requestId").is_none(),
            "a `None` request id must be omitted, not emitted as null"
        );
    }

    fn entry(action: &str) -> PassportAuditEntry {
        PassportAuditEntry {
            id: Uuid::now_v7(),
            passport_id: "p1".into(),
            actor: "actor".into(),
            action: action.into(),
            previous_status: None,
            new_status: None,
            metadata: None,
            timestamp: Utc::now(),
            request_id: None,
            prev_hash: None,
            entry_hash: None,
        }
    }

    /// Link a slice into a chain exactly as the storage layer does on append.
    fn chain(entries: &mut [PassportAuditEntry]) {
        let mut prev = GENESIS_PREV_HASH.to_owned();
        for e in entries.iter_mut() {
            let h = e.chain_hash(&prev).unwrap();
            e.prev_hash = Some(prev.clone());
            e.entry_hash = Some(h.clone());
            prev = h;
        }
    }

    #[test]
    fn chain_hash_is_deterministic_and_prev_sensitive() {
        let e = entry("created");
        assert_eq!(e.chain_hash("").unwrap(), e.chain_hash("").unwrap());
        assert_ne!(e.chain_hash("").unwrap(), e.chain_hash("deadbeef").unwrap());
    }

    /// An integer beyond 2^53 − 1 parses as JSON and is refused by the hasher.
    /// Each case is built by parsing text, as a request body or a stored row
    /// reaches the entry.
    fn entry_with_unhashable_metadata() -> PassportAuditEntry {
        let metadata: serde_json::Value =
            serde_json::from_str(r#"{"materialRecovery": {"recovered": 9007199254740993}}"#)
                .unwrap();
        entry("deactivated").with_metadata(metadata)
    }

    /// `metadata` is free JSON, so the hash is a refusal the caller can see and
    /// never a panic.
    #[test]
    fn chain_hash_refuses_metadata_the_hasher_cannot_hash() {
        let e = entry_with_unhashable_metadata();
        assert!(e.chain_hash(GENESIS_PREV_HASH).is_err());
    }

    /// A stored entry that cannot be hashed is a break at its index, naming its
    /// passport, and the entries before it still verify.
    #[test]
    fn verify_reports_an_unhashable_entry_as_a_break_at_its_index() {
        let mut es = vec![entry("created"), entry("published")];
        chain(&mut es);
        let mut bad = entry_with_unhashable_metadata();
        bad.prev_hash = es[1].entry_hash.clone();
        bad.entry_hash = Some("0".repeat(64));
        es.push(bad);
        let brk = verify_audit_chain(&es).expect_err("an unhashable entry is a break");
        assert_eq!(brk.index, 2);
        assert_eq!(brk.passport_id, "p1");
        assert!(brk.reason.contains("cannot be hashed"), "{}", brk.reason);
    }

    #[test]
    fn new_builds_from_a_plain_actor_string() {
        let e = PassportAuditEntry::new("p1", "created", "user-123", None, Some("draft"));
        assert_eq!(e.actor, "user-123");
        assert_eq!(e.action, "created");
        assert_eq!(e.new_status.as_deref(), Some("draft"));
    }

    #[test]
    fn intact_chain_verifies() {
        let mut es = [entry("created"), entry("published"), entry("suspended")];
        chain(&mut es);
        assert!(verify_audit_chain(&es).is_ok());
    }

    #[test]
    fn tampered_content_breaks_at_exact_index() {
        let mut es = [entry("created"), entry("published"), entry("retired")];
        chain(&mut es);
        es[1].new_status = Some("suspended".into()); // flip content, keep stored hash
        let brk = verify_audit_chain(&es).expect_err("tamper must be detected");
        assert_eq!(brk.index, 1);
        assert!(brk.reason.contains("tampered"));
    }

    #[test]
    fn broken_prev_link_detected() {
        let mut es = [entry("created"), entry("published")];
        chain(&mut es);
        es[1].prev_hash = Some("0000".into());
        assert_eq!(verify_audit_chain(&es).expect_err("break").index, 1);
    }

    #[test]
    fn unknown_field_is_rejected_at_deserialize() {
        let mut value = serde_json::to_value(entry("created")).unwrap();
        value["notARealField"] = serde_json::json!("sneaky");
        let result: Result<PassportAuditEntry, _> = serde_json::from_value(value);
        assert!(result.is_err(), "unknown field must fail to deserialize");
    }

    use proptest::prelude::*;

    proptest! {
        /// A freshly linked chain of any length verifies; flipping one entry's
        /// content after linking is detected as tampering at exactly that index.
        #[test]
        fn linked_chain_verifies_and_tamper_is_localized(
            actions in proptest::collection::vec("[a-z]{1,8}", 1..12usize),
            tamper_seed in any::<usize>(),
        ) {
            let mut es: Vec<PassportAuditEntry> = actions.iter().map(|a| entry(a)).collect();
            chain(&mut es);
            prop_assert!(verify_audit_chain(&es).is_ok());

            let idx = tamper_seed % es.len();
            let flipped = format!("{}-x", es[idx].new_status.as_deref().unwrap_or("s"));
            es[idx].new_status = Some(flipped);
            let brk = verify_audit_chain(&es).expect_err("tamper must be detected");
            prop_assert_eq!(brk.index, idx);
        }
    }
}

/// One archived version of a passport: the record as it stood, and when it
/// stopped standing.
///
/// ✅ COMPLIANCE-PIN: EN 18221:2026 clause 4.2.
///
/// 🚨 Nothing to do with `PassportStatus::Retired`, which is a terminal
/// lifecycle state. This is the standard's sense of the word: historical
/// versions of a passport that is still live. See
/// `ops/pg/0040_passport_version.sql` for why both wear the name.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PassportVersion {
    /// Row id, UUID v7.
    pub id: Uuid,
    /// The passport this is a version of.
    pub passport_id: String,
    /// The complete record as it stood, whole rather than a diff.
    pub doc: serde_json::Value,
    /// When this version stopped being current.
    pub superseded_at: DateTime<Utc>,
}

/// Where a node keeps the historical versions of its passports.
///
/// ✅ COMPLIANCE-PIN: EN 18221:2026 clause 4.2.
///
/// # What this is not
///
/// Not the audit trail, which records *that* a change happened and — on the
/// update path — carries no metadata at all, so it cannot reconstitute
/// anything. Not the continuity snapshot tier, which holds one rendered
/// **public** view per passport, refreshed rather than versioned; being
/// redacted it cannot satisfy the clause's access-restriction limb even in
/// principle.
///
/// And not `dpp_domain::ports::backup::BackupCopyPort`, the ESPR Art. 10(4)
/// back-up copy — the one on this list that is easiest to mis-read in the
/// *other* direction. Clause 4.2 expects archived versions to be held by the
/// back-up provider as well as by this node, so the provider is not exempt from
/// the clause. It is that the port carries no series — one copy per passport,
/// `retrieve` answering with one — so whatever a provider does about clause 4.2
/// happens outside it. This trait is the node's own side, and wiring a back-up
/// adapter leaves it unwired.
///
/// # Archiving begins at the first change, not at create
///
/// The clause is explicit about it, and the distinction is load-bearing: the
/// initial passport becomes historical the moment something replaces it, and
/// not before. A node that archived on create would hold a "version" that was
/// never superseded and would report it as the state at every time before the
/// first change — which is true, and which the live record already says.
///
/// # Read-side only
///
/// A version is written by the passport store itself, in the transaction of the
/// change that replaces it, because only there is the stored record at hand: a
/// caller holding a `Passport` holds a reading of it, upcast through the lens
/// chain, and a version taken from that would hold a shape the passport was
/// never signed in. So this trait has no method that archives a document.
#[async_trait]
pub trait PassportVersionStore: Send + Sync {
    /// Every archived version of `passport_id`, oldest first.
    ///
    /// # Errors
    ///
    /// Propagates the store's own failure.
    async fn versions(&self, passport_id: &str) -> Result<Vec<PassportVersion>, DppError>;

    /// The passport's stored record and the version that was current at `at`,
    /// read together.
    ///
    /// # Read under the passport's lock
    ///
    /// A change archives the record it replaces, stamped with the moment it
    /// takes the passport's lock, and the version is visible only once the change
    /// commits. Read apart from that lock, a moment between the stamp and the
    /// commit is answered with the record from before the change, and the same
    /// moment asked again afterwards with the record from after it; and a live
    /// record and a version read one after the other can each see a different
    /// side of one change. So both are read in one transaction that first waits
    /// for the passport's row: a change in progress commits before they are
    /// read, and one that starts later waits for the read and stamps a moment
    /// after [`StoredAt::read_at`]. A moment no later than that is answered the
    /// same way whenever it is asked.
    ///
    /// # Errors
    ///
    /// Propagates the store's own failure.
    async fn state_at(&self, passport_id: &str, at: DateTime<Utc>) -> Result<StoredAt, DppError>;
}

/// What [`PassportVersionStore::state_at`] read, in one transaction.
#[derive(Debug, Clone)]
pub struct StoredAt {
    /// The passport's record as stored now, or `None` when there is no such
    /// passport.
    pub live: Option<serde_json::Value>,
    /// The version that was current at the moment asked for, if one is archived.
    ///
    /// `None` means no archived version covers that moment: either the passport
    /// had not changed by then, or the moment is after its most recent change.
    /// In both cases [`Self::live`] is the answer.
    pub version: Option<PassportVersion>,
    /// The store's clock once it held the passport's row: the clock it stamps a
    /// version's `superseded_at` by. A moment after it may still be stamped by a
    /// change that has not happened, so it is not one this read can answer.
    pub read_at: DateTime<Utc>,
}
