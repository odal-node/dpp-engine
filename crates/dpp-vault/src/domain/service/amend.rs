//! `amend` — issue a corrected successor to a published passport.
//!
//! A published passport's content is immutable: the retention guard refuses
//! every write outside `RETENTION_MUTABLE_FIELDS`, and its signatures commit to
//! the bytes it was published with. Correcting one is therefore not an edit but
//! an *issuance* — a new record carrying `supersedesId` back to the record it
//! replaces, with the predecessor moved to the terminal `Superseded` state and
//! kept, never deleted.
//!
//! The product's printed carrier keeps working. The successor carries its
//! predecessor's carrier serial, level and lot, so the label names both records,
//! and the label lookup (`PassportService::resolve_label`) serves the one that
//! was not superseded. A successor issued before it carried the serial is
//! reached by walking forward from the superseded record.
//!
//! The predecessor's public `/public/dpp/{id}` URL resolves to its published
//! successor, so a carrier already in the field reaches the current record. The
//! authenticated `/api/v1/dpp/{id}` route still returns the retained predecessor
//! and its live `superseded` status. The public resolver serves the successor's
//! signed view and names the record it returned; it does not rewrite the
//! predecessor's frozen proof.
//!
//! The mechanism this uses was modelled before it had a caller.
//! `PassportStatus::Superseded`, `Passport::version`, `Passport::supersedes_id`
//! and the `Published → Superseded` transition all already exist, and
//! `PROTECTED_PATCH_FIELDS` names the intended flow in its own comment on
//! `applicableInstruments`: *"a mis-recorded set is corrected by superseding the
//! passport, never by patching a published record's legal basis."* This module
//! is that route.

use chrono::Utc;
use dpp_common::{event, event_codes};
use dpp_domain::{
    error::DppError,
    passport::{Passport, PassportId},
    status::PassportStatus,
};
use dpp_types::{
    audit::PassportAuditEntry,
    auth::AuthContext,
    state_change::{PassportWrite, StateChange},
};

use super::PassportService;
use super::create::{apply_compliance, apply_lint, apply_patch, guard_personal_data};

/// Why an amendment did not complete.
///
/// Its two halves are two commits, and the caller's next step depends on which one
/// failed: nothing was published, or a passport they do not know of is live.
#[derive(Debug, thiserror::Error)]
pub enum AmendError {
    /// Nothing was published, and the passport is as it was.
    #[error(transparent)]
    Refused(#[from] DppError),
    /// The successor is published, and the passport it corrects was not superseded.
    #[error("{successor} is published but its predecessor was not superseded: {cause}")]
    PredecessorKept {
        /// The passport that was published.
        successor: PassportId,
        /// Why the predecessor was not superseded.
        cause: DppError,
    },
}

impl PassportService {
    /// Issue a corrected successor to a published passport.
    ///
    /// Writes a new `Draft` derived from `id`, applies `patch` to it, runs it
    /// through the ordinary publish pipeline, and only then moves the
    /// predecessor to `Superseded`. The predecessor keeps its signatures, its
    /// seal and its retention lock, and stays readable on `/api/v1/dpp/{id}` and
    /// in the audit trail — superseding a passport withdraws it from being
    /// *current*, never from being *stored*. Its public by-id URL resolves to the
    /// published successor; see the module doc.
    ///
    /// # Ordering
    ///
    /// The predecessor is superseded **last**, deliberately. If the successor
    /// fails to publish — a schema gate, a compliance violation, a signing
    /// failure — the predecessor is untouched and still the live passport for
    /// its product, which is the recoverable direction. Superseding first would
    /// leave a product with no current passport whenever a publish was refused.
    ///
    /// # Errors
    ///
    /// [`AmendError::Refused`] with [`DppError::InvalidTransition`] if the
    /// passport is not `Published`, whatever [`PassportService::publish`] returns
    /// if the successor is refused, and [`DppError::NotFound`] if `id` does not
    /// exist. [`AmendError::PredecessorKept`] if the successor was published and
    /// the predecessor could not be superseded, because another request suspended
    /// or ended it in between, for one.
    #[tracing::instrument(skip(self, patch, reason), fields(passport_id = %id, successor_id = tracing::field::Empty))]
    pub async fn amend(
        &self,
        id: PassportId,
        patch: serde_json::Value,
        reason: Option<String>,
        auth: &AuthContext,
    ) -> Result<Passport, AmendError> {
        let predecessor = self.find_by_id(id).await?;

        // `Published` is the only state that can be superseded — a draft is
        // edited in place, and `Suspended`, `Retired`, `Superseded` and
        // `Deactivated` are either reversible or terminal by another route.
        // Asking the state machine rather than matching on the variant keeps
        // this in step with `can_transition_to` if the table ever widens.
        if !predecessor
            .status
            .can_transition_to(&PassportStatus::Superseded)
        {
            return Err(AmendError::Refused(DppError::InvalidTransition {
                current: predecessor.status.to_string(),
                required: PassportStatus::Published.to_string(),
            }));
        }

        let mut successor = self.draft_successor(&predecessor, &patch)?;
        // The predecessor is not recorded as replaced until the successor is
        // published, so what counts for the successor is named here.
        let mut replaced = vec![predecessor.id];
        replaced.extend(self.replaced_passports(&predecessor).await?);
        let found = self.found_evidence(&successor, &replaced).await?;
        apply_lint(&mut successor, &found);
        let successor_id = successor.id;
        tracing::Span::current().record("successor_id", successor_id.to_string().as_str());

        self.repo.create(successor).await?;

        // The ordinary publish pipeline, unmodified: schema gate, product-group
        // validation, mandatory-content check, signing, registry sync, snapshot.
        // An amendment that could skip any of those would be a way to publish
        // content the create path refuses.
        let published = self.publish_for_amend(successor_id, auth).await?;

        self.supersede_predecessor(&predecessor, successor_id, reason, auth)
            .await
            .map_err(|cause| AmendError::PredecessorKept {
                successor: successor_id,
                cause,
            })?;

        Ok(self.settle_lint_of(published).await)
    }

    /// Build the successor draft from `predecessor`, with `patch` applied.
    ///
    /// Everything that describes the *product* is inherited; everything that
    /// describes the *record* is reset.
    fn draft_successor(
        &self,
        predecessor: &Passport,
        patch: &serde_json::Value,
    ) -> Result<Passport, DppError> {
        let mut successor = predecessor.clone();

        // ── Record identity ──────────────────────────────────────────────
        // A new id, not the predecessor's. This is forced rather than chosen:
        // `id` is the primary key and `supersedes_id` is a self-referencing
        // foreign key onto it, so a successor sharing its predecessor's id
        // could neither be inserted nor point anywhere meaningful.
        successor.id = PassportId::new();
        successor.version = predecessor.version.saturating_add(1);
        successor.supersedes_id = Some(predecessor.id);
        successor.status = PassportStatus::Draft;
        successor.created_at = Utc::now();
        successor.updated_at = Utc::now();

        // ── Label, kept ──────────────────────────────────────────────────
        // The label on the object does not change when the record does. A
        // passport that attributed no carrier serial prints one derived from its
        // id, and the successor's new id would derive a different one, so its
        // carrier would name nothing the object carries. Carrying the effective
        // serial forward explicitly keeps the printed label naming every record
        // in the chain, and `resolve_label` picks the current one. `carrierSerial`
        // is a protected field, so the patch below cannot undo this.
        successor.carrier_serial = Some(predecessor.effective_carrier_serial().into_owned());

        // ── Proof, cleared ───────────────────────────────────────────────
        // Every artefact below commits to the predecessor's bytes. Carrying any
        // of them onto a record with different content would produce a passport
        // that fails its own verification and reads as tampering.
        successor.jws_signature = None;
        successor.public_jws_signature = None;
        successor.disclosure_signatures.clear();
        successor.seal = None;
        successor.qr_code_url = None;
        successor.published_at = None;

        // ── Retention, restarted ─────────────────────────────────────────
        // Both are sealed by `publish` from the product group's retention
        // period. The successor's clock runs from its own publication; the
        // predecessor keeps the lock it already has.
        successor.retention_locked = false;
        successor.retention_until = None;

        // ── Schema version, inherited ────────────────────────────────────
        // Deliberately *not* refreshed to the catalog's current version. An
        // amendment corrects content; moving a passport to a newer schema is a
        // separate act with its own lens and its own review. It also matters for
        // disclosure: access classes are read from the schema version's own
        // annotations, so silently advancing it here would change who may see
        // which field as a side effect of fixing a typo.
        //
        // The consequence is deliberate too — a passport amended years after
        // issuance is re-signed under the classes that governed it originally.

        apply_patch(&mut successor, patch)?;
        guard_personal_data(&successor)?;
        apply_compliance(&mut successor, &*self.compliance)?;

        Ok(successor)
    }

    /// Move the predecessor to `Superseded` and record why.
    ///
    /// Shared with [`PassportService::supersede`], the link route, which reaches
    /// the same terminal transition from the other direction: there the
    /// successor was created and published independently and is merely named,
    /// here it was just issued from a patch. Everything downstream of the
    /// transition — the status write, the audit entry, the emitted subject and
    /// its payload, the snapshot reconcile — is identical for both, and a second
    /// copy of it is how the two routes would drift into emitting
    /// `dpp.passport.superseded` under two different payload shapes.
    ///
    /// Returns the retired predecessor, which the link route answers with.
    pub(super) async fn supersede_predecessor(
        &self,
        predecessor: &Passport,
        successor_id: PassportId,
        reason: Option<String>,
        auth: &AuthContext,
    ) -> Result<Passport, DppError> {
        let prev_status = predecessor.status.to_string();

        let mut entry = PassportAuditEntry::new(
            &predecessor.id.to_string(),
            "superseded",
            &auth.user_id,
            Some(&prev_status),
            Some(&PassportStatus::Superseded.to_string()),
        );
        let mut metadata = serde_json::json!({ "successorId": successor_id.to_string() });
        if let Some(r) = reason
            && let Some(obj) = metadata.as_object_mut()
        {
            obj.insert("reason".into(), serde_json::Value::String(r));
        }
        entry = entry.with_metadata(metadata);
        let event = Self::event(
            event::subjects::PASSPORT_SUPERSEDED,
            serde_json::json!({
                "passportId": predecessor.id.to_string(),
                "successorId": successor_id.to_string(),
                "status": PassportStatus::Superseded.to_string(),
                "previousStatus": prev_status,
            }),
        );

        // The one write that can leave the node inconsistent: the successor is
        // published and live, so a failure here means two live passports for one
        // product. Logged with a stable code and both ids so the pair can be
        // reconciled — the successor is valid and must not be discarded.
        let superseded = match self
            .commit_passport_change(
                StateChange::new(entry).with_passport(PassportWrite::Status(
                    predecessor.id,
                    PassportStatus::Superseded,
                )),
                event,
            )
            .await
        {
            Ok(p) => p,
            Err(e) => {
                tracing::error!(
                    code = event_codes::SUPERSEDE_INCOMPLETE,
                    passport_id = %predecessor.id,
                    successor_id = %successor_id,
                    error = %e,
                    "successor published but predecessor was not superseded — \
                     both are live and the pair needs reconciling"
                );
                return Err(e);
            }
        };

        // A superseded passport keeps serving publicly, like a retired or
        // deactivated one — products made under the old specification are still
        // in the field carrying carriers that resolve to it. The reconcile is
        // still needed, and for the opposite reason to a withdrawal: the stored
        // snapshot has to be refreshed to carry the new status rather than the
        // old one, not removed. Same reconcile `suspend` and `retire` do, and
        // non-fatal for the same reason: the database is the source of truth.
        self.enqueue_snapshot_reconcile(superseded.id).await;

        // Deliberately *not* enqueued: a registry status intent for the
        // predecessor. `RegistryStatusIntent` has only `Suspended` and
        // `Deactivated`, and supersession is neither — the passport was not
        // withdrawn and the product was not retired. Registering the successor
        // already happened inside `publish`, so the registry holds both. What it
        // should hold is a question about the registry's own contract, which is
        // still unverified against the specification; inventing an intent here
        // would encode a guess in a durable outbox row.

        Ok(superseded)
    }
}

#[cfg(test)]
mod lifecycle_tests {
    use dpp_domain::DppError;

    use super::AmendError;
    use crate::domain::service::test_support::{auth, draft, service};

    #[tokio::test]
    async fn an_unpublished_draft_cannot_be_amended_as_a_successor() {
        let harness = service();
        let predecessor = harness.store(draft()).await;

        let result = harness
            .service
            .amend(
                predecessor.id,
                serde_json::json!({ "productName": "Corrected passport" }),
                None,
                &auth(),
            )
            .await;

        assert!(matches!(
            result,
            Err(AmendError::Refused(DppError::InvalidTransition { .. }))
        ));
        assert_eq!(
            harness
                .service
                .find_by_id(predecessor.id)
                .await
                .unwrap()
                .status,
            dpp_domain::status::PassportStatus::Draft
        );
    }
}
