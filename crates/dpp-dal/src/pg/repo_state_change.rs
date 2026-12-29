//! [`StateChangeLog`] on PostgreSQL: one transaction per state change.
//!
//! Every part of a [`StateChange`] is written by a helper the owning repository
//! also uses for its own writes, so there is one statement per table and this
//! file holds no SQL of its own. Passport writes stay in `repo_passport.rs`,
//! which keeps `passport_writers_are_known` meaningful.
//!
//! # The archive is written by the passport statements
//!
//! A change here writes the passport through `update_in_tx` or
//! `patch_with_determination_in_tx`,
//! which archive the stored record under the row lock in this transaction, as
//! they do for the repository's own writes. So the version and the change
//! commit together, and a write that creates a passport archives nothing.

use async_trait::async_trait;
use chrono::Utc;
use sqlx::{Postgres, Transaction};

use dpp_domain::{DppError, passport::Passport};
use dpp_types::state_change::{PassportWrite, StateChange, StateChangeLog};

use super::repo_audit::append_in_tx;
use super::repo_derivation_evidence::attach_in_tx;
use super::repo_discard_record::link_passport_in_tx;
use super::repo_passport::{PgPassportRepo, insert_passport_in_tx};
use super::repo_registry_sync::{queue_registration_in_tx, record_status_intent};
use super::repo_registry_transfer::queue_transfer_notice;
use super::repo_transfer::write_chain_over;
use super::repo_webhook::fan_out;
use super::{PgDal, db_err};

/// PostgreSQL implementation of [`StateChangeLog`].
pub struct PgStateChangeLog {
    dal: PgDal,
    passports: PgPassportRepo,
}

impl PgStateChangeLog {
    /// Construct a log sharing the given pool handle.
    pub fn new(dal: PgDal) -> Self {
        Self {
            passports: PgPassportRepo::new(dal.clone()),
            dal,
        }
    }

    async fn write_passport(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        write: PassportWrite,
    ) -> Result<Passport, DppError> {
        match write {
            PassportWrite::Insert(passport) => {
                insert_passport_in_tx(tx, &passport).await?;
                Ok(passport)
            }
            PassportWrite::Replace { passport, read } => {
                let stored = self
                    .passports
                    .current_for_update_in_tx(tx, passport.id)
                    .await?
                    .ok_or_else(|| DppError::NotFound(passport.id.to_string()))?;
                // As for a status below: what the caller decided on may have been
                // replaced since it was read.
                if stored.status != read.status {
                    return Err(DppError::InvalidTransition {
                        current: stored.status.to_string(),
                        required: read.status.to_string(),
                    });
                }
                if !same_content(&stored, &read)? {
                    return Err(DppError::InvalidTransition {
                        current: "changed by another request since it was read".into(),
                        required: "the passport as it was read".into(),
                    });
                }
                self.passports.update_in_tx(tx, &passport).await?;
                Ok(passport)
            }
            PassportWrite::Status(id, status) => {
                let mut passport = self
                    .passports
                    .current_for_update_in_tx(tx, id)
                    .await?
                    .ok_or_else(|| DppError::NotFound(id.to_string()))?;
                // The caller checked this transition on a read taken before the
                // lock, and a change committed since may have moved the passport
                // on. A refusal writes nothing, the version included.
                if !passport.status.can_transition_to(&status) {
                    return Err(DppError::InvalidTransition {
                        current: passport.status.to_string(),
                        required: status.to_string(),
                    });
                }
                passport.status = status;
                passport.updated_at = Utc::now();
                self.passports.update_in_tx(tx, &passport).await?;
                Ok(passport)
            }
            PassportWrite::Patch {
                id,
                delta,
                determination,
            } => {
                self.passports
                    .patch_with_determination_in_tx(tx, id, delta, determination.as_ref())
                    .await
            }
        }
    }
}

/// What this node writes beside a passport's content, whenever it is ready: the
/// seal when the provider answers, the lint result when it is asked for again.
/// Neither is a change a publish has to give way to. A publish stores the lint result
/// it signed, over one written meanwhile: that one was made of the draft, and may
/// report what publishing has settled.
const WRITTEN_BESIDE_THE_CONTENT: [&str; 2] = ["seal", "lintResult"];

/// Whether two readings of one passport hold the same content.
fn same_content(a: &Passport, b: &Passport) -> Result<bool, DppError> {
    let content = |passport: &Passport| {
        let mut doc = serde_json::to_value(passport)
            .map_err(|e| DppError::Internal(format!("serialize: {e}")))?;
        if let Some(members) = doc.as_object_mut() {
            for member in WRITTEN_BESIDE_THE_CONTENT {
                members.remove(member);
            }
        }
        Ok::<_, DppError>(doc)
    };
    Ok(content(a)? == content(b)?)
}

#[async_trait]
impl StateChangeLog for PgStateChangeLog {
    async fn commit(&self, change: StateChange) -> Result<Option<Passport>, DppError> {
        let StateChange {
            passport,
            transfer_chain,
            registration,
            transfer_notice,
            registry_intent,
            discard_record_link,
            derivation_evidence,
            audit,
            webhook,
        } = change;

        let mut tx = self.dal.begin().await?;

        let written = match passport {
            Some(write) => Some(self.write_passport(&mut tx, write).await?),
            None => None,
        };
        if let Some(over) = &transfer_chain {
            write_chain_over(&mut *tx, over).await?;
        }
        if let Some(payload) = &registration {
            let passport = written.as_ref().ok_or_else(|| {
                DppError::Internal(
                    "a registration is queued only with the passport it registers".into(),
                )
            })?;
            queue_registration_in_tx(&mut tx, passport.id, payload).await?;
        }
        if let Some((transfer_id, payload)) = &transfer_notice {
            let chain = transfer_chain.as_ref().ok_or_else(|| {
                DppError::Internal(
                    "a transfer notice is queued only with the chain that accepted it".into(),
                )
            })?;
            queue_transfer_notice(&mut *tx, *transfer_id, chain.chain.passport_id(), payload)
                .await?;
        }
        if let Some(intent) = registry_intent {
            let passport = written.as_ref().ok_or_else(|| {
                DppError::Internal(
                    "a registry status is recorded only with the passport it describes".into(),
                )
            })?;
            record_status_intent(&mut *tx, passport.id, intent).await?;
        }
        if let Some((record_id, passport)) = discard_record_link {
            link_passport_in_tx(&mut *tx, record_id, passport).await?;
        }
        if let Some(evidence) = &derivation_evidence {
            attach_in_tx(&mut tx, evidence).await?;
        }
        append_in_tx(&mut tx, audit).await?;
        if let Some(event) = &webhook {
            fan_out(
                &mut *tx,
                &event.event_type,
                &event.body,
                event.request_id.as_deref(),
            )
            .await?;
        }

        tx.commit().await.map_err(db_err)?;
        Ok(written)
    }
}
