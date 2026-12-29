//! One drain pass over the registry transfer-notification outbox.
//!
//! Fetches due rows, notifies each against the `RegistrySyncPort`, and records
//! the terminal (`notified`/`rejected`) or transient (backoff) outcome on the
//! row. Extracted from the node's background loop so the drain semantics are
//! unit-testable with a mock port — the loop in `main` just calls this on a
//! timer.
//!
//! Mirrors `registry_drain` deliberately: the two queues differ in what they
//! send, not in how they behave when the registry is slow, down, or refuses.

use std::sync::Arc;

use dpp_domain::ports::registry_sync::{RegistrySyncPort, TransferReport};
use dpp_domain::transfer::TransferRecord;
use dpp_types::{RegistrySyncOutbox, RegistrySyncStatus, RegistryTransferOutbox};
use tokio_util::sync::CancellationToken;

use super::drain::recorded;

/// Outcome tallies for one drain pass — surfaced to metrics and asserted in tests.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct TransferDrainStats {
    /// Rows that reached terminal `notified`.
    pub notified: u32,
    /// Rows the registry terminally `rejected`.
    pub rejected: u32,
    /// Rows that failed transiently, and rows whose outcome could not be written down. Both
    /// are taken up again.
    pub retried: u32,
    /// Rows dropped from draining because their payload was corrupt, or refused
    /// by the adapter's own checks before it was sent.
    pub skipped: u32,
    /// Rows held back because the passport's own registration has not been
    /// accepted by the registry yet, so there is no record to amend.
    pub deferred: u32,
}

/// Drain up to `batch` due rows once.
///
/// Never panics and never propagates: a per-row failure is recorded on the row
/// (`mark_*`) and the pass continues, so one bad row cannot stall the queue. A
/// row is only ever removed from the due set by reaching a terminal state or a
/// future `next_attempt_at` — it is never silently dropped.
///
/// A transfer can be accepted before its passport's registration has drained,
/// so `registrations` is consulted for the registry's record id. Until that
/// registration is accepted there is nothing to amend, and the row is backed
/// off rather than sent unattached or discarded — the registration is almost
/// certainly still in flight.
pub async fn drain_once(
    outbox: &Arc<dyn RegistryTransferOutbox>,
    registrations: &Arc<dyn RegistrySyncOutbox>,
    registry_sync: &Arc<dyn RegistrySyncPort>,
    batch: i64,
    stop: &CancellationToken,
) -> TransferDrainStats {
    let mut stats = TransferDrainStats::default();
    let due = match outbox.due(batch).await {
        Ok(rows) => rows,
        Err(e) => {
            tracing::warn!(error = %e, "registry transfer outbox drain: query failed");
            return stats;
        }
    };
    for row in due {
        // Between two rows, so that a stop does not leave one done and unrecorded.
        if stop.is_cancelled() {
            break;
        }
        let tid = row.transfer_id;
        let record: TransferRecord = match serde_json::from_value(row.payload) {
            Ok(r) => r,
            Err(e) => {
                // A row whose payload cannot be read can never be notified —
                // mark it rejected so it stops draining and a human notices.
                let write = outbox
                    .mark_rejected(tid, format!("corrupt payload: {e}"))
                    .await;
                recorded(tid, "rejected", write);
                stats.skipped += 1;
                continue;
            }
        };
        // Which registry record does this handover amend? Only the ruling on the
        // registration can say. No registration identifier yet means the
        // registration has not been accepted — hold the row rather than sending a
        // notification the registry cannot attach to anything.
        //
        // 🚨 Only a `registered` row holds that identifier. While a row is
        // `submitted` the same column holds the submission's correlation
        // identifier, which names no record and must never be sent as one.
        let registry_id = registrations
            .pending_for(row.passport_id)
            .await
            .ok()
            .flatten()
            .filter(|r| r.status == RegistrySyncStatus::Registered)
            .and_then(|r| r.registry_id)
            .filter(|id| !id.trim().is_empty());
        let Some(registry_id) = registry_id else {
            // Deferred, not failed — see `mark_deferred`. This row is waiting on
            // the passport's registration, which is the drain working, and
            // `stats.deferred` below has always counted it as such; the
            // distinction used to be lost at the persistence boundary.
            let write = outbox
                .mark_deferred(
                    tid,
                    "awaiting the passport's own registry registration".into(),
                )
                .await;
            recorded(tid, "deferred", write);
            stats.deferred += 1;
            continue;
        };

        let started = std::time::Instant::now();
        let outcome = registry_sync.notify_transfer(&record, &registry_id).await;
        metrics::histogram!("registry_transfer_drain_seconds")
            .record(started.elapsed().as_secs_f64());
        match outcome {
            // Taken, or already held: an earlier attempt under the same key got
            // through. Either way the registry has the notification and sending
            // it again would be wrong. Already held does not say the handover was
            // applied, and no route that would say so has been seen, so the row
            // closes on the registry's word that it holds the notification.
            Ok(TransferReport::Accepted) => {
                // A failed write leaves the row pending, and the next pass sends
                // it again under the same key, which the registry answers as
                // already held. That recovers; this says why it had to.
                if let Err(e) = outbox.mark_notified(tid, registry_id.clone()).await {
                    tracing::warn!(
                        transfer_id = %tid,
                        error = %e,
                        "the registry holds the transfer notification but the outbox write failed"
                    );
                }
                stats.notified += 1;
            }
            Ok(TransferReport::Refused { reason }) => {
                tracing::warn!(
                    passport_id = %row.passport_id,
                    transfer_id = %tid,
                    reason = %reason,
                    "registry rejected transfer notification"
                );
                let write = outbox
                    .mark_rejected(
                        tid,
                        format!("registry rejected transfer notification: {reason}"),
                    )
                    .await;
                if recorded(tid, "rejected", write) {
                    metrics::counter!("registry_transfer_rejected_total").increment(1);
                    stats.rejected += 1;
                } else {
                    stats.retried += 1;
                }
            }
            // Received and not yet applied, or a state this node has no name for:
            // neither is a verdict, and closing the row on either would record a
            // handover the registry may not have taken, which its record never
            // learns of. The notification stays open as a failed attempt: it backs
            // off, counts toward the stalled rollup, and is sent again under the
            // same idempotency key, which is what makes that the same notification
            // and not a second. When the registry answers a replay is unobserved: an
            // answer naming the replayed key closes the row as already held, above,
            // and one that never settles is for a person.
            Ok(TransferReport::Processing) => {
                let write = outbox
                    .mark_attempt_failed(
                        tid,
                        "the registry has the notification and has not applied it yet — sending \
                         it again under the same key"
                            .into(),
                    )
                    .await;
                recorded(tid, "failed attempt", write);
                stats.retried += 1;
            }
            Ok(other) => {
                let write = outbox
                    .mark_attempt_failed(
                        tid,
                        format!(
                            "the registry answered a transfer notification with a state this \
                             node has no name for ({other:?}) — sending it again under the \
                             same key"
                        ),
                    )
                    .await;
                recorded(tid, "failed attempt", write);
                stats.retried += 1;
            }
            // The adapter's own checks refused the notification before sending
            // it. Its payload was fixed when the transfer was accepted, so sending
            // it again cannot change that answer: it is rejected with the reason,
            // as `registry_drain` does with a registration. Every failure to
            // reach or hear from the registry arrives as another variant and is
            // retried below.
            Err(dpp_domain::DppError::Validation(e)) => {
                let reason = format!("refused before sending: {e}");
                if let Err(write) = outbox.mark_rejected(tid, reason.clone()).await {
                    // Not closed, so it backs off like any failure rather than
                    // being checked again on every pass.
                    tracing::warn!(
                        transfer_id = %tid,
                        error = %write,
                        "a refused transfer notification could not be recorded as rejected"
                    );
                    recorded(
                        tid,
                        "failed attempt",
                        outbox.mark_attempt_failed(tid, reason).await,
                    );
                    stats.retried += 1;
                } else {
                    stats.skipped += 1;
                }
            }
            Err(e) => {
                // Transient/unreachable — back off and retry. The row stays.
                recorded(
                    tid,
                    "failed attempt",
                    outbox.mark_attempt_failed(tid, e.to_string()).await,
                );
                stats.retried += 1;
            }
        }
    }
    stats
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    use async_trait::async_trait;
    use chrono::Utc;
    use dpp_domain::DppError;
    use dpp_domain::operator::{OperatorRole, ResponsibleOperator};
    use dpp_domain::passport::PassportId;
    use dpp_domain::ports::registry_sync::{
        RegistrationRequest, RegistryRecord, SubmissionAcknowledgement, SubmissionReport,
    };
    use dpp_domain::transfer::{TransferChain, TransferReason};
    use dpp_types::{
        RegistryStatusIntent, RegistrySyncCounts, RegistrySyncRow, RegistrySyncStatus,
        RegistryTransferCounts, RegistryTransferRow, RegistryTransferStatus,
    };
    use uuid::Uuid;

    fn operator(did: &str, name: &str) -> ResponsibleOperator {
        ResponsibleOperator {
            did: did.to_owned(),
            name: name.to_owned(),
            role: OperatorRole::Manufacturer,
            eu_operator_id: None,
            eu_operator_id_scheme: None,
            registered_trade_name: None,
            postal_address: None,
            electronic_address: None,
            country: "DE".to_owned(),
            identifier: None,
        }
    }

    fn record() -> TransferRecord {
        TransferRecord {
            transfer_id: Uuid::now_v7(),
            passport_id: PassportId::new(),
            from_operator: operator("did:web:old.example", "Old Operator GmbH"),
            to_operator: operator("did:web:new.example", "New Operator GmbH"),
            reason: TransferReason::Sale,
            from_signature: Some("jws-from".to_owned()),
            node_acceptance_attestation: Some("jws-to".to_owned()),
            initiated_at: Utc::now(),
            completed_at: Some(Utc::now()),
            rejected_at: None,
            cancelled_at: None,
            notes: None,
            effective_at: None,
            evidence_refs: None,
        }
    }

    fn row_from(record: &TransferRecord) -> RegistryTransferRow {
        RegistryTransferRow {
            transfer_id: record.transfer_id,
            passport_id: record.passport_id,
            status: RegistryTransferStatus::Pending,
            payload: serde_json::to_value(record).unwrap(),
            registry_id: None,
            message: None,
            attempts: 0,
            next_attempt_at: Utc::now(),
        }
    }

    #[derive(Default)]
    struct FakeOutbox {
        rows: Mutex<Vec<RegistryTransferRow>>,
        notified: Mutex<Vec<Uuid>>,
        rejected: Mutex<Vec<String>>,
        failed: Mutex<Vec<String>>,
        /// Rows held pending a precondition. Separate from `failed` because the
        /// whole point of `mark_deferred` is that the two are different things.
        deferred: Mutex<Vec<String>>,
        /// The database does not answer when a rejection is written.
        rejecting_fails: bool,
    }

    #[async_trait]
    impl RegistryTransferOutbox for FakeOutbox {
        async fn commit_accept(
            &self,
            _chain: &TransferChain,
            _transfer_id: Uuid,
            _payload: serde_json::Value,
        ) -> Result<(), DppError> {
            unreachable!("the drain never enqueues")
        }
        async fn due(&self, _limit: i64) -> Result<Vec<RegistryTransferRow>, DppError> {
            Ok(self.rows.lock().unwrap().clone())
        }
        async fn mark_notified(&self, id: Uuid, _registry_id: String) -> Result<(), DppError> {
            self.notified.lock().unwrap().push(id);
            Ok(())
        }
        async fn mark_rejected(&self, _id: Uuid, message: String) -> Result<(), DppError> {
            if self.rejecting_fails {
                return Err(DppError::Internal("the database stopped answering".into()));
            }
            self.rejected.lock().unwrap().push(message);
            Ok(())
        }
        async fn mark_attempt_failed(&self, _id: Uuid, message: String) -> Result<(), DppError> {
            self.failed.lock().unwrap().push(message);
            Ok(())
        }
        async fn mark_deferred(&self, _id: Uuid, message: String) -> Result<(), DppError> {
            self.deferred.lock().unwrap().push(message);
            Ok(())
        }
        async fn rows_for(
            &self,
            _passport_id: PassportId,
        ) -> Result<Vec<RegistryTransferRow>, DppError> {
            Ok(Vec::new())
        }
        async fn status_counts(
            &self,
            _stall_threshold: i32,
        ) -> Result<RegistryTransferCounts, DppError> {
            Ok(RegistryTransferCounts::default())
        }
    }

    /// Stands in for the registration outbox. `registry_id` is `None` when the
    /// passport's own registration has not been accepted yet, and `status` is
    /// where the row stands: a `submitted` row holds the submission's
    /// correlation identifier in the same column.
    struct FakeRegistrations {
        registry_id: Option<String>,
        status: RegistrySyncStatus,
    }

    #[async_trait]
    impl RegistrySyncOutbox for FakeRegistrations {
        async fn commit_publish(
            &self,
            _passport: &dpp_domain::passport::Passport,
            _payload: serde_json::Value,
        ) -> Result<(), DppError> {
            unreachable!("the transfer drain never registers")
        }
        async fn enqueue_status(
            &self,
            _passport_id: PassportId,
            _intent: RegistryStatusIntent,
        ) -> Result<(), DppError> {
            unreachable!("the transfer drain never records status intent")
        }
        async fn due(&self, _limit: i64) -> Result<Vec<RegistrySyncRow>, DppError> {
            unreachable!("the transfer drain never drains registrations")
        }
        async fn mark_submitted(
            &self,
            _passport_id: PassportId,
            _registry_id: String,
        ) -> Result<(), DppError> {
            unreachable!("the transfer drain never registers")
        }
        async fn mark_submitted_noting(
            &self,
            _passport_id: PassportId,
            _message: String,
        ) -> Result<(), DppError> {
            unreachable!("the transfer drain never registers")
        }
        async fn record_handle(
            &self,
            _passport_id: PassportId,
            _correlation_id: &str,
        ) -> Result<bool, DppError> {
            unreachable!("the transfer drain never records a handle")
        }
        async fn abandon(
            &self,
            _passport_id: PassportId,
            _message: String,
        ) -> Result<bool, DppError> {
            unreachable!("the transfer drain never abandons a registration")
        }
        async fn mark_deactivated(
            &self,
            _passport_id: PassportId,
            _message: String,
        ) -> Result<(), DppError> {
            unreachable!("the transfer drain never registers")
        }
        async fn mark_registered(
            &self,
            _passport_id: PassportId,
            _registry_id: String,
        ) -> Result<(), DppError> {
            unreachable!()
        }
        async fn mark_rejected(
            &self,
            _passport_id: PassportId,
            _message: String,
        ) -> Result<(), DppError> {
            unreachable!()
        }
        async fn resubmit(
            &self,
            _passport_id: PassportId,
            _failed: &str,
            _payload: serde_json::Value,
            _message: String,
        ) -> Result<(), DppError> {
            unreachable!()
        }
        async fn mark_attempt_failed(
            &self,
            _passport_id: PassportId,
            _message: String,
        ) -> Result<(), DppError> {
            unreachable!()
        }
        async fn pending_for(
            &self,
            passport_id: PassportId,
        ) -> Result<Option<RegistrySyncRow>, DppError> {
            Ok(Some(RegistrySyncRow {
                passport_id,
                status: self.status,
                status_intent: None,
                registry_id: self.registry_id.clone(),
                payload: None,
                message: None,
                attempts: 0,
                next_attempt_at: Utc::now(),
            }))
        }
        async fn status_counts(
            &self,
            _stall_threshold: i32,
        ) -> Result<RegistrySyncCounts, DppError> {
            Ok(RegistrySyncCounts::default())
        }
        async fn unregistered_published_count(&self) -> Result<i64, DppError> {
            unreachable!("the transfer drain never reconciles registrations")
        }
    }

    enum Outcome {
        /// The registry took the notification.
        Notified,
        /// A replayed key: an earlier attempt got through.
        AlreadyHeld,
        /// Received and not yet applied.
        Processing,
        /// Refused.
        Rejected,
        /// A state the port has no name for.
        Unrecognised,
        Transient,
        /// The adapter's own checks refused the notification before sending it.
        RefusedBeforeSending,
    }

    struct FakePort {
        outcome: Outcome,
        /// Records the drain actually handed to the port, with the registry
        /// record id it attached them to.
        seen: Mutex<Vec<(TransferRecord, String)>>,
    }

    #[async_trait]
    impl RegistrySyncPort for FakePort {
        async fn register(
            &self,
            _request: RegistrationRequest,
        ) -> Result<SubmissionAcknowledgement, DppError> {
            unreachable!("the transfer drain never registers")
        }
        async fn check_submission(&self, _id: &str) -> Result<SubmissionReport, DppError> {
            unreachable!("the transfer drain never polls a submission")
        }
        async fn check_status(&self, _registration_id: &str) -> Result<RegistryRecord, DppError> {
            unreachable!("the transfer drain never checks status")
        }
        async fn notify_transfer(
            &self,
            record: &TransferRecord,
            registry_id: &str,
        ) -> Result<TransferReport, DppError> {
            self.seen
                .lock()
                .unwrap()
                .push((record.clone(), registry_id.to_owned()));
            match self.outcome {
                Outcome::Notified => Ok(TransferReport::Accepted),
                Outcome::AlreadyHeld => Ok(TransferReport::Accepted),
                Outcome::Processing => Ok(TransferReport::Processing),
                Outcome::Rejected => Ok(TransferReport::Refused {
                    reason: "no such record".into(),
                }),
                Outcome::Unrecognised => Ok(TransferReport::Unrecognised {
                    state: "UNDER_REVIEW".into(),
                }),
                Outcome::Transient => Err(DppError::Internal("registry unreachable".into())),
                Outcome::RefusedBeforeSending => Err(DppError::Validation(
                    "the incoming operator has no clause 6 route"
                        .to_owned()
                        .into(),
                )),
            }
        }
    }

    fn fakes(outcome: Outcome, rows: Vec<RegistryTransferRow>) -> (Arc<FakeOutbox>, Arc<FakePort>) {
        (
            Arc::new(FakeOutbox {
                rows: Mutex::new(rows),
                ..Default::default()
            }),
            Arc::new(FakePort {
                outcome,
                seen: Mutex::new(Vec::new()),
            }),
        )
    }

    /// Drain with the passport's registration already accepted.
    async fn run(outbox: &Arc<FakeOutbox>, port: &Arc<FakePort>) -> TransferDrainStats {
        run_with_registry_id(outbox, port, Some("EU-REG-1".to_owned())).await
    }

    async fn run_with_registry_id(
        outbox: &Arc<FakeOutbox>,
        port: &Arc<FakePort>,
        registry_id: Option<String>,
    ) -> TransferDrainStats {
        run_with_row(outbox, port, registry_id, RegistrySyncStatus::Registered).await
    }

    async fn run_with_row(
        outbox: &Arc<FakeOutbox>,
        port: &Arc<FakePort>,
        registry_id: Option<String>,
        status: RegistrySyncStatus,
    ) -> TransferDrainStats {
        let registrations: Arc<dyn RegistrySyncOutbox> = Arc::new(FakeRegistrations {
            registry_id,
            status,
        });
        drain_once(
            &(outbox.clone() as Arc<dyn RegistryTransferOutbox>),
            &registrations,
            &(port.clone() as Arc<dyn RegistrySyncPort>),
            10,
            &CancellationToken::new(),
        )
        .await
    }

    /// The whole point of the outbox: the record that reaches the registry is
    /// the one the operators signed, both parties and both signatures intact.
    #[tokio::test]
    async fn a_notified_transfer_closes_the_row_with_its_signatures_intact() {
        let rec = record();
        let (outbox, port) = fakes(Outcome::Notified, vec![row_from(&rec)]);

        let stats = run(&outbox, &port).await;

        assert_eq!(stats.notified, 1);
        assert_eq!(
            outbox.notified.lock().unwrap().as_slice(),
            [rec.transfer_id]
        );

        let seen = port.seen.lock().unwrap();
        let (sent, registry_id) = seen.first().expect("the port must have been called");
        assert_eq!(sent.from_operator.name, "Old Operator GmbH");
        assert_eq!(sent.to_operator.name, "New Operator GmbH");
        assert_eq!(sent.from_signature.as_deref(), Some("jws-from"));
        assert_eq!(sent.node_acceptance_attestation.as_deref(), Some("jws-to"));
        assert_eq!(
            registry_id, "EU-REG-1",
            "the notification must name the registry record it amends"
        );
    }

    /// Nothing is lost by it: the row stays due and is sent after the restart.
    #[tokio::test]
    async fn a_stopping_node_sends_no_further_notification() {
        let (outbox, port) = fakes(Outcome::Notified, vec![row_from(&record())]);
        let registrations: Arc<dyn RegistrySyncOutbox> = Arc::new(FakeRegistrations {
            registry_id: Some("EU-REG-1".to_owned()),
            status: RegistrySyncStatus::Registered,
        });
        let stopping = CancellationToken::new();
        stopping.cancel();

        drain_once(
            &(outbox.clone() as Arc<dyn RegistryTransferOutbox>),
            &registrations,
            &(port.clone() as Arc<dyn RegistrySyncPort>),
            10,
            &stopping,
        )
        .await;

        assert!(port.seen.lock().unwrap().is_empty());
        assert!(outbox.failed.lock().unwrap().is_empty(), "no attempt spent");
    }

    /// A transfer can be accepted before its passport's registration has been
    /// accepted by the registry. Until then there is no record to amend, so the
    /// row is held — not sent unattached, and not discarded.
    #[tokio::test]
    async fn a_transfer_waits_for_its_passports_registration() {
        let (outbox, port) = fakes(Outcome::Notified, vec![row_from(&record())]);

        let stats = run_with_registry_id(&outbox, &port, None).await;

        assert_eq!(stats.deferred, 1);
        assert_eq!(stats.notified, 0);
        assert!(
            port.seen.lock().unwrap().is_empty(),
            "nothing may reach the registry before the passport is registered"
        );
        assert_eq!(
            outbox.deferred.lock().unwrap().len(),
            1,
            "the row is held for re-check, so it stays pending"
        );
        assert!(
            outbox.failed.lock().unwrap().is_empty(),
            "waiting on a precondition is not a failed attempt: recording it as one              consumed the retry budget, pinned the row at the backoff cap, and pushed              it past the threshold the rollup reports as stalled"
        );
        assert!(
            outbox.rejected.lock().unwrap().is_empty(),
            "waiting on a registration is not a terminal failure"
        );
    }

    /// 🚨 While a registration is `submitted` its row holds the submission's
    /// correlation identifier in the column a registered row holds the
    /// registration identifier in. A transfer notification naming the
    /// correlation identifier would amend a record that does not exist, so the
    /// row is held until the registry has ruled.
    #[tokio::test]
    async fn a_transfer_does_not_use_a_submissions_correlation_id_as_a_registration_id() {
        let (outbox, port) = fakes(Outcome::Notified, vec![row_from(&record())]);

        let stats = run_with_row(
            &outbox,
            &port,
            Some("CORRELATION-1".to_owned()),
            RegistrySyncStatus::Submitted,
        )
        .await;

        assert_eq!(stats.deferred, 1);
        assert_eq!(stats.notified, 0);
        assert!(
            port.seen.lock().unwrap().is_empty(),
            "the correlation identifier must never reach the registry as a record id"
        );
    }

    /// A blank registry id is the same as none — it identifies nothing.
    #[tokio::test]
    async fn a_blank_registry_id_defers_too() {
        let (outbox, port) = fakes(Outcome::Notified, vec![row_from(&record())]);

        let stats = run_with_registry_id(&outbox, &port, Some("   ".to_owned())).await;

        assert_eq!(stats.deferred, 1);
        assert!(port.seen.lock().unwrap().is_empty());
    }

    /// A terminal rejection is recorded, not retried — the row stops draining
    /// and a human investigates.
    #[tokio::test]
    async fn a_rejected_transfer_is_terminal() {
        let (outbox, port) = fakes(Outcome::Rejected, vec![row_from(&record())]);

        let stats = run(&outbox, &port).await;

        assert_eq!(stats.rejected, 1);
        assert_eq!(outbox.rejected.lock().unwrap().len(), 1);
        assert!(outbox.notified.lock().unwrap().is_empty());
    }

    /// A rejection counts once it is written down. Until then the row stays due.
    #[tokio::test]
    async fn a_rejection_that_cannot_be_written_down_is_not_counted() {
        let (_, port) = fakes(Outcome::Rejected, Vec::new());
        let outbox = Arc::new(FakeOutbox {
            rows: Mutex::new(vec![row_from(&record())]),
            rejecting_fails: true,
            ..Default::default()
        });

        let stats = run(&outbox, &port).await;

        assert_eq!((stats.rejected, stats.retried), (0, 1));
    }

    /// A notification the adapter's own checks refuse before sending is rejected,
    /// not retried. Its payload was fixed when the transfer was accepted, so
    /// sending it again cannot change the answer, and retrying would back off and
    /// try again with no end. The registration drain treats the same error the
    /// same way.
    #[tokio::test]
    async fn a_notification_the_adapter_refuses_is_rejected_not_retried() {
        let (outbox, port) = fakes(Outcome::RefusedBeforeSending, vec![row_from(&record())]);

        let stats = run(&outbox, &port).await;

        assert_eq!((stats.skipped, stats.retried), (1, 0));
        let rejected = outbox.rejected.lock().unwrap();
        assert_eq!(rejected.len(), 1, "the row is closed as rejected");
        assert!(
            rejected[0].starts_with("refused before sending:"),
            "with the adapter's reason: {}",
            rejected[0]
        );
        assert!(outbox.failed.lock().unwrap().is_empty());
    }

    /// 🚨 A state this node has no name for is not an acceptance. Recording it as
    /// one would close the row for good on a notification the registry may not
    /// have taken.
    #[tokio::test]
    async fn an_unrecognised_reply_is_not_recorded_as_a_notification() {
        let (outbox, port) = fakes(Outcome::Unrecognised, vec![row_from(&record())]);

        let stats = run(&outbox, &port).await;

        assert_eq!((stats.notified, stats.rejected), (0, 0));
        assert_eq!(stats.retried, 1);
        assert_eq!(
            outbox.failed.lock().unwrap().len(),
            1,
            "a failed attempt, so the row backs off and stays pending"
        );
        assert!(outbox.notified.lock().unwrap().is_empty());
        assert!(outbox.rejected.lock().unwrap().is_empty());
    }

    /// `Processing` is the registry saying it has the notification, so it is not
    /// closed (it is not applied) and not refused. It stays open and is sent again
    /// as the *same* notification: the record the port is handed carries the same
    /// transfer identity each time, which is what the adapter keys the request on.
    #[tokio::test]
    async fn a_notification_still_being_processed_is_sent_again_under_the_same_identity() {
        let rec = record();
        let (outbox, port) = fakes(Outcome::Processing, vec![row_from(&rec)]);

        let first = run(&outbox, &port).await;
        let second = run(&outbox, &port).await;

        assert_eq!((first.retried, second.retried), (1, 1));
        assert!(outbox.notified.lock().unwrap().is_empty());
        assert!(outbox.rejected.lock().unwrap().is_empty());
        assert_eq!(
            outbox.failed.lock().unwrap().len(),
            2,
            "each pass is counted"
        );

        let seen = port.seen.lock().unwrap();
        assert_eq!(seen.len(), 2, "sent again, not dropped");
        assert!(
            seen.iter()
                .all(|(sent, _)| sent.transfer_id == rec.transfer_id),
            "always the same transfer, so a key derived from it is stable"
        );
    }

    /// A replay answered as already held is how a notification whose first answer
    /// was lost or unsettled is finally closed, without a second one reaching the
    /// registry.
    #[tokio::test]
    async fn a_notification_the_registry_already_holds_is_closed_as_notified() {
        let (outbox, port) = fakes(Outcome::AlreadyHeld, vec![row_from(&record())]);

        let stats = run(&outbox, &port).await;

        assert_eq!(stats.notified, 1);
        assert_eq!((stats.rejected, stats.retried), (0, 0));
        assert_eq!(outbox.notified.lock().unwrap().len(), 1);
        assert!(outbox.failed.lock().unwrap().is_empty());
    }

    /// An unreachable registry must not lose the notification: the row backs off
    /// and stays pending.
    #[tokio::test]
    async fn a_transient_failure_backs_off_and_keeps_the_row() {
        let (outbox, port) = fakes(Outcome::Transient, vec![row_from(&record())]);

        let stats = run(&outbox, &port).await;

        assert_eq!(stats.retried, 1);
        assert_eq!(outbox.failed.lock().unwrap().len(), 1);
        assert!(outbox.notified.lock().unwrap().is_empty());
        assert!(outbox.rejected.lock().unwrap().is_empty());
    }

    /// A row whose payload cannot be read can never be notified. It is marked
    /// rejected so it stops draining and is visible, rather than retried forever.
    #[tokio::test]
    async fn a_corrupt_payload_is_rejected_not_retried() {
        let mut row = row_from(&record());
        row.payload = serde_json::json!({"not": "a transfer record"});
        let (outbox, port) = fakes(Outcome::Notified, vec![row]);

        let stats = run(&outbox, &port).await;

        assert_eq!(stats.skipped, 1);
        assert_eq!(outbox.rejected.lock().unwrap().len(), 1);
        assert!(
            port.seen.lock().unwrap().is_empty(),
            "a corrupt row must never reach the registry"
        );
    }

    /// One bad row must not stall the queue behind it.
    #[tokio::test]
    async fn a_corrupt_row_does_not_block_the_rest_of_the_batch() {
        let good = record();
        let mut bad = row_from(&record());
        bad.payload = serde_json::json!(null);
        let (outbox, port) = fakes(Outcome::Notified, vec![bad, row_from(&good)]);

        let stats = run(&outbox, &port).await;

        assert_eq!(stats.skipped, 1);
        assert_eq!(stats.notified, 1);
        assert_eq!(
            outbox.notified.lock().unwrap().as_slice(),
            [good.transfer_id]
        );
    }

    /// The drain resolves the registry id per row; a corrupt payload is caught
    /// before the registration is even consulted.
    #[tokio::test]
    async fn a_corrupt_row_is_caught_before_the_registration_lookup() {
        let mut row = row_from(&record());
        row.payload = serde_json::json!("not a record");
        let (outbox, port) = fakes(Outcome::Notified, vec![row]);

        let stats = run_with_registry_id(&outbox, &port, None).await;

        assert_eq!(stats.skipped, 1);
        assert_eq!(stats.deferred, 0, "a corrupt row is rejected, not deferred");
    }
}
