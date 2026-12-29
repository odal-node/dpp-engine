//! `publish` — sign and publish a draft passport, plus its private helpers
//! `validate_schema_for_publish` (fail-closed JSON Schema gate) and
//! `build_carrier_url` (GS1 Digital Link URL for the QR code).

use chrono::Utc;
use dpp_common::{event, event_codes, idempotency::MAX_IDEMPOTENCY_RESPONSE_BYTES};
use dpp_digital_link::build_qr_url;
use dpp_domain::{
    ActorIdentifier, ActorPosition, ComplianceError, ComplianceErrorKind, ComplianceResult,
    error::DppError,
    passport::{Passport, PassportId},
    ports::registry_sync::{
        RegisteringOperator, RegistrationGranularity, RegistrationRequest, ServiceProviderRef,
    },
    product_group::ProductGroupData,
    status::PassportStatus,
};
use dpp_types::{
    STANDALONE_OPERATOR_ID,
    audit::PassportAuditEntry,
    auth::AuthContext,
    node_signal::{Outcome, Signal},
    snapshot::snapshot_json_key,
    state_change::{PassportWrite, StateChange},
};

use super::responsible_operator::Statement;
use super::{PassportService, retention_deadline, retention_years_for};
use super::{catalog, schema_registry};

/// Why a publish was refused. One value per `return Err` in [`PassportService::publish`].
///
/// Static strings rather than a formatted message: this is a metric label, so
/// its cardinality has to be bounded by the code rather than by the data.
mod reason {
    pub const INVALID_TRANSITION: &str = "invalid_transition";
    pub const MISSING_REGISTRY_IDENTITY: &str = "missing_registry_identity";
    /// The passport's product group has a live passport obligation and the
    /// node has no responsible operator to state for it: no role and legal
    /// basis were stated, or the operator's name or country is not configured.
    /// Distinct from `missing_registry_identity`, which is the identifiers.
    pub const MISSING_RESPONSIBLE_OPERATOR: &str = "missing_responsible_operator";
    /// The operator or facility identifier is there, under a scheme with no
    /// EN 18219 clause 6 route, so the registration this publish owes would be
    /// refused. Distinct from `missing_registry_identity`, where it is absent.
    pub const UNREGISTRABLE_IDENTITY: &str = "unregistrable_identity";
    pub const SECTOR_DATA_INVALID: &str = "product_group_data_invalid";
    /// A legacy draft carries the battery-only product status that current
    /// writes refuse to set directly.
    pub const BATTERY_STATUS_WASTE: &str = "battery_status_waste";
    pub const SCHEMA_INVALID: &str = "schema_invalid";
    pub const COMPLIANCE_VIOLATIONS: &str = "compliance_violations";
    pub const SIGNING_FAILED: &str = "signing_failed";
    /// The battery's category requires content the passport does not carry.
    ///
    /// Distinct from `product_group_data_invalid`, which is data that is present and
    /// wrong. This is data that is absent, and it is the one rejection a caller
    /// cannot diagnose from their own request: the requirement lives in
    /// `dpp-domain`'s category table, not in anything they sent.
    pub const MANDATORY_CONTENT: &str = "mandatory_content";
    /// The compliance evaluation could not be made at all.
    ///
    /// 🚨 Distinct from `compliance_violations`, which is a determination that
    /// came back and said no. This is a determination that never came back —
    /// the strategy or plugin was reached and failed — and it used to be
    /// indistinguishable from "no violations", because the gate below read
    /// `&& let Ok(determination) = …` and an `Err` simply made the whole
    /// condition false. A passport carrying binding violations published
    /// because the thing that would have caught it had broken.
    pub const COMPLIANCE_UNAVAILABLE: &str = "compliance_unavailable";
    /// The GS1 carrier would carry a serial or lot GS1 rejects.
    pub const CARRIER_INVALID: &str = "carrier_invalid";
    /// Another live passport, outside this one's chain, already prints this
    /// carrier serial under the same GTIN.
    pub const CARRIER_TAKEN: &str = "carrier_taken";
    pub const RESPONSE_TOO_LARGE: &str = "response_too_large";
}

use reason::{
    BATTERY_STATUS_WASTE as REASON_BATTERY_STATUS_WASTE, CARRIER_INVALID as REASON_CARRIER_INVALID,
    CARRIER_TAKEN as REASON_CARRIER_TAKEN, COMPLIANCE_UNAVAILABLE as REASON_COMPLIANCE_UNAVAILABLE,
    COMPLIANCE_VIOLATIONS as REASON_COMPLIANCE_VIOLATIONS,
    INVALID_TRANSITION as REASON_INVALID_TRANSITION, MANDATORY_CONTENT as REASON_MANDATORY_CONTENT,
    MISSING_REGISTRY_IDENTITY as REASON_MISSING_REGISTRY_IDENTITY,
    MISSING_RESPONSIBLE_OPERATOR as REASON_MISSING_RESPONSIBLE_OPERATOR,
    RESPONSE_TOO_LARGE as REASON_RESPONSE_TOO_LARGE, SCHEMA_INVALID as REASON_SCHEMA_INVALID,
    SECTOR_DATA_INVALID as REASON_SECTOR_DATA_INVALID, SIGNING_FAILED as REASON_SIGNING_FAILED,
    UNREGISTRABLE_IDENTITY as REASON_UNREGISTRABLE_IDENTITY,
};

/// Count a publish rejection, then return its error unchanged.
///
/// # Why this exists
///
/// `passport_publish_total` was incremented in exactly two places, both in the
/// persistence half of `publish` — below every validation gate. So the six
/// business-logic rejections above them moved **no metric at all**: a node whose
/// publishes had all started failing because the default facility was retired
/// showed a flat counter, identical to a node publishing nothing. The operator's
/// signal was a 422 in a client they may not own and one `warn!` line per
/// attempt.
///
/// A separate counter rather than a `rejected` outcome on the existing one, for
/// two reasons: `passport_publish_total` keeps its current meaning for anything
/// already reading it, and a `reason` label on some series of a counter but not
/// others is the kind of label-set mismatch that confuses scrapers.
///
/// The alert this makes possible:
/// `rate(passport_publish_rejected_total[5m]) > 0`, broken down by `reason`.
fn reject(reason: &'static str, e: DppError) -> DppError {
    metrics::counter!("passport_publish_rejected_total", "reason" => reason).increment(1);
    tracing::warn!(reason, error = %e, "publish rejected");
    e
}

#[derive(Default)]
struct JsonByteCounter(usize);

impl std::io::Write for JsonByteCounter {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0 = self.0.saturating_add(bytes.len());
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn serialized_json_size(value: &impl serde::Serialize) -> Result<usize, DppError> {
    let mut counter = JsonByteCounter::default();
    serde_json::to_writer(&mut counter, value)
        .map_err(|e| DppError::Serialisation(e.to_string()))?;
    Ok(counter.0)
}

fn ensure_response_is_recordable(passport: &Passport, limit: usize) -> Result<(), DppError> {
    let response_size = serialized_json_size(passport)?;
    if response_size > limit {
        return Err(DppError::Validation(
            format!(
                "serialized passport response exceeds the {limit}-byte idempotency recording limit"
            )
            .into(),
        ));
    }
    Ok(())
}

/// What a `compute()` outcome means for the publish-time violation gate.
///
/// 🚨 The distinction this function exists to make is between **no evaluator**
/// and **a broken evaluator**, which the gate used to treat identically because
/// it read `&& let Ok(determination) = …` — any `Err` made the condition false
/// and the gate quietly did not run.
///
/// - `Ok(Some(_))` — a determination was made; the gate judges it.
/// - `Ok(None)` — nothing is registered to evaluate this product group. A
///   deployment shape, not a failure: a node may legitimately run without a
///   plugin for a group. Publishing proceeds, as it always did, **and says so** —
///   the caller's `None` is also what "no obligation is live" looks like, so
///   without a line here the two are indistinguishable and a node silently
///   missing a plugin reads exactly like one that never needed it.
/// - `Err(_)` — the evaluator was reached and did not answer. The gate cannot
///   run, and a gate that cannot run must not be reported as a gate that
///   passed.
fn gate_outcome(
    product_group: &str,
    computed: Result<ComplianceResult, ComplianceError>,
) -> Result<Option<ComplianceResult>, ComplianceError> {
    match computed {
        Ok(determination) => Ok(Some(determination)),
        Err(e) if e.kind == ComplianceErrorKind::UnknownProductGroup => {
            tracing::warn!(
                product_group,
                error = %e,
                "no compliance evaluator is registered for this product group; \
                 publishing without a determination"
            );
            Ok(None)
        }
        Err(e) => Err(e),
    }
}

impl PassportService {
    /// Record how signing went, on the durable signal when one is wired; a failure
    /// is also counted on the Prometheus counter. A record that cannot be written
    /// is logged rather than returned: it must never change what the publish
    /// answers.
    async fn note_signing(&self, outcome: Outcome) {
        if outcome == Outcome::Failed {
            dpp_common::metrics::record_signing_failure();
        }
        if let Some(signals) = &self.signals
            && let Err(e) = signals.record(Signal::Signing, outcome).await
        {
            tracing::error!(error = %e, ?outcome, "signing outcome could not be recorded");
        }
    }

    /// Sign and publish a draft passport with Ed25519 / JWS.
    ///
    /// Validates product group data, calls the identity service to sign, atomically
    /// writes the JWS + QR URL + `Published` status, seals the retention clock,
    /// fires non-blocking EU registry sync, and emits `dpp.passport.published`.
    ///
    /// # Errors
    ///
    /// Returns `DppError::InvalidTransition` if the passport is not in a publishable
    /// state or was changed by another request while this one was signing, or
    /// `DppError::Signing` if the identity service fails.
    pub async fn publish(&self, id: PassportId, auth: &AuthContext) -> Result<Passport, DppError> {
        self.publish_with_response_limit(id, auth, None).await
    }

    /// Publish an amend successor only if its final response can be recorded
    /// by the idempotency middleware.
    pub(super) async fn publish_for_amend(
        &self,
        id: PassportId,
        auth: &AuthContext,
    ) -> Result<Passport, DppError> {
        self.publish_with_response_limit(id, auth, Some(MAX_IDEMPOTENCY_RESPONSE_BYTES))
            .await
    }

    #[tracing::instrument(
        name = "publish",
        skip(self, response_limit),
        fields(passport_id = %id)
    )]
    async fn publish_with_response_limit(
        &self,
        id: PassportId,
        auth: &AuthContext,
        response_limit: Option<usize>,
    ) -> Result<Passport, DppError> {
        let mut passport = self.find_by_id(id).await?;
        // What the write below must still find: signing takes time, and another
        // request may retire or edit the passport meanwhile.
        let read = Box::new(passport.clone());

        if !passport
            .status
            .can_transition_to(&PassportStatus::Published)
        {
            return Err(reject(
                REASON_INVALID_TRANSITION,
                DppError::InvalidTransition {
                    current: passport.status.to_string(),
                    required: PassportStatus::Published.to_string(),
                },
            ));
        }

        if let Some(ProductGroupData::Battery(battery)) = passport.product_group_data.as_ref()
            && let Some(message) =
                dpp_types::battery_status_waste_problem(battery.battery_status.as_ref())
        {
            return Err(reject(
                REASON_BATTERY_STATUS_WASTE,
                DppError::Validation(message.into()),
            ));
        }

        // The label, or the identifier, goes live here, so what it claims is
        // checked again here. Two creates that arrive together can both pass
        // create's check, and two published holders of one label cannot be
        // repaired afterwards. Refused, this one stays a draft, which answers no
        // label.
        //
        // Held until the write below, so two publishes of one claim cannot both
        // ask before either has written. See `label_lock`.
        let label = super::label_lock::hold(&passport).await;
        if let Some(refusal) = super::query::held_elsewhere(&*self.repo, &passport).await? {
            return Err(reject(
                REASON_CARRIER_TAKEN,
                DppError::Validation(dpp_domain::ValidationErrors {
                    errors: vec![refusal],
                }),
            ));
        }

        // Annex III completeness (ESPR): a published DPP for an in-force product group must
        // carry the unique facility identifier (Annex III point (i)) and the
        // responsible-operator identifier (point (k)). Backfill from the current
        // registry defaults first — so a draft created before the default facility /
        // primary identifier was configured still publishes cleanly — then require
        // their presence. Never sign a passport that is missing them.
        // Read the primary identifier as a (scheme, value) pair. The scheme is
        // needed for the registration even when the passport was already
        // stamped at create, so this is read unconditionally rather than only
        // when backfilling.
        let mut primary_identifier = None;
        if let Some(reader) = &self.registry_reader {
            primary_identifier = reader
                .primary_operator_identifier(STANDALONE_OPERATOR_ID)
                .await
                .unwrap_or(None);
            if passport.facility.is_none() {
                passport.facility = reader
                    .default_facility(STANDALONE_OPERATOR_ID)
                    .await
                    .unwrap_or(None);
            }
            // A draft takes the primary identifier as it stands now, not as it
            // stood when the draft was created or, for an amendment, when its
            // predecessor was: an operator that changed its primary, as moving
            // off a VAT number requires, publishes under the new one. A draft is
            // not signed yet, and create takes no identifier, so nothing an
            // operator chose is overwritten. A re-publish keeps the identifier
            // the passport was signed with.
            if passport.status == PassportStatus::Draft {
                if let Some((_, value)) = &primary_identifier {
                    passport.operator_identifier = Some(value.clone());
                }
            } else if passport.operator_identifier.is_none() {
                passport.operator_identifier =
                    primary_identifier.as_ref().map(|(_, value)| value.clone());
            }
        }
        if super::passport_obligation_live(passport.product_group.catalog_key()) {
            let mut missing = Vec::new();
            if passport.facility.is_none() {
                missing.push("facility (Annex III unique facility identifier)");
            }
            if passport.operator_identifier.is_none() {
                missing.push("operatorIdentifier (Annex III responsible-operator identifier)");
            }
            if !missing.is_empty() {
                tracing::warn!(
                    passport_id = %id,
                    missing = %missing.join("; "),
                    "publish blocked — passport is missing required Annex III registry identity"
                );
                return Err(reject(
                    REASON_MISSING_REGISTRY_IDENTITY,
                    DppError::Validation(
                        format!(
                            "cannot publish: missing required registry identity — {}. \
                             Configure a default facility (`odal facility`) and a primary \
                             operator identifier (`odal operator-id`) before publishing.",
                            missing.join("; ")
                        )
                        .into(),
                    ),
                ));
            }
        }

        // ESPR Annex III point (k): who is answerable for the product. A draft
        // keeps a statement naming another operator; one naming this node takes
        // the operator as it stands now, as the identifier above does, and keeps
        // the role and basis it was told.
        //
        // Only a draft. A passport that was published once is retention-locked, and
        // the database refuses any change to its content, so re-activating one
        // keeps what it was signed with, which for a passport published before the
        // operator could state one is nothing. Refusing it for that would turn an
        // upgrade into a suspended passport nobody can re-activate.
        //
        // Where the passport obligation is live, a statement that cannot be made is
        // a refusal: the role and basis are never defaulted, so there is nothing
        // honest to sign, and a published passport is corrected by a successor, not
        // an edit. Anywhere else the passport publishes without one and its lint
        // notice stays.
        let stated_already = passport.responsible_operator.is_some();
        let live = super::passport_obligation_live(passport.product_group.catalog_key());
        if passport.status == PassportStatus::Draft {
            let kept = passport.responsible_operator.clone();
            // The identifier read above, so the statement and `operatorIdentifier`
            // name the same one.
            let statement = match self
                .responsible_operator_statement(kept, None, primary_identifier.as_ref())
                .await
            {
                Ok(statement) => statement,
                // The identity service could not say who the node is. That is the
                // signer failing a step early, so it is counted as one: an outage
                // that reads as a signing failure when it stops the signature must
                // not read as nothing when it stops the statement before it.
                Err(e @ DppError::Signing(_)) => {
                    self.note_signing(Outcome::Failed).await;
                    metrics::counter!("passport_publish_rejected_total", "reason" => REASON_SIGNING_FAILED).increment(1);
                    tracing::error!(
                        code = event_codes::JWS_UNSIGNED_PUBLISH_BLOCKED,
                        error = %e,
                        "publish aborted — the node's own DID could not be read; passport remains draft"
                    );
                    return Err(e);
                }
                Err(e) => return Err(e),
            };
            let refused = |missing: &[&str]| {
                tracing::warn!(
                    passport_id = %id,
                    missing = %missing.join("; "),
                    "publish blocked — no responsible operator can be stated"
                );
                reject(
                    REASON_MISSING_RESPONSIBLE_OPERATOR,
                    DppError::Validation(
                        format!(
                            "cannot publish: the responsible operator cannot be stated — \
                             this node lacks {}. State the role and legal basis once with \
                             `odal operator set --responsible-role … --responsible-basis …` \
                             (`PATCH /vault/api/v1/operator`, `responsibility`), or with the \
                             passport when it is created, and keep the operator's \
                             `legalName` and `country` configured.",
                            missing.join(", ")
                        )
                        .into(),
                    ),
                )
            };
            match statement {
                Statement::Made(statement) => {
                    if !stated_already {
                        // True of the draft, false of what is about to be signed.
                        super::lint::drop_unstated_notice(&mut passport);
                    }
                    passport.responsible_operator = Some(*statement);
                }
                // What the draft was told stands when the operator cannot be read
                // again. Through the route this is the draft's own statement and
                // nothing else: it refuses an incomplete operator identity before
                // publish is reached, so the operator's name cannot have gone
                // blank under a statement made earlier.
                Statement::Missing(_) if stated_already => {}
                Statement::Missing(missing) if live => return Err(refused(&missing)),
                Statement::Missing(_) => {}
            }
        }

        // Publish-time validation (domain Gap 7 / vault V3): never sign product group
        // data that fails its JSON Schema + cross-field rules.
        //
        // NOTE: this validates product group data *when present*. Hard-requiring its
        // presence at publish (a published EU DPP should always carry product group
        // data) is the stricter completeness policy — deferred until the
        // integration fixtures that publish minimal passports are updated and a
        // Docker run confirms them (roadmap 1.3).
        // `validate_passport`, not `validate_product_group_data`: core says the
        // publish path is the caller that wants both halves — the aggregate's
        // own invariants *and* schema conformance — and this path was taking
        // only the second. A passport whose `productName` was emptied by a
        // draft update, or whose `schemaVersion` is not semver, reached the
        // signing key with nothing having asked.
        //
        // Product group data is still checked when present rather than
        // required. Hard-requiring it at publish is the stricter completeness
        // policy and is deferred separately; `validate_passport` already
        // no-ops that half when the field is absent, so the reason code below
        // still names what actually failed.
        let first_publish = passport.published_at.is_none();
        // A draft stored before an upgrade. Which fields may hold personal data is the
        // version's to say, so a draft that moves to another is asked again.
        let declared = passport.schema_version.clone();
        super::create::declare_a_version_that_fits(&mut passport);
        if passport.schema_version != declared {
            super::create::guard_personal_data(&passport)
                .map_err(|e| reject(REASON_SECTOR_DATA_INVALID, e))?;
        }
        // The determination of the content about to be signed. Stays `None` when
        // none is made, which for a first publish is what gets stored.
        let mut determination: Option<ComplianceResult> = None;
        if let Some(product_group_data) = passport.product_group_data.as_ref() {
            dpp_domain::validate_passport(&passport)
                .map_err(|e| reject(REASON_SECTOR_DATA_INVALID, e))?;

            // JSON Schema gate (fail-closed): enum sets, string patterns, and
            // numeric ranges that the Rust types don't enforce. Runs after typed
            // validation so field-level messages are the primary signal.
            validate_schema_for_publish(product_group_data)
                .map_err(|e| reject(REASON_SCHEMA_INVALID, e))?;

            // Compliance gate: a product group whose DPP obligation is in force must not
            // be signed/published while it carries *binding* violations. Advisory
            // warnings (e.g. recycled-content thresholds not yet in force) never
            // block — they are surfaced on the persisted determination instead.
            // 🚨 An evaluation that *fails* is not an evaluation that passed.
            //
            // This read `&& let Ok(determination) = …compute(…)`, so an `Err`
            // made the whole condition false and the gate silently did not
            // fire. That is not hypothetical: when the product group schemas
            // moved to `productIdentifier`, every plugin still asking for a
            // bare `gtin` began returning an error, and nine product groups
            // published with no compliance determination and no violation check
            // for as long as it took to notice. Nothing logged a failure,
            // because nothing treated it as one.
            //
            // `UnknownProductGroup` is the one error that is *not* a failure:
            // it means nothing is registered to evaluate this product group,
            // which is a deployment shape (a node with no plugin loaded), not a
            // broken evaluator. It keeps the previous behaviour and is logged
            // rather than refused. Every other kind means the evaluator was
            // reached and did not answer, and the honest response to "the gate
            // could not run" is to refuse the publish, exactly as the schema
            // gate above does.
            //
            // The determination is made over the content being signed, every
            // time, and is the one stored below — not only where the gate judges
            // it. Made once, so the verdict that gated this publish and the one
            // the signatures cover are the same value by construction. Reading
            // the stored one instead signed a publish with the verdict of the
            // data the draft was created with, whatever it had been edited to
            // since, and any ruleset reload in between.
            //
            // Not made for a re-publish where nothing is live: the content is
            // frozen and so is its determination, so there is nothing to store
            // and nothing to judge.
            let product_group = product_group_data.product_group();
            let catalog_key = product_group.catalog_key();
            let live = super::passport_obligation_live(catalog_key);
            if first_publish || live {
                determination = match gate_outcome(
                    catalog_key,
                    self.compliance.compute(
                        catalog_key,
                        product_group_data,
                        passport.placed_on_market_date,
                    ),
                ) {
                    Ok(computed) => computed.map(super::create::stamp_assessed_at),
                    Err(e) if live => {
                        return Err(reject(
                            REASON_COMPLIANCE_UNAVAILABLE,
                            DppError::Validation(
                                format!(
                                    "cannot publish: the compliance determination could not be \
                                     made, so the violation gate could not run — {e}"
                                )
                                .into(),
                            ),
                        ));
                    }
                    // No obligation is live, so nothing is judged and the publish
                    // goes ahead — with no determination, which is what the
                    // content has. An earlier one is the verdict of data it may
                    // no longer hold.
                    Err(e) => {
                        tracing::warn!(
                            passport_id = %id,
                            error = %e,
                            "compliance determination could not be computed; \
                             publishing without one"
                        );
                        None
                    }
                };
            }

            if live
                && let Some(determination) = &determination
                && determination.has_violations()
            {
                let summary = determination
                    .violations
                    .iter()
                    .map(|v| {
                        if v.field.is_empty() {
                            v.message.clone()
                        } else {
                            format!("{} ({})", v.message, v.field)
                        }
                    })
                    .collect::<Vec<_>>()
                    .join("; ");
                tracing::warn!(
                    passport_id = %id,
                    violations = %summary,
                    "publish blocked by binding compliance violations"
                );
                return Err(reject(
                    REASON_COMPLIANCE_VIOLATIONS,
                    DppError::Validation(
                        format!("cannot publish: binding compliance violations — {summary}").into(),
                    ),
                ));
            }
        }

        // The determination the signatures cover is the one that gated this
        // publish, attached here and not later: `transition_to` below is where
        // core can bind a determination to the content it assessed, so the one
        // on the passport by then has to be this one.
        //
        // A re-publish keeps the stored one. The content is retention-locked and
        // the determination is frozen with it, so a fresh one — which would carry
        // a new assessment time — could not be stored; the database refuses it.
        if first_publish {
            // Attached through core, which binds it to the content being
            // published: `transition_to` refuses a first publish whose
            // determination is unbound or was computed over other content.
            match determination {
                Some(determination) => passport.attach_compliance_result(determination)?,
                None => passport.compliance_result = None,
            }
        }

        // Every publish-time field is set before the single serialize below,
        // so it captures everything both signatures need — avoiding the
        // second full struct→JSON walk this used to require just to pick up
        // 4-6 fields that changed after an earlier serialize. The signatures
        // are set only after signing: a payload can't sign over its own.
        // The transition is core's to perform, not ours to imitate.
        //
        // `transition_to` sets `status`, `published_at` (first publish only) and
        // `retention_locked`, and — the reason it must be called rather than
        // reproduced — runs the mandatory-content gate that refuses a first
        // publish omitting content the product's category requires. That gate is
        // private to `dpp-domain` and reachable no other way, deliberately: a
        // check a consumer can decline to call is a check the next consumer will
        // not call. Setting these three fields by hand, as this did, declined it.
        passport
            .transition_to(PassportStatus::Published)
            .map_err(|e| reject(REASON_MANDATORY_CONTENT, e))?;

        stamp_publish_obligations(&mut passport, first_publish, &self.resolver_base_url)
            .map_err(|e| reject(REASON_CARRIER_INVALID, e))?;

        // 🚨 A re-publish still carries the proofs of the publish before it, and
        // they are not part of what is signed. A compact JWS holds a copy of its
        // payload, so signing over the last one nests it and makes each publish a
        // third larger than the one before. The seal is over the signature being
        // replaced, so it is left out as well, and stays on the passport until the
        // new one is sealed.
        passport.jws_signature = None;
        passport.public_jws_signature = None;
        passport.disclosure_signatures.clear();
        let seal = passport.seal.take();

        // `status` serialises to the API wire string ("active") via
        // `PassportStatus`'s own `Serialize` impl — already reflects the
        // mutation above, no manual patch needed.
        let payload =
            serde_json::to_value(&passport).map_err(|e| DppError::Serialisation(e.to_string()))?;
        passport.seal = seal;

        let jws = match self.identity.sign_passport(passport.id, &payload).await {
            Ok(c) => c.jws,
            Err(e) => {
                self.note_signing(Outcome::Failed).await;
                metrics::counter!("passport_publish_rejected_total", "reason" => REASON_SIGNING_FAILED).increment(1);
                tracing::error!(
                    code = event_codes::JWS_UNSIGNED_PUBLISH_BLOCKED,
                    error = %e,
                    "publish aborted — signing failed; passport remains draft"
                );
                return Err(DppError::Signing(e.to_string()));
            }
        };
        passport.jws_signature = Some(jws);

        // Public verifiability: also sign the *public (redacted) view* — the exact
        // payload the unauthenticated `/public/dpp/{id}` route serves — so anyone
        // can verify the public passport against the operator DID without trusting
        // the resolver. Taken from the passport rather than the `payload` above
        // because the redaction now reads the product group and schema version off
        // the record itself; the only field that has changed in between is
        // `jws_signature`, which the redaction strips unconditionally for every
        // audience. `public_jws_signature` is `None` here, so it is never signed
        // over itself; the full-payload `jws_signature` above stays Confidential
        // for authenticated full-passport verification.
        let public_view = crate::public_view::public_view(&passport);
        let public_jws = match self.identity.sign_passport(passport.id, &public_view).await {
            Ok(c) => c.jws,
            Err(e) => {
                self.note_signing(Outcome::Failed).await;
                metrics::counter!("passport_publish_rejected_total", "reason" => REASON_SIGNING_FAILED).increment(1);
                tracing::error!(
                    code = event_codes::JWS_UNSIGNED_PUBLISH_BLOCKED,
                    error = %e,
                    "publish aborted — public-view signing failed; passport remains draft"
                );
                return Err(DppError::Signing(e.to_string()));
            }
        };
        passport.public_jws_signature = Some(public_jws);

        // Each non-public disclosure set gets its own proof over its own view.
        // Without this an authority or a legitimate-interest holder receives a
        // filtered body and no signature that covers it — and the audiences most
        // likely to be making a safety or resale decision on the data are
        // exactly the ones who cannot check it. Frozen here with its two
        // siblings so all three describe the same moment, and keyed by
        // disclosure set so the artefact names the data it covers rather than
        // the actor vocabulary of one regulation.
        let disclosure_signatures = match crate::public_view::sign_disclosure_views(
            self.identity.as_ref(),
            &passport,
        )
        .await
        {
            Ok(signatures) => signatures,
            Err(e) => {
                self.note_signing(Outcome::Failed).await;
                metrics::counter!("passport_publish_rejected_total", "reason" => REASON_SIGNING_FAILED)
                    .increment(1);
                tracing::error!(
                    code = event_codes::JWS_UNSIGNED_PUBLISH_BLOCKED,
                    error = %e,
                    "publish aborted — disclosure-view signing failed; passport remains draft"
                );
                return Err(DppError::Signing(e.to_string()));
            }
        };
        passport.disclosure_signatures = disclosure_signatures;
        // Every signature this publish needs is made. What follows can still
        // refuse it, but not for signing.
        self.note_signing(Outcome::Succeeded).await;

        // The EU-registry registration this publish owes, if one can be built.
        //
        // Core refuses to build one without the operator identifier, the
        // facility, the carrier or the product identifier, and nothing here
        // completes it with invented values: a registration is a statement to
        // a public authority. What happens instead depends on whether the
        // product group's passport obligation is live.
        //
        // - **Live:** refused, and nothing has been persisted, so the passport
        //   stays a draft. The same gate as the facility and operator check at
        //   the top of this function, which this reaches only for the product
        //   identifier.
        // - **Not live:** published without a registration. No delegated act
        //   requires this passport, and so none requires it registered. It is
        //   not hidden: `GET /registry` counts a published passport with no
        //   registration as `unregisteredPublished`. Refusing here would make
        //   product group data mandatory at publish for every group — a
        //   decision deferred above, not one to take as a side effect of how
        //   registrations are built.
        //
        // An identifier the registration cannot carry is treated the same way,
        // under its own reason: see `unregistrable_identity`.
        let registration = match &self.registry_outbox {
            None => None,
            Some(outbox) => {
                // The scheme is only assertable for the value the passport
                // actually carries. If that value did not come from the current
                // primary identifier — the primary was changed after the draft
                // was stamped — we cannot say what scheme it is in, so the
                // scheme is left empty and the registration fails validation
                // rather than claiming a scheme that may be wrong.
                let identifier_scheme = primary_identifier
                    .as_ref()
                    .filter(|(_, value)| Some(value) == passport.operator_identifier.as_ref())
                    .map(|(scheme, _)| scheme.as_str())
                    .unwrap_or_default();
                let unregistrable = unregistrable_identity(identifier_scheme, &passport);
                // An identity the registry cannot take is refused only for a
                // passport that has never queued a registration. One that has
                // keeps its row, whatever became of it: the identifier it was
                // signed with cannot change, so refusing a re-publish would fix
                // nothing and only keep a suspended passport from being
                // re-activated. Its registration is queued as before, which the
                // outbox leaves alone unless the row was rejected, and a rejected
                // one the drain rejects again with its reason. This is how an
                // operator who published under a VAT number before it was
                // refused re-activates a passport after upgrading.
                let refused = match &unregistrable {
                    Some(_) => outbox.pending_for(id).await?.is_none(),
                    None => false,
                };
                let built = match unregistrable {
                    Some(why) if refused => Err((REASON_UNREGISTRABLE_IDENTITY, why.into())),
                    _ => RegistrationRequest::from_published_passport(
                        &passport,
                        RegisteringOperator {
                            legal_name: &self.operator.legal_name,
                            country: &self.operator.country,
                            identifier_scheme,
                        },
                        // Item level: the granularity the battery product group is
                        // defined at, and the only one the registry accepts today.
                        // Set per product group once further delegated acts land.
                        RegistrationGranularity::Item,
                    )
                    .map_err(|missing| (REASON_MISSING_REGISTRY_IDENTITY, missing)),
                };
                match built {
                    Ok(mut reg_req) => {
                        declare_backup(
                            &mut reg_req,
                            self.snapshot_public_base_url.as_deref(),
                            self.service_provider.as_ref(),
                        );
                        let payload = serde_json::to_value(&reg_req)
                            .map_err(|e| DppError::Serialisation(e.to_string()))?;
                        Some(payload)
                    }
                    Err((reason, missing))
                        if super::passport_obligation_live(
                            passport.product_group.catalog_key(),
                        ) =>
                    {
                        return Err(reject(reason, DppError::Validation(missing)));
                    }
                    Err((_, missing)) => {
                        tracing::warn!(
                            passport_id = %id,
                            missing = %missing,
                            "publishing without an EU-registry registration: the passport \
                             cannot be registered and its product group's obligation is not live"
                        );
                        None
                    }
                }
            }
        };

        // Stamp the exact payloads that were signed (not the current row) as
        // metadata on this publish's audit entry. `jws_signature` and
        // `public_jws_signature` are frozen at this moment and never re-signed
        // by later lifecycle transitions (suspend/retire/eol only touch
        // `status`), so evidence dossier generation must recover *this*
        // snapshot rather than reconstruct one from the passport's current —
        // by then possibly mutated — row. A re-publish (Suspend -> Published)
        // runs this same path again and appends a new "published" entry with
        // a fresh snapshot; generation always uses the most recent one.
        let entry = PassportAuditEntry::new(
            &passport.id.to_string(),
            "published",
            &auth.user_id,
            None,
            Some(&PassportStatus::Published.to_string()),
        )
        .with_metadata(serde_json::json!({
            "fullViewPayload": payload,
            "publicViewPayload": public_view,
        }));
        let event = Self::event(
            event::subjects::PASSPORT_PUBLISHED,
            serde_json::json!({
                "passportId": passport.id.to_string(),
                "status": "active",
                "qrCodeUrl": passport.qr_code_url,
            }),
        );

        if let Some(limit) = response_limit {
            ensure_response_is_recordable(&passport, limit)
                .map_err(|e| reject(REASON_RESPONSE_TOO_LARGE, e))?;
        }

        // Persist the published passport. Its registration, when it owes one,
        // commits with it (ESPR Art. 13), and the node's drain task performs
        // the registration with backoff. Without one — no outbox (in-memory
        // test doubles), or nothing registrable — the passport alone.
        let mut change =
            StateChange::new(entry).with_passport(PassportWrite::Replace { passport, read });
        if let Some(payload) = registration {
            change = change.with_registration(payload);
        }
        let updated = match self.commit_passport_change(change, event).await {
            Ok(p) => {
                metrics::counter!("passport_publish_total", "outcome" => "success").increment(1);
                p
            }
            Err(e) => {
                metrics::counter!("passport_publish_total", "outcome" => "error").increment(1);
                return Err(e);
            }
        };
        // Written, so a publish waiting on this label now finds it live. Nothing
        // below decides who holds it, and the back-up copy can be slow.
        drop(label);

        // ESPR Art. 10(4) third-party back-up copy — fire-after-commit, non-blocking.
        // Failures are logged but never propagated; the DB write is the source of truth.
        // Same resolver as the seal above, so the backed-up copy and the sealed
        // deadline cannot disagree.
        let retention_years = retention_years_for(&updated.product_group);
        if let Err(e) = self.backup.store(&updated, retention_years).await {
            tracing::warn!(
                passport_id = %updated.id,
                error = %e,
                "ESPR back-up copy failed (non-fatal)"
            );
        }

        // Mirror the freshly-signed public view to the continuity tier so it
        // stays reachable if the node goes down (non-blocking, non-fatal).
        self.enqueue_snapshot_reconcile(updated.id).await;

        // Queue the eIDAS qualified seal over the signature just produced. Also
        // non-blocking: a QTSP that is down must not stop an operator meeting a
        // publication obligation (see `dpp_types::seal`).
        self.enqueue_seal(&updated).await;

        Ok(updated)
    }
}

impl PassportService {
    /// Whether this product group data would clear the publish-time gates, without
    /// publishing anything.
    ///
    /// Runs the same two checks `publish` runs, in the same order, so a
    /// dry-run verdict cannot drift from the real one. Deliberately excludes
    /// the compliance gate below them: that needs a `placed_on_market_date`
    /// and a persisted passport, and reporting "compliant" against a date the
    /// caller has not supplied would be a fabricated answer.
    pub fn publish_readiness(&self, product_group_data: &ProductGroupData) -> Result<(), DppError> {
        dpp_domain::validate_product_group_data(product_group_data)
            .map_err(DppError::Validation)?;
        validate_schema_for_publish(product_group_data)
    }
}

/// Validate `product_group_data` against its product group's current JSON Schema before it
/// can be published. Fails closed: a published, signed DPP must pass a real
/// schema check whenever it carries product group data — unlike `create`, where a
/// draft may stay lenient. `Ok` covers a resolved-and-valid schema; `Err`
/// covers both a resolved-but-invalid schema and no schema resolved at all.
fn validate_schema_for_publish(product_group_data: &ProductGroupData) -> Result<(), DppError> {
    let schema_key = product_group_data.product_group().catalog_key().to_owned();
    let Some(schema_version) = catalog().resolve_schema_version(&schema_key, None) else {
        // Every built-in product group has a catalog entry (CI-enforced parity guard),
        // so this is unreachable via `ProductGroupData`'s named variants today; the
        // only value that resolves here is `ProductGroupData::Other`, which is itself
        // already blocked by `validate_product_group_data` above (no "other" validator
        // is registered by default). Kept fail-closed as defence in depth for
        // when the open product group model gains a real per-product group validator.
        metrics::counter!("publish_schema_unresolved_total", "productGroup" => schema_key.clone())
            .increment(1);
        tracing::warn!(
            product_group = %schema_key,
            "publish blocked — no registered JSON Schema for this product_group"
        );
        return Err(DppError::Validation(
            format!(
                "cannot publish: no registered JSON Schema for product_group '{schema_key}' — \
                 publish requires a resolvable schema when product_group data is present"
            )
            .into(),
        ));
    };
    let mut sd_json = serde_json::to_value(product_group_data)
        .map_err(|e| DppError::Serialisation(e.to_string()))?;
    // ProductGroupData is internally tagged; schemas validate the inner object.
    if let Some(obj) = sd_json.as_object_mut() {
        obj.remove("productGroup");
    }
    schema_registry()
        .validate_strict(&schema_key, &schema_version, &sd_json)
        .map_err(DppError::from)
}

/// Why the registration this passport owes would be refused for its operator or
/// facility identifier, if it would.
///
/// dpp-core accepts an identifier on a registration only under a scheme with an
/// EN 18219 clause 6 route, and the registry adapter refuses one without before
/// anything is sent. A queued registration is fixed, so that refusal would come
/// on every attempt and reach nobody who could act on it. This asks the same
/// question here, through [`ActorIdentifier::from_legacy`], core's one reading of
/// a scheme and value, so the two cannot answer differently.
///
/// `None` when an identifier is absent, which building the registration reports
/// under its own reason, and when the operator's scheme is empty because the
/// stamped value is no longer the primary one, which this cannot read.
fn unregistrable_identity(operator_scheme: &str, passport: &Passport) -> Option<String> {
    if let Some(value) = passport.operator_identifier.as_deref()
        && !operator_scheme.is_empty()
        && let Err(e) =
            ActorIdentifier::from_legacy(operator_scheme, value, ActorPosition::Operator)
    {
        return Some(format!(
            "cannot publish: the operator identifier cannot be registered with the EU \
             registry: {e}. A registration carries an LEI or a D-U-N-S number; make one the \
             primary operator identifier (`odal operator-id`)."
        ));
    }
    if let Some(facility) = &passport.facility
        && let Err(e) = facility.actor_identifier()
    {
        return Some(format!(
            "cannot publish: the facility identifier cannot be registered with the EU \
             registry: {e}. A registration carries a GLN, an LEI or a D-U-N-S number."
        ));
    }
    None
}

/// The independently-hosted back-up URL declared to the EU registry.
///
/// The path is [`snapshot_json_key`], which is the same definition the snapshot
/// store writes its object at. That is the whole point of this function
/// existing: the two were formatted independently, and disagreed — the store
/// wrote `{id}/public.json` while this declared `{id}.json`, so any operator who
/// set `SNAPSHOT_PUBLIC_BASE_URL` published a link one path segment away from
/// the file. Nothing could catch it, because
/// `RegistrationRequest::validate` checks the scheme and stops, and
/// `https://host/dpp/{id}.json` is a well-formed HTTPS URL that addresses
/// nothing. The registry would have been the first to find out, on a live
/// registration.
fn snapshot_backup_url(base: &str, dpp_id: &str) -> String {
    format!(
        "{}/{}",
        base.trim_end_matches('/'),
        snapshot_json_key(dpp_id)
    )
}

/// Declare this deployment's back-up on a registration: where it is served, and
/// who hosts it.
///
/// The link is declared only where this deployment actually publishes one. The
/// snapshot tier writing to object storage is not enough — the registry has to
/// be able to fetch it.
///
/// The provider is declared whenever one is configured, link or not. ESPR Art.
/// 10(4) makes the back-up available *through* a service provider
/// unconditionally, so naming one is never wrong; the converse is what the
/// registry refuses — a link with nobody named beside it — which is why the two
/// travel through one function rather than being assigned at separate sites.
fn declare_backup(
    request: &mut RegistrationRequest,
    base_url: Option<&str>,
    provider: Option<&ServiceProviderRef>,
) {
    request.backup_url =
        base_url.map(|base| snapshot_backup_url(base, &request.passport_id.to_string()));
    request.service_provider = provider.cloned();
}

/// Engine-side obligations at publish, which core has no view of: the
/// retention horizon comes from this deployment's product group catalog, and
/// the carrier URL from its resolver. Both are derived from the timestamp core
/// set in `transition_to`, so all three agree on when the publish happened.
///
/// Public so the demo dossier generator stamps a passport exactly as publish
/// does, rather than restating either rule.
///
/// Fails when the carrier URL cannot be built from the passport; publish
/// refuses the passport with that reason.
pub fn stamp_publish_obligations(
    passport: &mut Passport,
    first_publish: bool,
    resolver_base: &str,
) -> Result<(), DppError> {
    if first_publish && passport.retention_until.is_none() {
        // Compute and seal retention_until once at first publish, from the
        // catalog — the single source of the obligation, held beside the
        // act that imposes it. A stricter delegated-act period can be set
        // by the operator before publishing.
        let published_at = passport.published_at.unwrap_or_else(Utc::now);
        let years = retention_years_for(&passport.product_group);
        passport.retention_until = Some(retention_deadline(published_at, years));
    }
    passport.qr_code_url = Some(build_carrier_url(passport, resolver_base)?);
    Ok(())
}

/// Build the carrier (QR code) URL a passport should encode, on the
/// node's configured resolver base.
///
/// When the product group data carries a GTIN — every trade-item product group — produces a
/// GS1 Digital Link (`{base}/01/{gtin}[/10/{batch}]/21/{serial}`) with a
/// GS1-conformant 20-char serial derived from the passport id. When it does not
/// (an untyped record, which identifies no trade item),
/// points at the passport's own resolver page on the same configured base —
/// never a hardcoded host.
///
/// Since dpp-core 0.21.0 the GS1 carrier follows the passport's stated level and
/// its effective carrier serial (`build_qr_url(base, &passport)`). `Ok(None)` is a
/// passport with no GTIN — EN 18219 scheme 2 or 3, or a record identifying no
/// trade item — and keeps the by-id fallback. An `Err` is a serial or lot GS1
/// would reject: refused here rather than printed onto a label.
fn build_carrier_url(passport: &Passport, resolver_base: &str) -> Result<String, DppError> {
    let base = resolver_base.trim_end_matches('/');
    match build_qr_url(base, passport) {
        Ok(Some(url)) => Ok(url),
        Ok(None) => Ok(format!("{base}/dpp/{}", passport.id)),
        Err(e) => Err(DppError::Validation(
            format!("the passport's data carrier cannot be built: {e}").into(),
        )),
    }
}

#[cfg(test)]
mod rejection_reasons {
    //! The reason label is the whole value of the counter — an alert that fires
    //! without saying *why* publishing stopped is barely better than the flat
    //! line it replaced. These pin the properties a label set has to have.

    use super::reason;

    /// Every `return Err` in `publish` has its own reason. Duplicates would
    /// merge two distinct operator problems into one alert, which is the failure
    /// this counter exists to avoid.
    #[test]
    fn every_reason_is_distinct() {
        let all = [
            reason::INVALID_TRANSITION,
            reason::MISSING_REGISTRY_IDENTITY,
            reason::MISSING_RESPONSIBLE_OPERATOR,
            reason::SECTOR_DATA_INVALID,
            reason::SCHEMA_INVALID,
            reason::COMPLIANCE_VIOLATIONS,
            reason::SIGNING_FAILED,
            reason::MANDATORY_CONTENT,
            reason::COMPLIANCE_UNAVAILABLE,
            reason::CARRIER_INVALID,
            reason::RESPONSE_TOO_LARGE,
        ];
        let mut sorted = all.to_vec();
        sorted.sort_unstable();
        sorted.dedup();
        assert_eq!(sorted.len(), all.len(), "reason labels must be distinct");
    }

    /// Metric label values are `snake_case` and drawn from a fixed set, so
    /// cardinality is bounded by the code rather than by passport data. A label
    /// built from an error message would make every distinct failure a new
    /// series.
    #[test]
    fn reasons_are_bounded_snake_case_labels() {
        for r in [
            reason::INVALID_TRANSITION,
            reason::MISSING_REGISTRY_IDENTITY,
            reason::MISSING_RESPONSIBLE_OPERATOR,
            reason::SECTOR_DATA_INVALID,
            reason::SCHEMA_INVALID,
            reason::COMPLIANCE_VIOLATIONS,
            reason::SIGNING_FAILED,
            reason::MANDATORY_CONTENT,
            reason::COMPLIANCE_UNAVAILABLE,
            reason::CARRIER_INVALID,
            reason::RESPONSE_TOO_LARGE,
        ] {
            assert!(
                !r.is_empty() && r.bytes().all(|b| b.is_ascii_lowercase() || b == b'_'),
                "{r} is not a bounded snake_case label"
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use super::{
        build_carrier_url, declare_backup, ensure_response_is_recordable, gate_outcome,
        serialized_json_size, snapshot_backup_url, snapshot_json_key, stamp_publish_obligations,
        unregistrable_identity, validate_schema_for_publish,
    };
    use async_trait::async_trait;
    use chrono::Utc;
    use dpp_domain::{
        OperatorRole, ResponsibilityBasis,
        error::DppError,
        passport::{ManufacturerInfo, Passport, PassportId},
        ports::passport_repo::PassportRepository as _,
        product_group::{ProductGroup, ProductGroupData},
        seal::{SealFormat, SealedEnvelope},
        status::PassportStatus,
    };
    use dpp_types::STANDALONE_OPERATOR_ID;
    use dpp_types::node_signal::{NodeSignals, Outcome, Signal, SignalState};
    use dpp_types::operator::{OperatorConfig, OperatorResponsibility};

    use crate::domain::service::test_support::{auth, draft, operator_reader, service};

    fn stub() -> Passport {
        Passport {
            id: PassportId::new(),
            batch_id: None,
            serial_number: None,
            product_name: "Test".into(),
            product_group: ProductGroup::Battery,
            applicable_instruments: Vec::new(),
            granularity: None,
            manufacturer: ManufacturerInfo {
                name: "ACME".into(),
                address: "1 Street".into(),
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
            personal_data: Default::default(),
            status: PassportStatus::Draft,
            qr_code_url: None,
            jws_signature: None,
            public_jws_signature: None,
            disclosure_signatures: Default::default(),
            created_at: Utc::now(),
            updated_at: Utc::now(),
            published_at: None,
            placed_on_market_date: None,
            schema_version: "1.0.0".into(),
            retention_locked: false,
            version: 1,
            supersedes_id: None,
            derived_from: Vec::new(),
            component_refs: Vec::new(),
            life_status: None,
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

    #[derive(Default)]
    struct CaptureSignals(Mutex<Vec<(Signal, Outcome)>>);

    #[async_trait]
    impl NodeSignals for CaptureSignals {
        async fn record(&self, signal: Signal, outcome: Outcome) -> Result<(), DppError> {
            self.0.lock().unwrap().push((signal, outcome));
            Ok(())
        }

        async fn states(&self) -> Result<Vec<(Signal, SignalState)>, DppError> {
            Ok(Vec::new())
        }
    }

    #[test]
    fn response_size_guard_counts_the_serialized_passport_before_commit() {
        let passport = stub();
        let size = serialized_json_size(&passport).expect("passport serializes");

        assert_eq!(
            size,
            serde_json::to_vec(&passport)
                .expect("passport serializes")
                .len()
        );
        assert!(ensure_response_is_recordable(&passport, size).is_ok());
        assert!(ensure_response_is_recordable(&passport, size - 1).is_err());
    }

    #[test]
    fn an_unregistrable_identifier_is_explained_but_a_valid_lei_is_accepted() {
        let mut passport = stub();
        passport.operator_identifier = Some("DE123456789".into());

        let refusal = unregistrable_identity("vat", &passport)
            .expect("VAT is not a registry-supported operator identifier scheme");
        assert!(refusal.contains("cannot be registered"), "{refusal}");
        assert!(unregistrable_identity("", &passport).is_none());

        passport.operator_identifier = Some("529900T8BM49AURSDO55".into());
        assert!(unregistrable_identity("lei", &passport).is_none());
        passport.operator_identifier = None;
        assert!(unregistrable_identity("lei", &passport).is_none());
    }

    #[test]
    fn publish_obligations_stamp_only_the_first_unlocked_publication() {
        let mut first = stub();
        stamp_publish_obligations(&mut first, true, "https://id.example.test")
            .expect("a by-id carrier is available");
        assert!(first.retention_until.is_some());
        assert_eq!(
            first.qr_code_url.as_deref(),
            Some(format!("https://id.example.test/dpp/{}", first.id).as_str())
        );

        let mut already_locked = stub();
        let deadline = Utc::now() + chrono::Duration::days(1);
        already_locked.retention_until = Some(deadline);
        stamp_publish_obligations(&mut already_locked, true, "https://id.example.test")
            .expect("an existing retention horizon is kept");
        assert_eq!(already_locked.retention_until, Some(deadline));

        let mut not_first = stub();
        stamp_publish_obligations(&mut not_first, false, "https://id.example.test")
            .expect("the carrier is still refreshed");
        assert_eq!(not_first.retention_until, None);
        assert!(not_first.qr_code_url.is_some());
    }

    #[tokio::test]
    async fn signing_outcomes_are_recorded_and_only_failures_increment_the_counter() {
        let recorder = metrics_exporter_prometheus::PrometheusBuilder::new().build_recorder();
        let handle = recorder.handle();
        let _guard = metrics::set_default_local_recorder(&recorder);
        let mut harness = crate::domain::service::test_support::service();
        let signals = Arc::new(CaptureSignals::default());
        harness.service.signals = Some(signals.clone());

        harness.service.note_signing(Outcome::Failed).await;
        assert!(handle.render().contains("signing_failures_total 1"));
        harness.service.note_signing(Outcome::Succeeded).await;
        assert!(handle.render().contains("signing_failures_total 1"));
        assert_eq!(
            signals.0.lock().unwrap().as_slice(),
            &[
                (Signal::Signing, Outcome::Failed),
                (Signal::Signing, Outcome::Succeeded),
            ]
        );
    }

    #[tokio::test]
    async fn publish_readiness_fails_closed_for_an_unresolved_product_schema() {
        let harness = service();
        let unknown = ProductGroupData::other(serde_json::json!({ "anything": "goes" }))
            .expect("an open product group payload can be represented");

        assert!(harness.service.publish_readiness(&unknown).is_err());
    }

    #[tokio::test]
    async fn first_publish_persists_both_signatures_and_the_audit_snapshot() {
        let harness = service();
        let mut passport = draft();
        passport.product_group = ProductGroup::Other("test-group".into());
        let passport = harness.store(passport).await;

        let published = harness
            .service
            .publish(passport.id, &auth())
            .await
            .expect("an unconstrained draft can be published");

        assert_eq!(published.status, PassportStatus::Published);
        assert!(published.jws_signature.is_some());
        assert!(published.public_jws_signature.is_some());
        assert!(!published.disclosure_signatures.is_empty());
        let history = harness.service.history(published.id).await.unwrap();
        assert_eq!(history.len(), 1);
        assert_eq!(history[0].action, "published");
        assert!(history[0].metadata.is_some());
    }

    /// What a compact JWS was signed over.
    fn signed_payload(jws: &str) -> serde_json::Value {
        use base64::Engine as _;
        let payload = jws.split('.').nth(1).expect("a compact JWS");
        let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(payload)
            .expect("base64url");
        serde_json::from_slice(&bytes).expect("JSON")
    }

    /// 🚨 Publishing again signs the passport, not the signatures it carried before.
    ///
    /// A compact JWS holds a base64 copy of what it signs. With the last full-view
    /// signature inside the next one, each suspend and publish made it a third
    /// larger: 17 of them turned 900 bytes into 1.3 MB, on the passport, in its
    /// archive and in the audit entry, from requests that carry no body.
    #[tokio::test]
    async fn publishing_again_does_not_sign_the_signatures_it_replaces() {
        let harness = service();
        let mut passport = draft();
        passport.product_group = ProductGroup::Other("test-group".into());
        let id = harness.store(passport).await.id;
        let first = harness.service.publish(id, &auth()).await.expect("publish");
        let shape = |p: &Passport| {
            let payload = signed_payload(p.jws_signature.as_deref().expect("signed"));
            let members = payload.as_object().expect("an object");
            members.keys().cloned().collect::<Vec<_>>()
        };

        for round in 1..=3 {
            harness
                .service
                .suspend(id, &auth(), None)
                .await
                .expect("suspend");
            // Sealed since the last publish, as it is wherever a provider is set up.
            let mut sealed = harness.service.find_by_id(id).await.expect("stored");
            let seal = SealedEnvelope {
                format: SealFormat::Cades,
                seal_value: format!("seal {round}"),
                signing_cert_ref: None,
                conformance_level: None,
                sealed_at: chrono::Utc::now(),
                placeholder: false,
            };
            sealed.seal = Some(seal);
            harness.repo.update(sealed).await.expect("sealed");

            let again = harness.service.publish(id, &auth()).await.expect("publish");

            let kept = again.seal.as_ref().map(|s| s.seal_value.clone());
            assert_eq!(
                kept,
                Some(format!("seal {round}")),
                "the passport keeps its seal"
            );
            let payload = signed_payload(again.jws_signature.as_deref().expect("signed"));
            for proof in ["jwsSignature", "publicJwsSignature", "seal"] {
                assert!(payload[proof].is_null(), "round {round}: {proof} is signed");
            }
            assert!(
                payload
                    .get("disclosureSignatures")
                    .is_none_or(|s| s.as_object().is_some_and(serde_json::Map::is_empty)),
                "round {round}: the disclosure signatures are signed"
            );
            assert_eq!(shape(&again), shape(&first), "round {round}");

            // The dossier hands this snapshot out as what the signature covers.
            let history = harness.service.history(id).await.expect("history");
            let entry = history
                .iter()
                .rfind(|e| e.action == "published")
                .expect("a published entry");
            assert_eq!(
                entry.metadata.as_ref().expect("a snapshot")["fullViewPayload"],
                payload,
                "round {round}"
            );
            assert!(
                again.public_jws_signature.is_some() && !again.disclosure_signatures.is_empty()
            );
        }
    }

    #[tokio::test]
    async fn an_amend_publish_over_the_response_limit_leaves_its_draft_uncommitted() {
        let harness = service();
        let mut passport = draft();
        passport.product_group = ProductGroup::Other("test-group".into());
        let passport = harness.store(passport).await;

        let result = harness
            .service
            .publish_with_response_limit(passport.id, &auth(), Some(1))
            .await;

        assert!(matches!(result, Err(DppError::Validation(_))));
        assert_eq!(
            harness
                .service
                .find_by_id(passport.id)
                .await
                .unwrap()
                .status,
            PassportStatus::Draft
        );
    }

    #[tokio::test]
    async fn publish_refreshes_the_identity_and_responsibility_only_for_a_draft() {
        let mut harness = service();
        let mut config = OperatorConfig::empty(STANDALONE_OPERATOR_ID);
        config.legal_name = "Current Operator GmbH".into();
        config.address = "1 Current Street".into();
        config.country = "DE".into();
        config.responsibility = Some(OperatorResponsibility {
            role: OperatorRole::Manufacturer,
            basis: ResponsibilityBasis::MarketSurveillanceArt4,
        });
        harness.service.registry_reader = Some(operator_reader(
            config,
            Some(("lei".into(), "529900T8BM49AURSDO55".into())),
        ));
        let mut passport = draft();
        passport.product_group = ProductGroup::Other("test-group".into());
        passport.operator_identifier = Some("stale-identifier".into());
        passport.lint_result = super::super::lint::compute_lint(&passport);
        assert!(passport.lint_result.is_some());
        let passport = harness.store(passport).await;

        let published = harness
            .service
            .publish(passport.id, &auth())
            .await
            .expect("a configured operator can publish the draft");

        assert_eq!(
            published.operator_identifier.as_deref(),
            Some("529900T8BM49AURSDO55")
        );
        let stated = published
            .responsible_operator
            .expect("the configured role and basis are stated");
        assert_eq!(stated.operator.did, "did:web:test.mock");
        assert_eq!(stated.operator.name, "Current Operator GmbH");
        assert!(
            !published
                .lint_result
                .unwrap()
                .findings
                .iter()
                .any(|finding| finding.code == super::super::lint::RESPONSIBLE_OPERATOR_UNSTATED)
        );
    }

    #[tokio::test]
    async fn publish_refuses_a_live_passport_without_a_responsible_operator_statement() {
        let mut harness = service();
        let mut config = OperatorConfig::empty(STANDALONE_OPERATOR_ID);
        config.legal_name = "Current Operator GmbH".into();
        config.country = "DE".into();
        harness.service.registry_reader = Some(operator_reader(
            config,
            Some(("lei".into(), "529900T8BM49AURSDO55".into())),
        ));

        let mut passport = draft();
        passport.facility = Some(dpp_domain::passport::FacilitySnapshot {
            scheme: "gln".into(),
            value: "4012345000009".into(),
            name: "Test Facility".into(),
            country: "DE".into(),
            address: None,
            identifier: None,
            locality: None,
            region: None,
        });
        passport.operator_identifier = Some("529900T8BM49AURSDO55".into());
        assert!(
            crate::domain::service::passport_obligation_live(passport.product_group.catalog_key()),
            "the test passport must have a live responsibility obligation"
        );
        let passport = harness.store(passport).await;

        let error = harness
            .service
            .publish(passport.id, &auth())
            .await
            .expect_err("a live passport without a responsible operator cannot publish");

        let message = error.to_string();
        assert!(
            message.contains("the responsible operator cannot be stated"),
            "{message}"
        );
        let stored = harness.service.find_by_id(passport.id).await.unwrap();
        assert_eq!(stored.status, PassportStatus::Draft);
        assert!(stored.jws_signature.is_none());
    }

    // ── build_carrier_url ────────────────────────────────────────────────────

    #[test]
    fn no_gtin_points_at_resolver_dpp_page() {
        // An untyped record carries no trade-item GTIN, so
        // the carrier points at the passport's own page on the configured base —
        // never the old hardcoded `p.odal-node.io` host.
        let p = stub(); // product_group_data is None → no GTIN
        let url = build_carrier_url(&p, "https://id.example.com/").expect("by-id carrier");
        assert_eq!(url, format!("https://id.example.com/dpp/{}", p.id));
        assert!(!url.contains("p.odal-node.io"));
    }

    #[test]
    fn gtin_product_group_builds_gs1_dl_with_conformant_serial() {
        use dpp_domain::product_group::ConstructionData;
        let mut p = stub();
        p.product_group_data = Some(ProductGroupData::Construction(ConstructionData {
            product_identifier: dpp_domain::ProductIdentifier::gs1(
                dpp_domain::Gtin::parse("09506000134352").unwrap(),
            ),
            product_family: "cement".into(),
            country_of_origin: "DE".into(),
            co2e_per_functional_unit_kg: 100.0,
            functional_unit: "per tonne".into(),
            recycled_content_pct: None,
            epd_url: None,
            ce_marking: None,
        }));
        let url = build_carrier_url(&p, "https://id.example.com").expect("GS1 carrier");
        // Must be a parseable GS1 Digital Link — parse enforces the AI 21 cap, so
        // a >20-char serial would make this fail.
        let parsed = dpp_digital_link::DigitalLink::parse(&url)
            .expect("carrier URL must be a parseable GS1 Digital Link");
        let serial = parsed.serial().expect("serial present");
        assert!(
            serial.chars().count() <= 20,
            "AI 21 serial must be ≤20 chars"
        );
        assert!(url.starts_with("https://id.example.com/01/09506000134352/21/"));
        assert!(!url.contains("p.odal-node.io"));
        // The serial printed is the one a label is resolved by.
        assert_eq!(serial, p.effective_carrier_serial());
    }

    /// A label is printed on physical products, so a serial GS1 would reject is
    /// refused at publish rather than printed and found wanting by a scanner.
    #[test]
    fn an_attributed_serial_gs1_rejects_is_refused_not_printed() {
        use dpp_domain::product_group::ConstructionData;
        let mut p = stub();
        p.product_group_data = Some(ProductGroupData::Construction(ConstructionData {
            product_identifier: dpp_domain::ProductIdentifier::gs1(
                dpp_domain::Gtin::parse("09506000134352").unwrap(),
            ),
            product_family: "cement".into(),
            country_of_origin: "DE".into(),
            co2e_per_functional_unit_kg: 100.0,
            functional_unit: "per tonne".into(),
            recycled_content_pct: None,
            epd_url: None,
            ce_marking: None,
        }));
        // `#` is outside CSET 82, the character set AI 21 allows.
        p.carrier_serial = Some("SN#1".into());
        let err = build_carrier_url(&p, "https://id.example.com").unwrap_err();
        assert!(matches!(err, DppError::Validation(_)), "{err:?}");
    }

    // ── validate_schema_for_publish (Q-2) ────────────────────────────────────

    #[test]
    fn unresolvable_product_group_schema_fails_closed() {
        // `ProductGroupData::Other`'s catalog key ("other") has no embedded schema —
        // the only value that can reach this branch, since every named product group
        // has a catalog entry (CI-enforced parity guard). Publish must refuse
        // it outright, not warn-and-pass.
        let sd = ProductGroupData::other(serde_json::json!({"anything": "goes"}))
            .expect("an untagged payload has no typed variant");
        let err = validate_schema_for_publish(&sd).unwrap_err();
        assert!(matches!(err, DppError::Validation(_)));
    }

    #[test]
    fn a_built_in_battery_schema_resolves_and_accepts_valid_data() {
        let battery =
            serde_json::from_value::<dpp_domain::product_group::BatteryData>(serde_json::json!({
                "productIdentifier": { "scheme": "gs1", "gtin": "09506000134352" },
                "batteryChemistry": "NMC",
                "batteryType": "ev",
                "nominalVoltageV": 400.0,
                "nominalCapacityAh": 200.0,
                "co2ePerUnitKg": 5100.0,
            }))
            .expect("a minimal battery deserialises");
        let data = ProductGroupData::Battery(Box::new(battery));

        validate_schema_for_publish(&data).expect("the built-in battery schema accepts it");
    }

    /// The declared URL must end with the key the store writes. This is the
    /// assertion the defect needed and did not have: both sides formatted the
    /// path independently, so they could — and did — disagree while every test
    /// and every validator stayed green.
    #[test]
    fn the_declared_backup_url_ends_with_the_key_the_store_writes() {
        let id = "01a06300-571f-7993-a59a-3ca9bb80db56";
        let url = snapshot_backup_url("https://backup.example.com/dpp", id);
        assert!(
            url.ends_with(&snapshot_json_key(id)),
            "the registry back-up URL must address the object the snapshot store \
             writes; declared `{url}`, store writes `{}`",
            snapshot_json_key(id)
        );
        assert_eq!(
            url,
            format!("https://backup.example.com/dpp/{id}/public.json")
        );
    }

    /// A base with a trailing slash is the same base. Left unhandled it produces
    /// a double slash, which is a different path to most static servers.
    #[test]
    fn a_trailing_slash_on_the_base_does_not_double_up() {
        let id = "01a06300-571f-7993-a59a-3ca9bb80db56";
        assert_eq!(
            snapshot_backup_url("https://backup.example.com/dpp/", id),
            snapshot_backup_url("https://backup.example.com/dpp", id),
        );
        assert!(
            !snapshot_backup_url("https://backup.example.com/dpp/", id).contains("//dpp"),
            "no empty path segment"
        );
    }

    // ── declare_backup ───────────────────────────────────────────────────────

    fn registration() -> dpp_domain::ports::registry_sync::RegistrationRequest {
        use dpp_domain::ports::registry_sync::{RegistrationGranularity, RegistrationRequest};
        RegistrationRequest {
            request_id: uuid::Uuid::now_v7(),
            passport_id: PassportId::new(),
            operator_identifier: "did:web:test.example".into(),
            operator_identifier_scheme: "did".into(),
            operator_name: "Test Operator GmbH".into(),
            facility_identifier: "4012345000009".into(),
            facility: None,
            product_category: "battery".into(),
            category_in_group: None,
            data_carrier_uri: "https://id.example.com/01/09506000134352/21/abc123".into(),
            schema_version: "2.7.0".into(),
            jws_signature: None,
            published_at: None,
            country_code: "DE".into(),
            granularity: RegistrationGranularity::Item,
            model_id: None,
            commodity_code: None,
            backup_url: None,
            product_identifier: None,
            batch_id: None,
            item_serial: None,
            service_provider: None,
        }
    }

    fn provider() -> dpp_domain::ports::registry_sync::ServiceProviderRef {
        dpp_domain::ports::registry_sync::ServiceProviderRef::named("Example Backup Provider")
    }

    /// The registry refuses a declared back-up link with nobody named beside it,
    /// so the link and its provider have to leave publish together. This is the
    /// regression: publish set the link and never the provider, and every
    /// registration of a node that served its snapshots was refused.
    #[test]
    fn a_declared_backup_link_travels_with_its_provider() {
        let mut request = registration();
        declare_backup(
            &mut request,
            Some("https://backup.example.com/dpp"),
            Some(&provider()),
        );

        assert_eq!(
            request.backup_url,
            Some(snapshot_backup_url(
                "https://backup.example.com/dpp",
                &request.passport_id.to_string()
            ))
        );
        assert_eq!(request.service_provider, Some(provider()));
    }

    /// A provider is named whether or not a link is published: Art. 10(4) makes
    /// the copy available through one unconditionally, and the registry accepts
    /// the provider alone. Only the link needs a stated reason to be declared.
    #[test]
    fn a_provider_is_named_even_when_no_link_is_published() {
        let mut request = registration();
        declare_backup(&mut request, None, Some(&provider()));

        assert_eq!(request.backup_url, None);
        assert_eq!(request.service_provider, Some(provider()));
    }

    /// Nothing configured, nothing declared — no invented provider, and no link
    /// to storage nobody has said is served.
    #[test]
    fn nothing_is_declared_when_nothing_is_configured() {
        let mut request = registration();
        declare_backup(&mut request, None, None);

        assert_eq!(request.backup_url, None);
        assert_eq!(request.service_provider, None);
    }

    // ── gate_outcome ─────────────────────────────────────────────────────────
    //
    // 🚨 The gate that vanished. These assert the distinction the old
    // `&& let Ok(..)` could not make: a determination that never came back is
    // not a determination that found nothing.

    fn err(kind: dpp_domain::ComplianceErrorKind) -> dpp_domain::ComplianceError {
        dpp_domain::ComplianceError {
            kind,
            message: "boom".into(),
        }
    }

    #[test]
    fn a_broken_evaluator_is_not_a_clean_bill_of_health() {
        // The case that shipped: every plugin began erroring when the product
        // group schemas moved, and nine groups published unevaluated.
        for kind in [
            dpp_domain::ComplianceErrorKind::Internal,
            dpp_domain::ComplianceErrorKind::InvalidInput,
        ] {
            assert!(
                gate_outcome("battery", Err(err(kind))).is_err(),
                "an evaluator that failed must refuse the publish, not pass it"
            );
        }
    }

    #[test]
    fn an_unregistered_product_group_still_publishes() {
        // The one error that is not a failure. A node running without a plugin
        // for this product group is a deployment shape, and refusing here would
        // break every such node rather than catching anything.
        let outcome = gate_outcome(
            "battery",
            Err(err(dpp_domain::ComplianceErrorKind::UnknownProductGroup)),
        );
        assert!(matches!(outcome, Ok(None)));
    }

    #[test]
    fn a_determination_reaches_the_gate_to_be_judged() {
        let determination = dpp_domain::ComplianceResult::default();
        assert!(matches!(
            gate_outcome("battery", Ok(determination)),
            Ok(Some(_))
        ));
    }
}
