//! The plausibility lint, and `relint` — its on-demand re-check
//! (`POST /dpp/{dppId}/lint`).

use chrono::Utc;
use dpp_domain::{
    LintFinding, LintResult, LintSeverity,
    error::DppError,
    passport::{LifeStatus, Passport, PassportId},
    product_group::ProductGroupData,
};
use dpp_rules::lineage::StatusDefect;

use super::PassportService;
use super::derivation::{self, FoundEvidence};

/// Every lint finding for `passport`: the product-group plausibility pack, plus
/// the envelope-level checks the pack cannot see. `found` is what the node holds
/// for its `derivedFrom` edges
/// ([`found_evidence`](PassportService::found_evidence)).
///
/// `None` when there is nothing to say — no product group data to run the pack
/// against, no envelope finding *and* no `derivedFrom` edge — which leaves any
/// existing `lintResult` alone rather than replacing it with an empty one. A
/// passport with edges always has a result, so that an answered finding leaves.
///
/// **One function, two callers**, deliberately. `apply_lint` runs on create and
/// update, `relint` on `POST /dpp/{dppId}/lint`, and the two used to compute the
/// result separately. A check added to one and not the other would make the
/// route disagree with the record it re-checks, which is the kind of drift
/// nothing would have reported.
pub(super) fn compute_lint(passport: &Passport, found: &FoundEvidence) -> Option<LintResult> {
    let mut result = passport
        .product_group_data
        .as_ref()
        .map(LintResult::compute);

    // Names the product-group pack, which is the only versioned rule set here —
    // the envelope checks below are plain functions with no version of their
    // own. Stamped even on a result the pack did not contribute to, so the field
    // never reads as absent.
    let unpacked = || LintResult {
        pack_version: dpp_rules::lint::LINT_PACK_VERSION.to_owned(),
        findings: Vec::new(),
        assessed_at: Utc::now(),
    };
    if !passport.derived_from.is_empty() {
        result.get_or_insert_with(unpacked);
    }

    for finding in [
        life_status_finding(passport),
        battery_status_finding(passport),
        responsible_operator_finding(passport),
    ]
    .into_iter()
    .flatten()
    .chain(derivation::findings(passport, found))
    {
        result.get_or_insert_with(unpacked).findings.push(finding);
    }

    result
}

/// The code of the finding for a passport that states no responsible operator.
pub(super) const RESPONSIBLE_OPERATOR_UNSTATED: &str = "operator.responsible_operator_unstated";

/// Does the passport say who is answerable for the product?
///
/// ESPR Annex III point (k) asks for the name, contact details and identifier of
/// the economic operator responsible for the tasks of Art. 4 of Regulation (EU)
/// 2019/1020 and its counterparts. A passport states it from the role and legal
/// basis the operator gave the node, or sent with the passport. With neither,
/// there is nothing to state, and the node does not guess: a wrong basis is a
/// false claim, and a published passport is corrected by a successor.
///
/// A notice and never a refusal here. Publish refuses where the product group's
/// passport obligation is live, and that is the gate; this is what a draft says
/// while there is still time to state it. The wording holds whether or not the
/// node has a default, because a draft created before the default was set has not
/// picked it up until publish.
fn responsible_operator_finding(passport: &Passport) -> Option<LintFinding> {
    if passport.responsible_operator.is_some() {
        return None;
    }
    Some(LintFinding {
        code: RESPONSIBLE_OPERATOR_UNSTATED.to_owned(),
        field: "responsibleOperator".to_owned(),
        severity: LintSeverity::Notice,
        message: "no responsible operator is stated on this passport. It is stated at publish \
                  from the role and legal basis set on this node (`PATCH /vault/api/v1/operator`, \
                  `responsibility`) or sent with the passport; a product group whose passport \
                  obligation is live is refused at publish when neither exists"
            .to_owned(),
    })
}

/// Take back the notice that no responsible operator is stated, once publish
/// has stated one: the finding is true of a draft and false of the passport
/// about to be signed, and it would be signed into the record.
pub(super) fn drop_unstated_notice(passport: &mut Passport) {
    if let Some(lint) = passport.lint_result.as_mut() {
        lint.findings
            .retain(|finding| finding.code != RESPONSIBLE_OPERATOR_UNSTATED);
    }
}

/// Does the passport's claimed life status agree with its derivation edges?
///
/// The check is envelope-level, so the product-group lint pack cannot see it:
/// `life_status` and `derived_from` are fields every product group carries, and
/// `LintResult::compute` is handed only `product_group_data`.
///
/// Advisory rather than a refusal at create, which is what `dpp-core` asks for —
/// the status is stored and then checked, because Art. 77(7) permits several
/// predecessors with nothing forcing them to share an operation, so a status
/// cannot simply be derived from the edges and asserted.
fn life_status_finding(passport: &Passport) -> Option<LintFinding> {
    // `wire_str` on both sides rather than re-serialising: the rule compares
    // these vocabularies as strings, and core pins the two spellings against
    // each other precisely so a caller may pass them straight through.
    let operations: Vec<&str> = passport
        .derived_from
        .iter()
        .map(|edge| edge.operation.wire_str())
        .collect();

    let defect = dpp_rules::lineage::check_life_status_consistency(
        passport.life_status.as_ref().map(LifeStatus::wire_str),
        &operations,
    )?;

    let message = match defect {
        StatusDefect::OriginalIsDerived { operation } => format!(
            "lifeStatus is 'original' while derivedFrom records a '{operation}' edge — an              original unit is the one placed on the market, not the output of an operation              performed on something else"
        ),
        StatusDefect::NoEdgeSupportsStatus { status } => format!(
            "lifeStatus is '{status}' but no derivedFrom edge records an operation that              produces it — either the edges name a different operation, or there are none"
        ),
        StatusDefect::UnknownStatus { status } => format!(
            "lifeStatus is '{status}', which is not one of the five values Annex XIII point              4(c) enumerates"
        ),
        // `StatusDefect` is `#[non_exhaustive]`, so a variant added to core
        // lands here. Reported rather than dropped: a defect this build cannot
        // describe is still a defect, and silence would be the fail-open answer.
        other => format!("lifeStatus does not agree with derivedFrom: {other:?}"),
    };

    Some(LintFinding {
        code: "lineage.life_status_unsupported".to_owned(),
        field: "lifeStatus".to_owned(),
        // Advisory, like every other finding here — neither severity gates
        // publish. `Warning` rather than `Notice` because the record contradicts
        // itself on its face, which is not a matter of taste.
        severity: LintSeverity::Warning,
        message,
    })
}

/// Does the battery's product-group status agree with its envelope life status?
fn battery_status_finding(passport: &Passport) -> Option<LintFinding> {
    let ProductGroupData::Battery(battery) = passport.product_group_data.as_ref()? else {
        return None;
    };
    let battery_status = battery.battery_status.as_ref().map(|status| {
        serde_json::to_value(status)
            .expect("BatteryStatus serializes")
            .as_str()
            .expect("BatteryStatus serializes as a string")
            .to_owned()
    });
    let life_status = passport.life_status.as_ref().map(LifeStatus::wire_str);
    if life_status == battery_status.as_deref() {
        return None;
    }

    let message = match (life_status, battery_status.as_deref()) {
        (Some(life_status), Some(battery_status)) => format!(
            "lifeStatus is '{life_status}' but productGroupData.batteryStatus is '{battery_status}'"
        ),
        (Some(life_status), None) => format!(
            "lifeStatus is '{life_status}' but productGroupData.batteryStatus is not stated"
        ),
        (None, Some(battery_status)) => format!(
            "productGroupData.batteryStatus is '{battery_status}' but lifeStatus is not stated"
        ),
        (None, None) => return None,
    };

    Some(LintFinding {
        code: "battery.status_mismatch".to_owned(),
        field: "batteryStatus".to_owned(),
        severity: LintSeverity::Warning,
        message,
    })
}

impl PassportService {
    /// Re-run the plausibility lint against a passport and persist the refreshed
    /// result. A no-op (returns the passport unchanged) when there is nothing to
    /// report — see [`compute_lint`].
    ///
    /// Unlike every other mutating method in this module, this does **not**
    /// append an audit entry or emit an event: lint findings are advisory
    /// only (never gate publish, never change status or the compliance
    /// determination), so a re-check reads closer to a recompute-on-read
    /// than a state transition worth auditing.
    ///
    /// Works regardless of passport status. A re-check on an already-published
    /// passport does not retroactively affect its `jws_signature` — that JWS
    /// is a frozen signature over whatever `lint_result` looked like at
    /// publish time (see `publish`'s audit-entry snapshot, which evidence
    /// export reads instead of the live row).
    ///
    /// # Errors
    ///
    /// Returns `DppError::NotFound` if the id is unknown.
    #[tracing::instrument(skip(self), fields(passport_id = %id))]
    pub async fn relint(&self, id: PassportId) -> Result<Passport, DppError> {
        let passport = self.find_by_id(id).await?;

        let replaced = self.replaced_passports(&passport).await?;
        let found = self.found_evidence(&passport, &replaced).await?;
        let Some(lint_result) = compute_lint(&passport, &found) else {
            return Ok(passport);
        };
        let written = self.write_lint(id, &lint_result).await?;
        self.settle_lint(written).await
    }

    /// [`Self::settle_lint`] after a write that stands whatever comes of the lint.
    pub(super) async fn settle_lint_of(&self, written: Passport) -> Passport {
        match self.settle_lint(written.clone()).await {
            Ok(settled) => settled,
            Err(error) => {
                tracing::warn!(%error, passport_id = %written.id, "the lint was not looked at again after a write");
                written
            }
        }
    }

    async fn write_lint(&self, id: PassportId, lint: &LintResult) -> Result<Passport, DppError> {
        self.repo
            .patch_fields(id, serde_json::json!({ "lintResult": lint }))
            .await
    }

    /// Look at `passport`, as just written, once more, and write its lint again if its
    /// findings are no longer what the passport and its evidence give.
    ///
    /// The evidence is read before the lint is written, and nothing holds it still in
    /// between. A document attached then is missing from this lint, and the lint that
    /// counted it may already be overwritten. When every writer looks again after its
    /// write, the last one to write has seen every document.
    pub(super) async fn settle_lint(&self, mut passport: Passport) -> Result<Passport, DppError> {
        // Each round needs another attachment or edit in the same moment.
        const ROUNDS: usize = 5;
        if passport.derived_from.is_empty() {
            return Ok(passport);
        }
        for _ in 0..ROUNDS {
            let replaced = self.replaced_passports(&passport).await?;
            let found = self.found_evidence(&passport, &replaced).await?;
            let Some(now) = compute_lint(&passport, &found) else {
                break;
            };
            if passport
                .lint_result
                .as_ref()
                .is_some_and(|stored| stored.findings == now.findings)
            {
                break;
            }
            passport = self.write_lint(passport.id, &now).await?;
        }
        Ok(passport)
    }
}

#[cfg(test)]
mod tests {
    //! What the envelope-level lineage check reports, and when.
    //!
    //! `dpp-core` owns the rule itself and tests it exhaustively; these pin the
    //! wiring, which is the part that can silently not run.

    use dpp_domain::LintSeverity;
    use dpp_domain::passport::{DerivationRef, LifeStatus, PassportRef, SecondLifeOperation};
    use dpp_domain::product_group::ProductGroupData;

    use super::compute_lint;

    fn edge(operation: SecondLifeOperation) -> DerivationRef {
        DerivationRef {
            reference: PassportRef {
                uri: "https://id.example/dpp/019723f4-1a2b-7c3d-8e4f-5a6b7c8d9e0f".to_owned(),
                public_jws_hash: "a".repeat(64),
            },
            operation,
        }
    }

    fn codes(passport: &dpp_domain::Passport) -> Vec<String> {
        compute_lint(passport, &Default::default())
            .map(|r| r.findings.into_iter().map(|f| f.code).collect())
            .unwrap_or_default()
    }

    fn battery_data(status: &str) -> ProductGroupData {
        serde_json::from_value(serde_json::json!({
            "productGroup": "battery",
            "productIdentifier": {"scheme": "gs1", "gtin": "09506000134352"},
            "batteryChemistry": "LFP",
            "batteryType": "portable",
            "nominalVoltageV": 12.0,
            "nominalCapacityAh": 40.0,
            "batteryStatus": status
        }))
        .expect("battery status fixture must parse")
    }

    fn battery_data_without_status() -> ProductGroupData {
        let mut data = battery_data("original");
        let ProductGroupData::Battery(battery) = &mut data else {
            unreachable!("the battery fixture must be battery data");
        };
        battery.battery_status = None;
        data
    }

    #[test]
    fn disagreeing_battery_and_life_statuses_are_reported() {
        let mut p = crate::public_view::tests::stub_passport();
        p.life_status = Some(LifeStatus::Remanufactured);
        p.product_group_data = Some(battery_data("original"));

        let finding = compute_lint(&p, &Default::default())
            .expect("a mismatch produces a lint result")
            .findings
            .into_iter()
            .find(|finding| finding.code == "battery.status_mismatch")
            .expect("the disagreement is reported");
        assert_eq!(finding.field, "batteryStatus");
        assert_eq!(finding.severity, LintSeverity::Warning);
        assert!(finding.message.contains("remanufactured"));
        assert!(finding.message.contains("original"));
    }

    #[test]
    fn a_battery_status_without_life_status_is_reported() {
        let mut p = crate::public_view::tests::stub_passport();
        p.product_group_data = Some(battery_data("waste"));

        let finding = compute_lint(&p, &Default::default())
            .expect("an unstated envelope status produces a lint result")
            .findings
            .into_iter()
            .find(|finding| finding.code == "battery.status_mismatch")
            .expect("the missing lifeStatus is reported");
        assert!(finding.message.contains("lifeStatus is not stated"));
    }

    #[test]
    fn a_life_status_without_battery_status_is_reported() {
        let mut p = crate::public_view::tests::stub_passport();
        p.life_status = Some(LifeStatus::Original);
        p.product_group_data = Some(battery_data_without_status());

        let finding = compute_lint(&p, &Default::default())
            .expect("an unstated battery status produces a lint result")
            .findings
            .into_iter()
            .find(|finding| finding.code == "battery.status_mismatch")
            .expect("the missing batteryStatus is reported");
        assert!(finding.message.contains("batteryStatus is not stated"));
    }

    #[test]
    fn matching_battery_and_life_statuses_are_not_reported() {
        let mut p = crate::public_view::tests::stub_passport();
        p.life_status = Some(LifeStatus::Original);
        p.product_group_data = Some(battery_data("original"));

        assert!(!codes(&p).contains(&"battery.status_mismatch".to_owned()));
    }

    #[test]
    fn a_status_no_edge_supports_is_reported() {
        let mut p = crate::public_view::tests::stub_passport();
        p.life_status = Some(LifeStatus::Remanufactured);
        p.derived_from = vec![edge(SecondLifeOperation::Repurposing)];

        assert!(
            codes(&p).contains(&"lineage.life_status_unsupported".to_owned()),
            "a 'remanufactured' claim on a 'repurposing'-only edge must be reported"
        );
    }

    #[test]
    fn a_supported_status_is_not_reported() {
        let mut p = crate::public_view::tests::stub_passport();
        p.life_status = Some(LifeStatus::Repurposed);
        p.derived_from = vec![edge(SecondLifeOperation::Repurposing)];

        assert!(
            !codes(&p).contains(&"lineage.life_status_unsupported".to_owned()),
            "a status its own edge supports must not be reported"
        );
    }

    #[test]
    fn an_original_that_claims_a_predecessor_is_reported() {
        let mut p = crate::public_view::tests::stub_passport();
        p.life_status = Some(LifeStatus::Original);
        p.derived_from = vec![edge(SecondLifeOperation::Remanufacturing)];

        assert!(
            codes(&p).contains(&"lineage.life_status_unsupported".to_owned()),
            "an 'original' unit is not the output of an operation performed on something else"
        );
    }

    /// The check must not depend on the passport having product group data.
    ///
    /// `LintResult::compute` is handed only `product_group_data`, so the obvious
    /// wiring — append to whatever the pack produced — reports nothing at all
    /// for a passport that carries none. That is a fail-open: the envelope
    /// fields are there and contradict each other either way.
    #[test]
    fn the_envelope_check_runs_without_product_group_data() {
        let mut p = crate::public_view::tests::stub_passport();
        p.product_group_data = None;
        p.life_status = Some(LifeStatus::Remanufactured);
        p.derived_from = vec![edge(SecondLifeOperation::Repurposing)];

        assert!(
            codes(&p).contains(&"lineage.life_status_unsupported".to_owned()),
            "a passport with no product group data must still be checked"
        );
    }

    /// What a passport carries once the node has stated its responsible operator.
    fn stating() -> dpp_domain::ResponsibleOperatorSnapshot {
        use dpp_domain::{OperatorRole, ResponsibilityBasis, ResponsibleOperator};

        dpp_types::operator::OperatorResponsibility {
            role: OperatorRole::Manufacturer,
            basis: ResponsibilityBasis::MarketSurveillanceArt4,
        }
        .of(ResponsibleOperator {
            did: "did:web:acme.example".to_owned(),
            name: "Acme Cells GmbH".to_owned(),
            role: OperatorRole::Manufacturer,
            eu_operator_id: None,
            eu_operator_id_scheme: None,
            identifier: None,
            country: "DE".to_owned(),
            registered_trade_name: None,
            postal_address: None,
            electronic_address: None,
        })
    }

    /// A clean passport with nothing to say leaves any existing result alone
    /// rather than replacing it with an empty one.
    #[test]
    fn nothing_to_report_and_no_product_group_data_yields_no_result() {
        let mut p = crate::public_view::tests::stub_passport();
        p.product_group_data = None;
        p.life_status = None;
        p.derived_from = Vec::new();
        p.responsible_operator = Some(stating());

        assert!(compute_lint(&p, &Default::default()).is_none());
    }

    /// A passport with edges gets a result even with nothing to report, so that a
    /// finding an attachment or a handover has answered does not stay.
    #[test]
    fn a_passport_whose_edges_leave_nothing_to_report_still_gets_a_result() {
        let mut p = crate::public_view::tests::stub_passport();
        p.product_group_data = None;
        p.life_status = None;
        p.derived_from = vec![edge(SecondLifeOperation::Repurposing)];
        p.responsible_operator = Some(stating());

        let result = compute_lint(&p, &Default::default()).expect("a result, to replace the last");
        assert!(result.findings.is_empty());
    }

    /// A notice and never more: publish is where a missing statement is refused,
    /// for a product group whose obligation is live. This is what a draft says in
    /// the meantime, and it must hold for a passport with no product group data.
    #[test]
    fn a_passport_that_states_no_responsible_operator_is_noticed() {
        let mut p = crate::public_view::tests::stub_passport();
        p.product_group_data = None;
        p.responsible_operator = None;

        let result =
            compute_lint(&p, &Default::default()).expect("the notice is a result of its own");
        let finding = result
            .findings
            .iter()
            .find(|f| f.code == super::RESPONSIBLE_OPERATOR_UNSTATED)
            .expect("the notice is raised");
        assert_eq!(finding.field, "responsibleOperator");
        assert_eq!(finding.severity, LintSeverity::Notice);
    }

    #[test]
    fn a_passport_that_states_one_is_not_noticed() {
        let mut p = crate::public_view::tests::stub_passport();
        p.responsible_operator = Some(stating());

        assert!(!codes(&p).contains(&super::RESPONSIBLE_OPERATOR_UNSTATED.to_owned()));
    }

    /// The notice is true of a draft and false of the passport publish is about
    /// to sign, so publish takes it back. Only that one: the others are findings
    /// about the content, which stating an operator does not change.
    #[test]
    fn taking_the_notice_back_leaves_every_other_finding() {
        let mut p = crate::public_view::tests::stub_passport();
        p.product_group_data = None;
        p.life_status = Some(LifeStatus::Remanufactured);
        p.derived_from = vec![edge(SecondLifeOperation::Repurposing)];
        p.responsible_operator = None;
        p.lint_result = compute_lint(&p, &Default::default());
        let before = codes(&p);
        assert!(before.contains(&super::RESPONSIBLE_OPERATOR_UNSTATED.to_owned()));
        assert!(before.contains(&"lineage.life_status_unsupported".to_owned()));

        super::drop_unstated_notice(&mut p);

        let after: Vec<String> = p
            .lint_result
            .expect("the result stays")
            .findings
            .into_iter()
            .map(|f| f.code)
            .collect();
        assert_eq!(after, vec!["lineage.life_status_unsupported".to_owned()]);
    }
}

#[cfg(test)]
mod svhc_reaches_the_lint_result {
    //! That the SVHC lints arrive here at all, and that their caveat is not lost.
    //!
    //! ✅ COMPLIANCE-PIN: REACH (Reg. (EC) No 1907/2006) Art. 33, and Art. 33(1)'s
    //! 0.1% w/w threshold.
    //!
    //! 🚨 These fire from **core**, inside `LintResult::compute`, without this
    //! repo asking. That is the whole reason to pin them: a check nobody here
    //! called can stop arriving without anything here changing, and the way it
    //! would show is a passport that looks cleaner than it is.
    //!
    //! The compiled-in candidate list is partial — 32 substances against ECHA's
    //! full set — so `svhc.candidate_list_partial` fires on every passport
    //! carrying a declaration. **That is the finding that must not be swallowed.**
    //! Without it, `svhc.not_on_checked_list` reads as a clearance, and a
    //! substance that is on the real list but outside the compiled 32 is
    //! indistinguishable from one that is on no list at all.
    use super::compute_lint;

    /// A textile passport carrying `substances`, built from the wire shape.
    ///
    /// Deserialised rather than constructed field by field: `TextileData` has
    /// some thirty of them, and the three this test is about are the only ones
    /// it should have to name.
    fn textile_with(substances: serde_json::Value) -> dpp_domain::Passport {
        let mut p = crate::public_view::tests::stub_passport();
        let data = serde_json::json!({
            "productGroup": "textile",
            "productIdentifier": { "scheme": "gs1", "gtin": "09506000134352" },
            "fibreComposition": [{ "fibre": "cotton", "pct": 100.0 }],
            "careInstructions": "wash cold",
            "countryOfOrigin": "PT",
            "chemicalComplianceStandard": "oeko-tex-100",
            "svhcSubstances": substances,
        });
        p.product_group_data =
            Some(serde_json::from_value(data).expect("a well-formed textile payload"));
        p.product_group = dpp_domain::product_group::ProductGroup::Textile;
        p
    }

    fn codes(p: &dpp_domain::Passport) -> Vec<String> {
        compute_lint(p, &Default::default())
            .map(|r| r.findings.into_iter().map(|f| f.code).collect())
            .unwrap_or_default()
    }

    /// A declaration this node cannot fully check says so, in the result.
    #[test]
    fn a_declaration_carries_the_partial_list_caveat_into_the_lint_result() {
        // Not among the compiled 32. Whether it is on ECHA.s real list is exactly
        // what this node cannot answer, which is the point.
        let p = textile_with(serde_json::json!([{
            "casNumber": "1333-86-4",
            "substanceName": "Carbon black",
            "concentrationPct": 0.5,
        }]));

        let codes = codes(&p);
        assert!(
            codes.iter().any(|c| c == "svhc.candidate_list_partial"),
            "the caveat must reach the result, or `not_on_checked_list` reads as a \
             clearance: {codes:?}"
        );
        assert!(
            codes.iter().any(|c| c == "svhc.not_on_checked_list"),
            "and the per-substance question with it: {codes:?}"
        );
    }

    /// A passport with no declaration gets no SVHC findings.
    ///
    /// The caveat is about a declaration that was checked, so a product group
    /// carrying none must not be told its list was incomplete — that would put a
    /// warning on every passport in the estate and teach operators to ignore it.
    #[test]
    fn a_passport_declaring_no_substances_is_told_nothing_about_the_list() {
        let p = textile_with(serde_json::json!([]));
        assert!(
            !codes(&p).iter().any(|c| c.starts_with("svhc.")),
            "no declaration, nothing to say about it"
        );
    }
}
