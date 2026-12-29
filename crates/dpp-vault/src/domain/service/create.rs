//! `create` and `update` — draft-passport writes, plus their private helpers
//! `apply_patch` (validates and applies an update patch), `apply_compliance`
//! (sets the determination of the content the draft holds, from the registered
//! `ComplianceRegistry`), and `apply_lint` (refreshes the non-binding
//! plausibility findings).

use chrono::Utc;
use dpp_common::event;
use std::collections::HashSet;

use dpp_domain::{
    ComplianceResult,
    error::DppError,
    graph::{ComponentEdges, DEFAULT_DEPTH_CAP, EdgeRejection, check_edge},
    passport::{ComponentRef, Passport, PassportId},
    ports::compliance::ComplianceRegistry,
    product_group::{CarbonFootprint, ProductGroupData, RepairabilityScore},
    status::PassportStatus,
};
use dpp_types::{
    STANDALONE_OPERATOR_ID,
    audit::PassportAuditEntry,
    auth::AuthContext,
    operator::OperatorResponsibility,
    state_change::{PassportWrite, StateChange},
};
use serde_json::Value;
use uuid::Uuid;

use super::PassportService;
use super::catalog;
use super::responsible_operator::{Statement, cannot_be_stated};

impl PassportService {
    /// Create a new passport in `Draft` status.
    ///
    /// Assigns a fresh `PassportId`, normalises `schema_version` from the product group
    /// catalog, runs compliance enrichment, persists, appends an audit entry,
    /// and emits `dpp.passport.created` (non-blocking — failure is logged only).
    pub async fn create(
        &self,
        passport: Passport,
        auth: &AuthContext,
    ) -> Result<Passport, DppError> {
        self.create_stating(passport, auth, None).await
    }

    /// As [`create`](Self::create), for a request that states the role and legal
    /// basis of the economic operator responsible for this one passport.
    ///
    /// What is stated is kept or refused, and never dropped: a statement the node
    /// cannot make (no operator name or country configured, or no way to read its
    /// own DID) refuses the create, because a draft that silently lost what the
    /// caller said would publish saying something else. With nothing stated, the
    /// node's own statement is made when it can be, and left to publish when it
    /// cannot.
    #[tracing::instrument(
        skip(self, passport, responsibility),
        fields(passport_id = tracing::field::Empty)
    )]
    pub async fn create_stating(
        &self,
        mut passport: Passport,
        auth: &AuthContext,
        responsibility: Option<&OperatorResponsibility>,
    ) -> Result<Passport, DppError> {
        passport.id = PassportId::new();
        tracing::Span::current().record("passport_id", passport.id.to_string().as_str());
        passport.status = PassportStatus::Draft;
        passport.created_at = Utc::now();
        passport.updated_at = Utc::now();
        passport.schema_version = catalog()
            .current_schema_version(passport.product_group.catalog_key())
            .unwrap_or("1.0.0")
            .to_owned();

        // Stamp the economic-operator registry identifiers (ESPR Annex III
        // facility + Art. 13 operator identifier) when the caller didn't supply
        // them, so EU registry payloads are complete. Read live from the operator
        // config so identifiers managed via the API/CLI apply without a restart.
        //
        // The primary identifier is read **once** and used for the field below and
        // for the statement after it, so a passport cannot name two identifiers if
        // an admin changes the primary in between.
        let primary = match &self.registry_reader {
            Some(reader) => reader
                .primary_operator_identifier(STANDALONE_OPERATOR_ID)
                .await
                .unwrap_or(None),
            None => None,
        };
        if let Some(reader) = &self.registry_reader {
            if passport.facility.is_none() {
                passport.facility = reader
                    .default_facility(STANDALONE_OPERATOR_ID)
                    .await
                    .unwrap_or(None);
            }
            if passport.operator_identifier.is_none() {
                // The passport stamps the identifier's value; its scheme is an
                // operator fact resolved at publish, where the registration is
                // built.
                passport.operator_identifier =
                    primary.as_ref().map(|(_scheme, value)| value.clone());
            }
        }

        // ESPR Annex III point (k): who is answerable for the product, so a draft
        // shows what it will say. Publish makes the statement again, because a
        // draft takes the operator as it stands then.
        match self
            .responsible_operator_statement(None, responsibility, primary.as_ref())
            .await
        {
            Ok(Statement::Made(statement)) => passport.responsible_operator = Some(*statement),
            Ok(Statement::Missing(missing)) if responsibility.is_some() => {
                return Err(cannot_be_stated(&missing));
            }
            // Nothing was said and nothing can be made: publish decides what that
            // means for this passport.
            Ok(Statement::Missing(_)) => {}
            Err(e) if responsibility.is_some() => return Err(e),
            Err(e) => tracing::warn!(
                error = %e,
                "the responsible operator was not stated at create; publish will try again"
            ),
        }

        // Core's own account of what must be true of a passport, run against the
        // assembled record rather than restated over the request.
        //
        // `Passport::validate` and not `validate_passport`: core splits the two
        // deliberately and says which caller wants which — the aggregate's own
        // invariants need nothing but the record, while the schema half reaches
        // a versioned registry and a blocking HTTP client. `publish` wants both
        // and takes the combined one; `create` has already schema-checked the
        // product group data on the request, so running it again here would
        // double the cost of every create to re-derive an answer it has.
        //
        // `validate_create_request` re-types four of these invariants in
        // request terms. That copy stays — it rejects a round-trip earlier and
        // says `productName is required` rather than a JSON Pointer. What it
        // could not do is *be* the rule: it is written in this repo, so core
        // tightening an invariant changed nothing and nothing went red. The
        // fifth, `schemaVersion` as strict semver, existed in core alone and
        // ran nowhere — it is checked here now, immediately after the line
        // above derives that value from the catalog, which is where an
        // unparseable catalog version would otherwise pass into a record whose
        // schema validation is then silently skipped downstream.
        check_new_draft(&passport)?;

        self.guard_component_graph(passport.id, &passport.component_refs)
            .await?;

        apply_compliance(&mut passport, &*self.compliance)?;
        apply_lint(&mut passport);

        let entry = PassportAuditEntry::new(
            &passport.id.to_string(),
            "created",
            &auth.user_id,
            None,
            Some(&PassportStatus::Draft.to_string()),
        );
        let event = Self::event(
            event::subjects::PASSPORT_CREATED,
            serde_json::json!({
                "passportId": passport.id.to_string(),
                "status": "draft",
            }),
        );
        self.commit_passport_change(
            StateChange::new(entry).with_passport(PassportWrite::Insert(passport)),
            event,
        )
        .await
    }

    /// Partial-update a draft passport.
    ///
    /// Rejects updates to non-`Draft` passports. Validates the patch, recomputes
    /// the determination of the edited content, writes only the changed fields to
    /// the DB with that determination beside them (`PassportWrite::Patch`),
    /// appends an audit entry, and emits `dpp.passport.updated`.
    #[tracing::instrument(skip(self, patch), fields(passport_id = %id))]
    pub async fn update(
        &self,
        id: PassportId,
        patch: Value,
        auth: &AuthContext,
    ) -> Result<Passport, DppError> {
        let mut passport = self.find_by_id(id).await?;

        if !matches!(passport.status, PassportStatus::Draft) {
            return Err(DppError::InvalidTransition {
                current: passport.status.to_string(),
                required: PassportStatus::Draft.to_string(),
            });
        }

        // Validate the patch against a temporary copy, recording which fields
        // it actually applied, then build the delta from *those* — never from
        // the request body.
        let applied = apply_patch(&mut passport, &patch)?;
        let declared = passport.schema_version.clone();
        declare_a_version_that_fits(&mut passport);
        guard_personal_data(&passport)?;
        self.guard_component_graph(id, &passport.component_refs)
            .await?;
        // The determination of the content as edited, stored beside the delta
        // below. It is not in the delta: the field is protected against a
        // caller's patch, and the host writes it through the write's own slot.
        apply_compliance(&mut passport, &*self.compliance)?;
        apply_lint(&mut passport);

        // Not in the delta either: a caller may not set the version, and the host may.
        let schema_version =
            (passport.schema_version != declared).then(|| passport.schema_version.clone());

        let mut delta = delta_for(&passport, &applied);
        // Lint findings are cheap to recompute and always refreshed — see
        // PassportService::relint for the standalone re-check.
        if let Some(ref lint) = passport.lint_result {
            delta.insert("lintResult".into(), serde_json::json!(lint));
        }

        let entry = PassportAuditEntry::new(&id.to_string(), "updated", &auth.user_id, None, None);
        // Only a draft is updated, so the status the event reports is known
        // before the write; the guard above refused anything else.
        let event = Self::event(
            event::subjects::PASSPORT_UPDATED,
            serde_json::json!({
                "passportId": id.to_string(),
                "status": passport.status.to_string(),
            }),
        );
        self.commit_passport_change(
            StateChange::new(entry).with_passport(PassportWrite::Patch {
                id,
                delta: serde_json::Value::Object(delta),
                determination: passport.compliance_result,
                schema_version,
            }),
            event,
        )
        .await
    }

    /// Gather the local component subgraph reachable from `seeds`, bounded to a
    /// fixed number of repo fetches. Returns `None` if the reachable graph is too
    /// large to fully gather — the caller then fails closed rather than approve a
    /// structure it could not fully check.
    async fn local_component_edges(&self, seeds: &[PassportId]) -> Option<ComponentEdges> {
        const MAX_GRAPH_NODES: usize = 256;
        let mut edges = ComponentEdges::new();
        let mut seen = HashSet::new();
        let mut stack = seeds.to_vec();
        while let Some(id) = stack.pop() {
            if !seen.insert(id) {
                continue;
            }
            if seen.len() > MAX_GRAPH_NODES {
                return None;
            }
            // A ref that resolves to no local passport is another operator's —
            // its cycle safety is a verify-time concern, so treat it as a leaf.
            let Ok(Some(p)) = self.repo.find_by_id_any_status(id).await else {
                continue;
            };
            let children: Vec<PassportId> = p
                .component_refs
                .iter()
                .filter_map(|r| local_component_id(&r.reference.uri))
                .collect();
            for &c in &children {
                stack.push(c);
            }
            edges.insert(id, children);
        }
        Some(edges)
    }

    /// Refuse `component_refs` that would close a cycle in — or overflow the
    /// depth of — the *local* component graph rooted at `parent`. Cross-operator
    /// refs (no resolvable local id) are cycle-checked at verify time, not here.
    async fn guard_component_graph(
        &self,
        parent: PassportId,
        component_refs: &[ComponentRef],
    ) -> Result<(), DppError> {
        // A child named twice is walked once. Each walk covers the child's whole
        // subtree, so repeating a reference multiplies the work for nothing. The
        // set keeps the check linear: the size limit applies only further down, so
        // a scan of the list here would be quadratic in whatever a request sends.
        let mut seen = HashSet::new();
        let local_children: Vec<PassportId> = component_refs
            .iter()
            .filter_map(|r| local_component_id(&r.reference.uri))
            .filter(|id| seen.insert(*id))
            .collect();
        if local_children.is_empty() {
            return Ok(());
        }
        let edges = self
            .local_component_edges(&local_children)
            .await
            .ok_or_else(|| {
                DppError::Validation("componentRefs local graph too large to verify".into())
            })?;
        for &child in &local_children {
            check_edge(&edges, parent, child, DEFAULT_DEPTH_CAP).map_err(|e| match e {
                EdgeRejection::Cycle => DppError::Validation(
                    format!("componentRefs would create a cycle via passport {child}").into(),
                ),
                EdgeRejection::DepthExceeded => DppError::Validation(
                    format!("componentRefs exceed the maximum BOM depth of {DEFAULT_DEPTH_CAP}")
                        .into(),
                ),
            })?;
        }
        Ok(())
    }
}

/// Extract the local passport id a component ref points at, if its URI ends in a
/// UUID this node could hold. A ref to another operator simply won't resolve to
/// a local passport (the repo lookup returns `None`) and is treated as remote.
fn local_component_id(uri: &str) -> Option<PassportId> {
    let tail = uri.rsplit('/').next()?;
    let tail = tail.split(['?', '#']).next()?;
    Uuid::parse_str(tail).ok().map(PassportId)
}

/// Set `passport.compliance_result` to the determination of the content the
/// passport holds now: the one [`determine`] makes, or none.
///
/// Assigned whatever the outcome. A determination left in place when none can be
/// made is the verdict of content the passport no longer has, which is what a
/// draft edited after create used to be signed with.
///
/// It no longer writes `co2e_per_unit` or `repairability_score`. Those hold what
/// the operator declared, through create or `PUT`; the calculated figures stay in
/// the determination (`co2eScore`, `repairabilityIndex`). A calculated value
/// copied into the declared field has no methodology or provenance to tell it
/// from a declaration, and an AAS export reads both as the passport's own.
///
/// A determination is attached through core's `attach_compliance_result`, which
/// binds it to the `productGroupData` it was computed over, so a later edit
/// leaves it visibly stale and a first publish refuses it until reassessed.
pub(super) fn apply_compliance(
    passport: &mut Passport,
    registry: &dyn ComplianceRegistry,
) -> Result<(), DppError> {
    match determine(passport, registry) {
        Some(determination) => passport.attach_compliance_result(determination),
        None => {
            passport.compliance_result = None;
            Ok(())
        }
    }
}

/// The compliance determination of `passport`'s product group data, with its
/// assessment time stamped, or `None` when there is none to make: the passport
/// carries no product group data, nothing is registered to evaluate its group,
/// or the evaluator that is could not assess it.
pub(super) fn determine(
    passport: &Passport,
    registry: &dyn ComplianceRegistry,
) -> Option<ComplianceResult> {
    let product_group_data = passport.product_group_data.as_ref()?;
    let product_group = product_group_data.product_group();
    // The date the governing law attached to this product, read from its own
    // record. Never `Utc::now()`: a determination made against today's date is
    // wrong for every product not placed on the market today, and would change
    // its own answer as phase dates pass.
    let law_in_force_on = passport.placed_on_market_date;
    // A failure here is not fatal — a draft without a determination is still a
    // valid draft, and publish runs the evaluation again over what it signs,
    // behind a gate that refuses rather than shrugging. But it must not be
    // *silent*: this was `if let Ok(..)`, so a plugin that had stopped
    // understanding its own product group's data left `compliance_result` empty
    // with nothing said, and the first visible symptom was an absent field
    // nobody was looking at.
    let computed = registry.compute(
        product_group.catalog_key(),
        product_group_data,
        law_in_force_on,
    );
    match computed {
        Ok(result) => Some(stamp_assessed_at(result)),
        Err(e) => {
            if e.kind != dpp_domain::ComplianceErrorKind::UnknownProductGroup {
                tracing::warn!(
                    product_group = %product_group.catalog_key(),
                    error = %e,
                    "compliance determination could not be computed; the draft carries none"
                );
            }
            None
        }
    }
}

/// `result`, with the time it was assessed stamped if the registry left it out.
///
/// The full determination (status, metrics, findings, receipt) is persisted on
/// the passport so it is part of the signed payload and queryable.
pub(super) fn stamp_assessed_at(mut result: ComplianceResult) -> ComplianceResult {
    if result.assessed_at.is_none() {
        result.assessed_at = Some(Utc::now());
    }
    result
}

/// Backfill `lint_result` from the plausibility lint.
/// Unlike `apply_compliance`, always overwrites — the checks are cheap to
/// re-run and freshness (not preserving a caller-supplied value) is the
/// point. A no-op when there is nothing to report.
pub(super) fn apply_lint(passport: &mut Passport) {
    if let Some(result) = super::lint::compute_lint(passport) {
        passport.lint_result = Some(result);
    }
}

/// The only fields `PUT /dpp/{id}` may change, in the order they are applied.
///
/// This is an **allow-list**, and that is the point. The delta sent to
/// `patch_fields` used to be the caller's request body, with only the
/// repository's protected-field list standing between an arbitrary JSON key and
/// the stored document — so `facility`, `operatorIdentifier`, `commodityCode`
/// and `parentPassportRef` (modelled `Passport` fields, absent from that list)
/// were writable by any `write`-scope caller and rode into the signed publish
/// payload without ever meeting the validators that own them.
///
/// Naming what may change, rather than what may not, means a new `Passport`
/// field is immutable here by default. The old shape had the opposite default,
/// which is why four fields were writable without anyone deciding they should
/// be.
const PATCHABLE_FIELDS: [&str; 6] = [
    "productName",
    "co2ePerUnit",
    "repairabilityScore",
    "productGroupData",
    "componentRefs",
    "personalData",
];

/// Serialise exactly the `applied` fields out of the validated passport.
///
/// Reading from the passport rather than echoing the request body is what makes
/// the allow-list real: a value only reaches the database after `apply_patch`
/// has parsed it into its typed form and validated it, so an unparsed or
/// unvalidated value has no path here.
/// Iterating [`PATCHABLE_FIELDS`] and filtering by `applied` — rather than
/// iterating `applied` directly — makes the allow-list the thing that decides.
/// A name `apply_patch` returned but the list does not contain cannot produce a
/// delta entry, so the two would have to be wrong in the same way for a field to
/// slip through.
fn delta_for(passport: &Passport, applied: &[&'static str]) -> serde_json::Map<String, Value> {
    let mut delta = serde_json::Map::new();
    for field in PATCHABLE_FIELDS.iter().filter(|f| applied.contains(f)) {
        let value = match *field {
            "productName" => serde_json::json!(passport.product_name),
            "co2ePerUnit" => serde_json::json!(passport.co2e_per_unit),
            "repairabilityScore" => serde_json::json!(passport.repairability_score),
            "productGroupData" => serde_json::json!(passport.product_group_data),
            "componentRefs" => serde_json::json!(passport.component_refs),
            "personalData" => serde_json::json!(passport.personal_data),
            // Unreachable: `applied` only ever contains `PATCHABLE_FIELDS`
            // entries, and adding one there without a case here fails the
            // `every_patchable_field_serialises` test rather than silently
            // dropping the field.
            _ => continue,
        };
        delta.insert((*field).to_owned(), value);
    }
    delta
}

/// Apply the patch to `passport`, returning the fields it changed.
///
/// The returned list drives [`delta_for`]; a field the caller sent but this
/// function does not recognise is not applied and not returned, so it cannot
/// reach the database.
///
/// # Why unrecognised keys are ignored rather than refused
///
/// The integrator PUTs a full create-shaped body on its `update_draft` path
/// (`CreatePassportRequest`), which legitimately carries `product_group`,
/// `manufacturer`, `batchId` and `schemaVersion` — fields that are fixed at
/// create by design. Refusing the request would break a real caller for sending
/// a shape it has always sent. What must not happen is those fields *taking
/// effect*, and building the delta from the allow-list is what prevents that.
///
/// `carrierSerial` and `placedOnMarketDate` are the exceptions. They are fixed at
/// create as well, but the serial is what the label prints, and the date decides
/// which law governs the product. Ignoring a different value would answer `200`
/// to a caller whose label will not say what they sent, or whose product is
/// judged by another law than they believe, and the integrator would report the
/// row updated. A different value is refused. The value the passport already has
/// is accepted, so a body read back and sent again still applies.
pub(super) fn apply_patch(
    passport: &mut Passport,
    patch: &Value,
) -> Result<Vec<&'static str>, DppError> {
    let obj = match patch.as_object() {
        Some(o) => o,
        None => {
            return Err(DppError::Validation(
                "patch body must be a JSON object".into(),
            ));
        }
    };

    if let Some(v) = obj.get("carrierSerial") {
        let printed = passport.effective_carrier_serial();
        if v.as_str() != Some(printed.as_ref()) {
            return Err(DppError::Validation(dpp_domain::ValidationErrors {
                errors: vec![dpp_domain::FieldError {
                    field: "/carrierSerial".to_owned(),
                    message: format!(
                        "carrierSerial is fixed when the passport is created, and this one \
                         prints {printed:?}. A different serial needs a new passport."
                    ),
                }],
            }));
        }
    }

    if let Some(v) = obj.get("placedOnMarketDate") {
        let stated = passport.placed_on_market_date.map(|day| day.to_string());
        if v.as_str() != stated.as_deref() {
            return Err(DppError::Validation(dpp_domain::ValidationErrors {
                errors: vec![dpp_domain::FieldError {
                    field: "/placedOnMarketDate".to_owned(),
                    message: format!(
                        "placedOnMarketDate is fixed when the passport is created, because it \
                         decides which law governs the product, and this one states {}. Another \
                         date needs a new passport.",
                        stated.as_deref().unwrap_or("none")
                    ),
                }],
            }));
        }
    }

    let mut applied = Vec::new();
    if let Some(v) = obj.get("productName").and_then(|v| v.as_str()) {
        passport.product_name = v.to_owned();
        applied.push("productName");
    }
    if let Some(v) = obj.get("co2ePerUnit").and_then(|v| v.as_f64()) {
        passport.co2e_per_unit = Some(CarbonFootprint::from_kg(v));
        applied.push("co2ePerUnit");
    }
    if let Some(v) = obj.get("repairabilityScore").and_then(|v| v.as_f64()) {
        passport.repairability_score = Some(RepairabilityScore::from_scalar(v));
        applied.push("repairabilityScore");
    }
    if let Some(v) = obj.get("productGroupData") {
        let product_group_data: ProductGroupData = serde_json::from_value(v.clone())
            .map_err(|e| DppError::Validation(format!("invalid productGroupData: {e}").into()))?;
        dpp_domain::validate_product_group_data(&product_group_data)
            .map_err(DppError::Validation)?;

        if let ProductGroupData::Battery(battery) = &product_group_data
            && let Some(message) =
                dpp_types::battery_status_waste_problem(battery.battery_status.as_ref())
        {
            return Err(DppError::Validation(message.into()));
        }

        // 🚨 **The second door to a mislabelled passport, and it is open wider
        // than the first.**
        //
        // `productGroupData` is patchable and `productGroup` is not, so without
        // this a `PUT` on a draft swaps in another product group's payload while
        // the protected label stays exactly as it was — reaching the same state
        // the create path refuses, by a route that never has to state a product
        // group at all.
        //
        // It matters because the label is what picks the disclosure table at
        // publish. A payload whose fields the label's table does not name falls
        // to `default_disclosure`, which is `Public` — so textile data under a
        // battery label publishes the REACH Art. 33 substance declarations that
        // textile's own table marks `restricted`, signed into
        // `publicJwsSignature`.
        //
        // Refusing rather than re-labelling: `product_group` is protected
        // precisely because it is not a caller's to change after creation, and
        // quietly moving it here would route around that on the one path that
        // does not name it.
        if product_group_data.product_group() != passport.product_group {
            return Err(DppError::Validation(
                format!(
                    "productGroupData is `{}` and this passport is `{}`. The product group is \
                     fixed at creation and selects the disclosure table the public view is \
                     filtered and signed under, so it cannot be changed by patching the payload \
                     underneath it.",
                    product_group_data.product_group().catalog_key(),
                    passport.product_group.catalog_key()
                )
                .into(),
            ));
        }

        passport.product_group_data = Some(product_group_data);
        applied.push("productGroupData");
    }
    if let Some(v) = obj.get("componentRefs") {
        let refs: Vec<ComponentRef> = serde_json::from_value(v.clone())
            .map_err(|e| DppError::Validation(format!("invalid componentRefs: {e}").into()))?;
        // Same shape check the create path applies: every ref is fetched
        // cross-operator at verify time, so an `http` or internal URI is a
        // target this node will refuse forever, and a malformed pin can never
        // match. Create validated these and update did not.
        for (i, r) in refs.iter().enumerate() {
            validate_component_ref(r, i).map_err(|e| DppError::Validation(e.into()))?;
        }
        passport.component_refs = refs;
        applied.push("componentRefs");
    }
    if let Some(v) = obj.get("personalData") {
        // The whole map is replaced, so `{}` withdraws every statement. Whether
        // the statements fit the data is not decided here: that is
        // [`guard_personal_data`]'s question, asked of the patched record as a
        // whole so a change to `productGroupData` and one to `personalData` are
        // judged together.
        passport.personal_data = serde_json::from_value(v.clone())
            .map_err(|e| DppError::Validation(format!("invalid personalData: {e}").into()))?;
        applied.push("personalData");
    }

    Ok(applied)
}

/// Make a passport that is not signed yet declare the current schema version, when its
/// product group data does not fit the one it declares.
///
/// An upgrade leads there in two ways. Data written under an old version is read in today's
/// form, and the passport keeps the version it was written under. And a draft of an old
/// version is completed with a field only a newer one has, which the publish gate may ask
/// for. Core refuses the first publish of either, and no route changes the version, so the
/// draft could never be published and the published passport never corrected.
///
/// A version the data fits is kept, because the version also decides who may read a field.
pub(super) fn declare_a_version_that_fits(passport: &mut Passport) {
    if passport.published_at.is_some() || passport.check_declared_schema().is_ok() {
        return;
    }
    if let Some(current) = catalog().current_schema_version(passport.product_group.catalog_key()) {
        current.clone_into(&mut passport.schema_version);
    }
}

/// Refuse a passport that stores a field able to hold personal data without
/// saying what is held, and any statement core finds wanting.
///
/// ESPR Art. 10(1)(e), Reg. (EU) 2025/2509 Art. 20(10) and Reg. (EU) 2026/405
/// Art. 22(h) forbid *storing* customer personal data in a passport without
/// consent, and a stored draft is storage. Asking only at publish would let a
/// draft carrying an accident report sit in the database until someone
/// published it, so this runs on every write that stores a passport: create,
/// each draft update, and the draft an amendment builds.
///
/// Core's [`dpp_domain::check_personal_data`] makes the decision and never
/// reads what a field says; this maps its findings to the `422` the other
/// field-level refusals use, one entry per field.
pub(crate) fn guard_personal_data(passport: &Passport) -> Result<(), DppError> {
    let errors = dpp_domain::check_personal_data(passport);
    if errors.is_empty() {
        Ok(())
    } else {
        Err(DppError::Validation(dpp_domain::ValidationErrors {
            errors,
        }))
    }
}

/// What create asks of the assembled draft that needs no store: core's own
/// invariants ([`Passport::validate`]), then [`guard_personal_data`].
///
/// One function for [`PassportService::create`] and the dry-run route, so the
/// preview cannot pass a draft that create refuses. The dry run used to run the
/// personal-data half alone, and it passed a battery whose two
/// placing-on-market dates disagree, which only `Passport::validate` compares.
pub(crate) fn check_new_draft(passport: &Passport) -> Result<(), DppError> {
    passport.validate()?;
    guard_personal_data(passport)
}

/// `https` + the SSRF shape guard on the URI, and a lowercase-hex SHA-256 pin —
/// the create path's `validate_passport_ref`, applied on update too.
pub(crate) fn validate_component_ref(c: &ComponentRef, index: usize) -> Result<(), String> {
    // A quantity is a number that ends up in the signed publish payload, and
    // `serde_json` refuses to serialise a non-finite one — so an unchecked NaN
    // or infinity arrives here quietly and fails much later, at publish, with an
    // error that names serialisation rather than the field that caused it. A
    // negative amount of a constituent is not a thing an assembly can contain.
    if let Some(q) = &c.quantity
        && (!q.value.is_finite() || q.value < 0.0)
    {
        return Err(format!(
            "componentRefs[{index}].quantity.value must be a finite, non-negative number"
        ));
    }
    let r = &c.reference;
    dpp_common::url_guard::validate_public_https_url(&r.uri)
        .map_err(|e| format!("componentRefs[{index}].uri: {e}"))?;
    let pin = &r.public_jws_hash;
    if pin.len() != 64
        || !pin
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(format!(
            "componentRefs[{index}].publicJwsHash must be a lowercase hex SHA-256 digest"
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::{
        io::{self, Write},
        sync::{Arc, Mutex},
    };

    use super::{
        apply_compliance, apply_lint, apply_patch, check_new_draft, determine,
        validate_component_ref,
    };
    use async_trait::async_trait;
    use chrono::Utc;
    use dpp_domain::{
        OperatorRole, ResponsibilityBasis,
        compliance::{ComplianceError, ComplianceErrorKind, ComplianceResult},
        error::DppError,
        passport::{ComponentRef, ManufacturerInfo, Passport, PassportId},
        ports::compliance::ComplianceRegistry,
        product_group::{ProductGroup, ProductGroupData},
        status::PassportStatus,
    };
    use dpp_types::operator::{OperatorConfig, OperatorConfigRepository, UpdateOperatorConfig};
    use tracing_subscriber::fmt::MakeWriter;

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

    struct NoopRegistry;

    impl ComplianceRegistry for NoopRegistry {
        fn compute(
            &self,
            _: &str,
            _: &ProductGroupData,
            _: Option<chrono::NaiveDate>,
        ) -> Result<ComplianceResult, ComplianceError> {
            Err(ComplianceError {
                kind: ComplianceErrorKind::UnknownProductGroup,
                message: "noop".into(),
            })
        }
    }

    struct BrokenRegistry;

    impl ComplianceRegistry for BrokenRegistry {
        fn compute(
            &self,
            _: &str,
            _: &ProductGroupData,
            _: Option<chrono::NaiveDate>,
        ) -> Result<ComplianceResult, ComplianceError> {
            Err(ComplianceError {
                kind: ComplianceErrorKind::Internal,
                message: "plugin unavailable".into(),
            })
        }
    }

    #[derive(Clone, Default)]
    struct Captured(Arc<Mutex<Vec<u8>>>);

    impl Write for Captured {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    impl<'a> MakeWriter<'a> for Captured {
        type Writer = Captured;

        fn make_writer(&'a self) -> Self::Writer {
            self.clone()
        }
    }

    fn capture_warning(
        f: impl FnOnce() -> Option<ComplianceResult>,
    ) -> (Option<ComplianceResult>, String) {
        let captured = Captured::default();
        let subscriber = tracing_subscriber::fmt()
            .without_time()
            .with_ansi(false)
            .with_writer(captured.clone())
            .finish();
        let result = tracing::subscriber::with_default(subscriber, f);
        let output = String::from_utf8(captured.0.lock().unwrap().clone()).unwrap();
        (result, output)
    }

    // ── apply_patch ──────────────────────────────────────────────────────────

    #[test]
    fn patch_non_object_returns_validation_error() {
        let mut p = stub();
        let err = apply_patch(&mut p, &serde_json::json!("not-an-object")).unwrap_err();
        assert!(matches!(err, DppError::Validation(_)));
    }

    /// A different `carrierSerial` is refused, not ignored. It is what the label
    /// prints, so ignoring it would report a change that never happened. The
    /// serial the passport already prints passes, whether it was attributed or
    /// derived from the id, so a body read back and sent again still applies.
    #[test]
    fn a_different_carrier_serial_is_refused_and_the_printed_one_passes() {
        let mut p = stub();
        let derived = p.effective_carrier_serial().into_owned();
        let applied = apply_patch(
            &mut p,
            &serde_json::json!({ "productName": "Renamed", "carrierSerial": derived }),
        )
        .expect("the serial it already prints is not a change");
        assert_eq!(applied, vec!["productName"]);

        p.carrier_serial = Some("SN-1".into());
        apply_patch(&mut p, &serde_json::json!({ "carrierSerial": "SN-1" }))
            .expect("an attributed serial sent back unchanged passes");

        for different in [serde_json::json!("SN-2"), serde_json::Value::Null] {
            let err = apply_patch(&mut p, &serde_json::json!({ "carrierSerial": different }))
                .expect_err("a different serial must be refused");
            let DppError::Validation(v) = err else {
                panic!("expected a validation error, got {err:?}");
            };
            assert_eq!(v.errors[0].field, "/carrierSerial");
        }
        assert_eq!(p.carrier_serial.as_deref(), Some("SN-1"));
    }

    /// A different `placedOnMarketDate` is refused, not ignored: it decides which law
    /// governs the product. The day the passport states passes.
    #[test]
    fn a_different_placing_date_is_refused_and_the_stated_one_passes() {
        let mut p = stub();
        let day = chrono::NaiveDate::from_ymd_opt(2031, 8, 18).unwrap();
        for (stated, sent, refused) in [
            (Some(day), serde_json::json!("2031-08-18"), false),
            (Some(day), serde_json::json!("2031-08-17"), true),
            (Some(day), serde_json::Value::Null, true),
            (None, serde_json::json!("2031-08-18"), true),
            (None, serde_json::Value::Null, false),
        ] {
            p.placed_on_market_date = stated;
            let answer = apply_patch(&mut p, &serde_json::json!({ "placedOnMarketDate": sent }));
            match answer {
                Ok(applied) => assert!(!refused && applied.is_empty(), "{stated:?} {sent}"),
                Err(DppError::Validation(v)) => {
                    assert!(refused, "{stated:?} {sent}");
                    assert_eq!(v.errors[0].field, "/placedOnMarketDate");
                }
                Err(other) => panic!("{other:?}"),
            }
            assert_eq!(p.placed_on_market_date, stated);
        }
    }

    // ── the allow-list ───────────────────────────────────────────────────────

    /// Nothing this route advertises as patchable may be refused by the
    /// repository.
    ///
    /// The two lists are written in different crates for different reasons —
    /// `PATCHABLE_FIELDS` names what `PUT` may change, the repository guard
    /// names what a delta may carry — and they met only at runtime, in an error
    /// a caller saw. `componentRefs` sits on both, which is why this is asserted
    /// against the **effective** guard rather than core's raw
    /// `PROTECTED_PATCH_FIELDS`: this build deliberately diverges from that list
    /// for exactly that key, and comparing against it would fail on the
    /// divergence instead of on a real contradiction.
    #[test]
    fn every_patchable_field_is_one_the_repository_accepts() {
        let refused: Vec<&str> = super::PATCHABLE_FIELDS
            .into_iter()
            .filter(|k| dpp_dal::protected_fields::is_protected_patch_field(k))
            .collect();
        assert!(
            refused.is_empty(),
            "PUT advertises {refused:?} as patchable and the repository refuses them, so the \
             request is accepted, validated, serialised into the delta and then rejected"
        );
    }

    /// The finding this change exists for. `facility`, `operatorIdentifier`,
    /// `commodityCode` and the lineage edge — `derivedFrom` now, and
    /// `parentPassportRef` when this was written — are modelled `Passport`
    /// fields that the repository's protected list did not cover, so a
    /// `write`-scope caller could set them through `PUT`, bypassing the
    /// **admin**-only routes and the GLN / LEI / tariff validators that own
    /// them, and they rode into the signed publish payload from there.
    /// `facility` in particular is a `Public`-tier field, so it reached the
    /// anonymous public view.
    ///
    /// The lineage key is named here as a *modelled* field, which is what makes
    /// it worth asserting: an unknown key is refused by the allow-list for a
    /// weaker reason and would leave the real case untested.
    #[test]
    fn registry_identity_fields_never_reach_the_delta() {
        let mut p = stub();
        let patch = serde_json::json!({
            "productName": "Legit",
            "facility": { "scheme": "gln", "value": "NOT-A-GLN", "name": "Anywhere" },
            "operatorIdentifier": "not-an-eori",
            "commodityCode": "not-a-tariff-code",
            "derivedFrom": [{
                "reference": { "uri": "http://10.0.0.1/x", "publicJwsHash": "z" },
                "operation": "repurposing"
            }],
        });
        let applied = apply_patch(&mut p, &patch).expect("the recognised field applies");
        let delta = super::delta_for(&p, &applied);

        assert_eq!(delta.get("productName"), Some(&serde_json::json!("Legit")));
        for smuggled in [
            "facility",
            "operatorIdentifier",
            "commodityCode",
            "derivedFrom",
        ] {
            assert!(
                !delta.contains_key(smuggled),
                "{smuggled} reached the database delta"
            );
        }
    }

    /// The delta is built from the *validated passport*, not echoed from the
    /// request — so a value only lands after `apply_patch` has parsed it into
    /// its typed form. Asserted via a float that round-trips through
    /// `CarbonFootprint` rather than being copied verbatim.
    #[test]
    fn the_delta_is_read_back_from_the_passport_not_the_request() {
        let mut p = stub();
        let applied = apply_patch(&mut p, &serde_json::json!({ "co2ePerUnit": 42.5 })).unwrap();
        let delta = super::delta_for(&p, &applied);
        assert_eq!(
            delta.get("co2ePerUnit"),
            Some(&serde_json::json!(p.co2e_per_unit)),
            "the delta must carry the typed value, not the raw request number"
        );
    }

    /// Every `PATCHABLE_FIELDS` entry must have a `delta_for` arm. Without this,
    /// adding a field to the allow-list and forgetting the match arm would drop
    /// it silently — an update that returns 200 and changes nothing.
    #[test]
    fn every_patchable_field_serialises() {
        let p = stub();
        for field in super::PATCHABLE_FIELDS {
            let delta = super::delta_for(&p, &[field]);
            assert!(
                delta.contains_key(field),
                "{field} is in PATCHABLE_FIELDS but delta_for has no arm for it"
            );
        }
    }

    /// A create-shaped body is what the integrator actually PUTs on its
    /// `update_draft` path, and `CreatePassportRequest` serialises `product_group` and
    /// `schemaVersion` as explicit `null` (neither carries
    /// `skip_serializing_if`). Both are in the repository's protected list, and
    /// `contains_key` is true for a null value — so the old
    /// echo-the-request-body delta made that request fail with
    /// "cannot modify protected field(s): schemaVersion, product group" on **every**
    /// call. Building from the allow-list drops them before the repository sees
    /// them.
    #[test]
    fn a_create_shaped_body_no_longer_smuggles_null_protected_keys() {
        let mut p = stub();
        let patch = serde_json::json!({
            "productName": "Imported",
            "productGroup": serde_json::Value::Null,
            "schemaVersion": serde_json::Value::Null,
            "manufacturer": { "name": "ACME", "address": "1 Street" },
            "batchId": serde_json::Value::Null,
        });
        let applied = apply_patch(&mut p, &patch).unwrap();
        let delta = super::delta_for(&p, &applied);
        for protected in ["productGroup", "schemaVersion", "manufacturer", "batchId"] {
            assert!(!delta.contains_key(protected), "{protected} leaked");
        }
        assert_eq!(delta.len(), 1, "only productName should be written");
    }

    /// Create shape-checks every `componentRefs` URI against the SSRF guard and
    /// the pin format; update did not, so a ref pointing at an internal host or
    /// carrying a malformed pin could be stored and then signed at publish.
    #[test]
    fn component_refs_are_shape_checked_on_update_as_they_are_on_create() {
        let good = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
        let mut p = stub();
        assert!(
            apply_patch(
                &mut p,
                &serde_json::json!({ "componentRefs": [
                    { "uri": "https://id.example/dpp/a", "publicJwsHash": good }
                ]}),
            )
            .is_ok(),
            "a public https ref with a valid pin is accepted"
        );

        for bad in [
            serde_json::json!([{ "uri": "http://id.example/dpp/a", "publicJwsHash": good }]),
            serde_json::json!([{ "uri": "https://127.0.0.1/dpp/a", "publicJwsHash": good }]),
            serde_json::json!([{ "uri": "https://id.example/dpp/a", "publicJwsHash": "short" }]),
            serde_json::json!([{ "uri": "https://id.example/dpp/a", "publicJwsHash": good.to_uppercase() }]),
        ] {
            let mut p = stub();
            assert!(
                apply_patch(&mut p, &serde_json::json!({ "componentRefs": bad })).is_err(),
                "{bad} must be refused"
            );
        }
    }

    /// A quantity is a number that ends up in the signed publish payload, and
    /// `serde_json` refuses to serialise a non-finite one — so an unchecked NaN
    /// or infinity arrives quietly and fails much later at publish, with an
    /// error naming serialisation rather than the field that caused it. A
    /// negative amount of a constituent is not a thing an assembly can contain.
    #[test]
    fn a_component_quantity_must_be_finite_and_non_negative() {
        let good = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
        let qualified = |value: f64| {
            serde_json::json!([{
                "reference": { "uri": "https://id.example/dpp/a", "publicJwsHash": good },
                "quantity": { "value": value, "unit": "kg" }
            }])
        };

        let mut p = stub();
        assert!(
            apply_patch(
                &mut p,
                &serde_json::json!({ "componentRefs": qualified(2.0) })
            )
            .is_ok(),
            "a positive quantity on the qualified shape is accepted"
        );

        let mut p = stub();
        assert!(
            apply_patch(
                &mut p,
                &serde_json::json!({ "componentRefs": qualified(0.0) })
            )
            .is_ok(),
            "zero is finite and non-negative"
        );

        let mut p = stub();
        assert!(
            apply_patch(
                &mut p,
                &serde_json::json!({ "componentRefs": qualified(-1.0) })
            )
            .is_err(),
            "a negative quantity must be refused"
        );

        // NaN and infinity cannot be written as JSON, so they never arrive
        // through `apply_patch` and the rule is checked where it lives instead.
        let reference = dpp_domain::passport::PassportRef {
            uri: "https://id.example/dpp/a".to_owned(),
            public_jws_hash: good.to_owned(),
        };
        for value in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
            let c = ComponentRef {
                reference: reference.clone(),
                quantity: Some(dpp_domain::passport::Quantity {
                    value,
                    unit: Some("kg".to_owned()),
                }),
                role: None,
            };
            assert!(
                validate_component_ref(&c, 0).is_err(),
                "{value} must be refused"
            );
        }
    }

    #[test]
    fn patch_updates_product_name() {
        let mut p = stub();
        apply_patch(&mut p, &serde_json::json!({"productName": "Updated"})).unwrap();
        assert_eq!(p.product_name, "Updated");
    }

    #[test]
    fn patch_updates_co2e_per_unit() {
        let mut p = stub();
        apply_patch(&mut p, &serde_json::json!({"co2ePerUnit": 42.5})).unwrap();
        assert_eq!(p.co2e_per_unit.as_ref().map(|cf| cf.value_kg), Some(42.5));
    }

    #[test]
    fn patch_updates_repairability_score() {
        let mut p = stub();
        apply_patch(&mut p, &serde_json::json!({"repairabilityScore": 7.5})).unwrap();
        assert_eq!(
            p.repairability_score.as_ref().map(|rs| rs.overall),
            Some(7.5)
        );
    }

    #[test]
    fn patch_invalid_product_group_data_returns_validation_error() {
        let mut p = stub();
        let err = apply_patch(
            &mut p,
            &serde_json::json!({"productGroupData": {"type": "unknown", "garbage": true}}),
        )
        .unwrap_err();
        assert!(matches!(err, DppError::Validation(_)));
    }

    /// 🚨 A patch cannot move a passport to another product group's payload.
    ///
    /// `productGroupData` is in `PATCHABLE_FIELDS` and `productGroup` is not, so
    /// without this a `PUT` on a draft swaps in another group's payload while the
    /// protected label stays exactly as it was — the same mislabelled state the
    /// create path refuses, reached by a route that never names a product group.
    ///
    /// It matters because the **label** picks the disclosure table at publish. A
    /// payload field the label's table does not name falls to
    /// `default_disclosure`, which is `Public` — so textile data under a battery
    /// label publishes the REACH Art. 33 substance declarations textile's own
    /// table marks `restricted`, signed into `publicJwsSignature`.
    #[test]
    fn a_patch_may_not_change_the_product_group_under_the_label() {
        let mut p = stub();
        assert_eq!(
            p.product_group,
            ProductGroup::Battery,
            "the stub is battery"
        );

        let err = apply_patch(
            &mut p,
            &serde_json::json!({"productGroupData": {
                "productGroup": "textile",
                "productIdentifier": { "scheme": "gs1", "gtin": "09506000134352" },
                "fibreComposition": [{ "fibre": "cotton", "pct": 100.0 }],
                "careInstructions": "wash cold",
                "countryOfOrigin": "PT",
                "chemicalComplianceStandard": "oeko-tex-100",
            }}),
        )
        .unwrap_err();

        assert!(matches!(err, DppError::Validation(_)), "{err:?}");
        assert_eq!(
            p.product_group,
            ProductGroup::Battery,
            "and the label is untouched — the refusal must not half-apply"
        );
    }

    #[test]
    fn patch_empty_object_is_noop() {
        let mut p = stub();
        p.product_name = "Before".into();
        apply_patch(&mut p, &serde_json::json!({})).unwrap();
        assert_eq!(p.product_name, "Before");
    }

    // ── apply_compliance ─────────────────────────────────────────────────────

    #[test]
    fn no_product_group_data_is_noop() {
        let mut p = stub(); // product_group_data is None → early return
        apply_compliance(&mut p, &NoopRegistry).expect("the content hashes");
        assert!(p.co2e_per_unit.is_none());
        assert!(p.repairability_score.is_none());
    }

    #[test]
    fn determine_warns_for_a_broken_evaluator_but_not_an_unregistered_one() {
        let passport = crate::domain::service::test_support::battery_draft();
        let (broken_result, broken_log) = capture_warning(|| determine(&passport, &BrokenRegistry));
        assert!(broken_result.is_none());
        assert!(
            broken_log.contains("compliance determination could not be computed"),
            "{broken_log}"
        );

        let (unknown_result, unknown_log) = capture_warning(|| determine(&passport, &NoopRegistry));
        assert!(unknown_result.is_none());
        assert!(!unknown_log.contains("compliance determination could not be computed"));
    }

    fn responsibility() -> dpp_types::operator::OperatorResponsibility {
        dpp_types::operator::OperatorResponsibility {
            role: OperatorRole::Manufacturer,
            basis: ResponsibilityBasis::MarketSurveillanceArt4,
        }
    }

    struct FailingOperatorConfigReader;

    #[async_trait]
    impl OperatorConfigRepository for FailingOperatorConfigReader {
        async fn get(&self, _: &str) -> Result<Option<OperatorConfig>, DppError> {
            Err(DppError::Validation(
                "operator config read failed".to_owned().into(),
            ))
        }

        async fn upsert(&self, config: OperatorConfig) -> Result<OperatorConfig, DppError> {
            Ok(config)
        }

        async fn update(
            &self,
            _: &str,
            _: &UpdateOperatorConfig,
        ) -> Result<OperatorConfig, DppError> {
            unreachable!("create does not write operator configuration")
        }
    }

    #[tokio::test]
    async fn create_propagates_operator_config_read_failure_for_explicit_responsibility() {
        let mut harness = crate::domain::service::test_support::service();
        harness.service.registry_reader = Some(Arc::new(FailingOperatorConfigReader));

        let error = harness
            .service
            .create_stating(
                stub(),
                &crate::domain::service::test_support::auth(),
                Some(&responsibility()),
            )
            .await
            .expect_err("an explicit responsibility must not be silently dropped");

        assert!(matches!(&error, DppError::Validation(_)), "{error}");
        assert!(error.to_string().contains("operator config read failed"));
    }

    #[tokio::test]
    async fn create_keeps_draft_when_operator_config_read_fails_without_responsibility() {
        let mut harness = crate::domain::service::test_support::service();
        harness.service.registry_reader = Some(Arc::new(FailingOperatorConfigReader));

        let created = harness
            .service
            .create_stating(stub(), &crate::domain::service::test_support::auth(), None)
            .await
            .expect("an unstated responsibility is left for publish to assess");

        assert_eq!(created.status, PassportStatus::Draft);
        assert!(created.responsible_operator.is_none());
    }

    #[tokio::test]
    async fn create_refuses_an_explicit_responsibility_it_cannot_state() {
        let harness = crate::domain::service::test_support::service();

        let error = harness
            .service
            .create_stating(
                stub(),
                &crate::domain::service::test_support::auth(),
                Some(&responsibility()),
            )
            .await
            .expect_err("an explicit legal statement cannot be dropped");

        assert!(matches!(error, DppError::Validation(_)));
    }

    #[tokio::test]
    async fn create_without_a_responsibility_keeps_the_draft_and_lint_notice() {
        let harness = crate::domain::service::test_support::service();

        let created = harness
            .service
            .create_stating(stub(), &crate::domain::service::test_support::auth(), None)
            .await
            .expect("an unstated responsibility is left for publish to assess");

        assert_eq!(created.status, PassportStatus::Draft);
        assert!(created.responsible_operator.is_none());
        assert!(
            created.lint_result.unwrap().findings.iter().any(|finding| {
                finding.code == super::super::lint::RESPONSIBLE_OPERATOR_UNSTATED
            })
        );
    }

    fn component_ref(id: PassportId) -> ComponentRef {
        serde_json::from_value(serde_json::json!({
            "reference": {
                "uri": format!("https://id.example/dpp/{id}"),
                "publicJwsHash": "a".repeat(64),
            },
            "quantity": null,
        }))
        .expect("a local component reference is well-formed")
    }

    #[tokio::test]
    async fn local_component_edges_refuse_more_than_256_distinct_seeds() {
        let harness = crate::domain::service::test_support::service();
        let at_limit: Vec<_> = (0..256).map(|_| PassportId::new()).collect();
        let over_limit: Vec<_> = (0..257).map(|_| PassportId::new()).collect();

        assert!(
            harness
                .service
                .local_component_edges(&at_limit)
                .await
                .is_some()
        );
        assert!(
            harness
                .service
                .local_component_edges(&over_limit)
                .await
                .is_none()
        );
    }

    #[tokio::test]
    async fn a_local_component_edge_that_closes_a_cycle_is_refused() {
        let harness = crate::domain::service::test_support::service();
        let parent = PassportId::new();
        let child = PassportId::new();
        let mut stored_child = crate::domain::service::test_support::draft();
        stored_child.id = child;
        stored_child.component_refs = vec![component_ref(parent)];
        harness.store(stored_child).await;

        assert!(matches!(
            harness
                .service
                .guard_component_graph(parent, &[component_ref(child)])
                .await,
            Err(DppError::Validation(_))
        ));
    }

    #[test]
    fn a_draft_with_an_unparseable_schema_version_is_refused() {
        let mut p = stub();
        p.schema_version = "not-a-version".into();

        assert!(check_new_draft(&p).is_err());
    }

    #[test]
    fn lint_enrichment_records_an_unstated_operator_notice() {
        let mut p = stub();

        apply_lint(&mut p);

        let findings = &p
            .lint_result
            .expect("the envelope has a lint finding")
            .findings;
        assert!(findings.iter().any(|finding| {
            finding.code == super::super::lint::RESPONSIBLE_OPERATOR_UNSTATED
                && finding.severity == dpp_domain::LintSeverity::Notice
        }));
    }

    #[test]
    fn local_component_id_parses_only_a_trailing_uuid() {
        use super::local_component_id;
        let u = uuid::Uuid::now_v7();
        assert_eq!(
            local_component_id(&format!("https://id.odal-node.io/dpp/{u}")).map(|p| p.0),
            Some(u)
        );
        // Query/fragment are stripped before parsing.
        assert_eq!(
            local_component_id(&format!("https://id.odal-node.io/dpp/{u}?v=1")).map(|p| p.0),
            Some(u)
        );
        // A non-UUID tail (another operator's opaque URL) resolves to no local id.
        assert!(local_component_id("https://id.other.example/dpp/opaque-slug").is_none());
        assert!(local_component_id("").is_none());
    }

    // ── personal data ────────────────────────────────────────────────────────

    /// The field a battery schema marks as able to hold personal data.
    const MARKED: &str = "usageHistory.negativeEvents";

    /// An electric-vehicle battery whose accident log holds an entry: the shipped
    /// demo passport, with the one marked field filled in.
    fn battery_with_an_accident_logged() -> Passport {
        let raw = include_str!("../../../../../ops/demo/passports/04-battery-ev-nmc.json");
        let mut body: serde_json::Value = serde_json::from_str(raw).expect("demo passport is JSON");
        body["productGroupData"]["usageHistory"]["negativeEvents"] =
            serde_json::json!(["collision; pack housing deformed"]);
        let mut p = stub();
        p.product_group_data = Some(
            serde_json::from_value(body["productGroupData"].clone())
                .expect("demo battery data deserialises"),
        );
        p
    }

    fn refusal_fields(error: DppError) -> Vec<String> {
        match error {
            DppError::Validation(v) => v.errors.into_iter().map(|e| e.field).collect(),
            other => panic!("expected a field-level refusal, got {other:?}"),
        }
    }

    /// 🚨 The prohibition is on *storing* customer personal data, and a draft is
    /// stored. A marked field with a value and no statement is refused on the
    /// write itself, with a `422` that names the field — not left until publish.
    #[test]
    fn a_marked_field_with_a_value_and_no_statement_is_refused() {
        let p = battery_with_an_accident_logged();
        assert!(p.personal_data.is_empty());

        let fields = refusal_fields(super::guard_personal_data(&p).expect_err("no statement"));
        assert_eq!(fields, ["/productGroupData/usageHistory/negativeEvents"]);
    }

    #[test]
    fn a_statement_that_nothing_is_held_lets_the_write_through() {
        let mut p = battery_with_an_accident_logged();
        apply_patch(
            &mut p,
            &serde_json::json!({ "personalData": { MARKED: { "held": "nothing" } } }),
        )
        .expect("a statement is patchable");

        assert!(super::guard_personal_data(&p).is_ok());
    }

    #[test]
    fn a_statement_about_a_field_that_is_not_marked_is_refused() {
        let mut p = stub();
        apply_patch(
            &mut p,
            &serde_json::json!({ "personalData": { "productName": { "held": "nothing" } } }),
        )
        .expect("a statement is patchable");

        let fields = refusal_fields(super::guard_personal_data(&p).expect_err("not marked"));
        assert_eq!(fields, ["/personalData/productName"]);
    }

    /// The patch is judged as a whole: changing `productGroupData` to hold
    /// something while `personalData` says nothing about it is one write, and
    /// the record it would store is refused.
    #[test]
    fn a_patch_that_adds_marked_content_is_judged_with_the_statements_it_leaves() {
        let filled = battery_with_an_accident_logged();
        let mut p = stub();
        p.product_group_data = filled.product_group_data.clone();
        apply_patch(
            &mut p,
            &serde_json::json!({ "personalData": { MARKED: { "held": "nothing" } } }),
        )
        .expect("a statement is patchable");
        assert!(super::guard_personal_data(&p).is_ok());

        // Withdrawing the statements leaves the content bare again.
        let applied = apply_patch(&mut p, &serde_json::json!({ "personalData": {} }))
            .expect("an empty map is patchable");
        assert_eq!(applied, ["personalData"]);
        assert!(super::guard_personal_data(&p).is_err());
    }

    #[test]
    fn a_malformed_statement_is_a_validation_error_not_a_panic() {
        let mut p = stub();
        for bad in [
            serde_json::json!({ MARKED: { "held": "somewhere" } }),
            serde_json::json!({ MARKED: "nothing" }),
            serde_json::json!(["not", "a", "map"]),
        ] {
            let result = apply_patch(&mut p, &serde_json::json!({ "personalData": bad }));
            assert!(
                matches!(result, Err(DppError::Validation(_))),
                "{bad} must be refused"
            );
        }
        assert!(
            p.personal_data.is_empty(),
            "a refused patch applies nothing"
        );
    }
}
