//! Read-side passport actions the CLI had no verb for: the plausibility lint,
//! the component-tree walk, the end-of-life declaration, and the lookup by
//! business identity rather than by ID.

use anyhow::{Context as _, Result};
use dpp_domain::{FieldError, LintResult};
use dpp_types::passport_scope::ScopeStatus;
use serde_json::{Value, json};

use super::super::types::{
    ComponentSignature, LintReport, PassportScopeReport, PassportSummary, PublishReadiness,
    TreeReport,
};
use crate::{
    config::Config,
    http::{OdalClient, describe_error},
};

/// Re-run the plausibility lint pack and store the refreshed findings.
///
/// Findings are advisory: they are arithmetic and physical-plausibility checks,
/// not binding compliance rules, and they gate no transition. The command says
/// so, because a list of red lines that blocks nothing is otherwise read as a
/// list of red lines that does.
pub async fn action_lint(id: &str, client: &OdalClient, cfg: &Config) -> Result<LintReport> {
    let url = format!("{}/api/v1/dpp/{id}/lint", cfg.vault_url);
    let (status, body) = client.post_json(&url, &json!({})).await?;
    if !status.is_success() {
        anyhow::bail!("lint failed: {}", describe_error(status, &body));
    }
    // The route returns the whole refreshed passport, not a lint document.
    let passport: Value = serde_json::from_str(&body).unwrap_or(Value::Null);

    Ok(LintReport {
        result: lint_result_of(&passport)?,
        publish_readiness: parse_publish_readiness(&passport),
    })
}

/// The findings a lint response persisted, which live under `lintResult` in
/// core's own shape, so core's type reads them.
///
/// One it cannot read is an error and not an empty list: a node whose findings do
/// not parse has told us nothing, and "No findings" would say it had.
fn lint_result_of(passport: &Value) -> Result<Option<LintResult>> {
    match passport.get("lintResult") {
        None | Some(Value::Null) => Ok(None),
        Some(v) => serde_json::from_value(v.clone())
            .map(Some)
            .context("the node's lintResult is not the shape dpp-core states"),
    }
}

/// Read `publishReadiness` off a lint response.
///
/// It sits on the response **envelope**, not inside `lintResult` — it is
/// computed per request and never persisted, because it is a question about the
/// gates rather than a finding about the content. Reading it from the wrong
/// place is the kind of mistake that shows up as a silently empty section
/// rather than an error, so it is pulled out here and pinned by a test against
/// a real response shape.
///
/// `None` from a node that predates the field, which the caller renders as
/// "not reported" rather than as "not ready".
fn parse_publish_readiness(passport: &Value) -> Option<PublishReadiness> {
    let r = passport.get("publishReadiness")?;
    let blockers = r
        .get("blockers")
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .map(|b| {
                    let s = |k: &str| {
                        b.get(k)
                            .and_then(Value::as_str)
                            .unwrap_or_default()
                            .to_owned()
                    };
                    FieldError {
                        field: s("field"),
                        message: s("message"),
                    }
                })
                .collect()
        })
        .unwrap_or_default();

    Some(PublishReadiness {
        ready: r.get("ready").and_then(Value::as_bool).unwrap_or(false),
        blockers,
        scope: r.get("passportScope").map(|s| PassportScopeReport {
            // Core's own words, read as the enum. One this build does not know is
            // carried as it came, and one that is not a string at all reads as
            // nothing said, as it always has.
            status: s
                .get("status")
                .cloned()
                .and_then(|v| serde_json::from_value(v).ok())
                .unwrap_or_else(|| ScopeStatus::Other(String::new())),
            note: s.get("note").and_then(Value::as_str).map(str::to_owned),
        }),
    })
}

/// The body of an end-of-life declaration, checked against the shapes the node
/// would certainly refuse.
///
/// `discard_record` names the discard record that documents a destruction. It is
/// carried only for `destroyed`: a record documents a destruction and nothing else.
/// Whether it cites the same derogation point is the node's question, and it
/// answers `422` for a mismatch.
pub(crate) fn eol_payload(
    reason: &str,
    derogation: Option<&str>,
    unsold: Option<bool>,
    notes: Option<&str>,
    discard_record: Option<&str>,
) -> Result<Value> {
    let mut kind = json!({ "kind": reason });
    if reason == "destroyed" {
        if unsold.is_none() {
            anyhow::bail!(
                "--reason destroyed requires --unsold true|false: the ESPR Art. 25(1) ban on \
                 destroying unsold products of Annex VII turns on it, and a passport does not \
                 record whether the product was sold"
            );
        }
        if let Some(point) = derogation {
            kind["derogation"] = json!(point);
        }
    } else if derogation.is_some() || unsold.is_some() {
        anyhow::bail!(
            "--derogation and --unsold apply only to --reason destroyed; {reason} needs neither"
        );
    }
    if discard_record.is_some() && reason != "destroyed" {
        anyhow::bail!(
            "--discard-record applies only to --reason destroyed; {reason} is not a destruction, \
             and a discard record documents one"
        );
    }

    let mut payload = json!({ "reason": kind });
    if let Some(unsold) = unsold {
        payload["unsold"] = json!(unsold);
    }
    if let Some(n) = notes {
        payload["notes"] = json!(n);
    }
    if let Some(record) = discard_record {
        payload["discardRecordId"] = json!(record);
    }
    Ok(payload)
}

/// Declare a passport end-of-life.
///
/// `derogation` and `unsold` are carried only for `destroyed`. Whether a
/// destruction owes a derogation is the node's question: the ESPR Art. 25(1) ban
/// reaches an unsold product of Annex VII and an operator that is not exempt, and
/// the node holds the product's code and the operator's size. This refuses only
/// the shapes the node would certainly reject, so an operator is not charged a
/// round-trip to learn that `--reason destroyed` needs `--unsold`.
pub async fn action_eol(
    id: &str,
    payload: &Value,
    client: &OdalClient,
    cfg: &Config,
) -> Result<()> {
    let url = format!("{}/api/v1/dpp/{id}/eol", cfg.vault_url);
    let (status, body) = client.post_json(&url, payload).await?;
    if !status.is_success() {
        anyhow::bail!(
            "end-of-life declaration failed: {}",
            describe_error(status, &body)
        );
    }
    Ok(())
}

/// Walk and verify the component (BOM) tree: each node against the hash its
/// parent pinned, and each pinned signature against its issuer's document.
pub async fn action_verify_tree(id: &str, client: &OdalClient, cfg: &Config) -> Result<TreeReport> {
    let url = format!("{}/api/v1/dpp/{id}/verify-tree", cfg.vault_url);
    let (status, body) = client.get(&url).await?;
    if !status.is_success() {
        anyhow::bail!(
            "tree verification failed: {}",
            describe_error(status, &body)
        );
    }
    let v: Value = serde_json::from_str(&body).unwrap_or(Value::Null);

    // Absent means "the walk reported no verdict", which is not "verified".
    let verified = v
        .get("verified")
        .and_then(Value::as_bool)
        .unwrap_or_default();

    // Every visited node is reported, verified or not. The count is how many
    // there were; the failures are the ones that did not verify, named by the
    // root-to-node path the report carries for exactly this purpose.
    let nodes = v.get("nodes").and_then(Value::as_array);
    let failures = nodes
        .map(|a| {
            a.iter()
                .filter(|n| {
                    !n.get("verified")
                        .and_then(Value::as_bool)
                        .unwrap_or_default()
                })
                .map(|n| {
                    let path = path_of(n);
                    match n.get("reason").and_then(Value::as_str) {
                        Some(r) => format!("{path}  {r}"),
                        None => path.to_owned(),
                    }
                })
                .collect()
        })
        .unwrap_or_default();

    let text = |value: &Value, key: &str| value.get(key).and_then(Value::as_str).map(str::to_owned);
    let components = nodes
        .map(|a| {
            a.iter()
                .filter_map(|n| {
                    Some(ComponentSignature {
                        path: path_of(n),
                        signature: text(n, "signature")?,
                        signed_by: text(n, "signedBy"),
                    })
                })
                .collect()
        })
        .unwrap_or_default();

    Ok(TreeReport {
        verified,
        nodes_checked: nodes.map(|a| a.len() as u64),
        failures,
        signatures: text(&v, "signatures"),
        components,
    })
}

/// The root-to-node path of a report entry, which the node sends as a list.
fn path_of(node: &Value) -> String {
    node.get("path")
        .and_then(Value::as_array)
        .map(|path| {
            path.iter()
                .filter_map(Value::as_str)
                .collect::<Vec<_>>()
                .join(" > ")
        })
        .filter(|path| !path.is_empty())
        .unwrap_or_else(|| "(root)".to_owned())
}

/// Find a passport by (product group, product identifier, batch) — the identity
/// an operator actually holds, rather than the node-assigned ID.
///
/// The query is encoded rather than formatted: an identification link is a URL,
/// and its `?`, `&` or `#` would otherwise end the parameter early.
pub async fn action_find_by_identity(
    product_group: &str,
    identifier: &str,
    batch: Option<&str>,
    client: &OdalClient,
    cfg: &Config,
) -> Result<Option<PassportSummary>> {
    let mut query = url::form_urlencoded::Serializer::new(String::new());
    query
        .append_pair("productGroup", product_group)
        .append_pair("identifier", identifier);
    if let Some(b) = batch {
        query.append_pair("batchId", b);
    }
    let url = format!(
        "{}/api/v1/dpp/by-identity?{}",
        cfg.vault_url,
        query.finish()
    );

    let (status, body) = client.get(&url).await?;
    if status == reqwest::StatusCode::NOT_FOUND {
        return Ok(None);
    }
    if !status.is_success() {
        anyhow::bail!("lookup failed: {}", describe_error(status, &body));
    }

    let v: Value = serde_json::from_str(&body).unwrap_or(Value::Null);
    let s = |k: &str| {
        v.get(k)
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned()
    };
    Ok(Some(PassportSummary {
        id: s("id"),
        product_name: s("productName"),
        product_group: s("productGroup"),
        status: s("status"),
        batch: v.get("batchId").and_then(Value::as_str).map(str::to_owned),
        updated: s("updatedAt"),
    }))
}

#[cfg(test)]
mod publish_readiness {
    use super::{lint_result_of, parse_publish_readiness};
    use dpp_domain::LintSeverity;
    use dpp_types::passport_scope::{PassportScope, ScopeStatus};
    use serde_json::json;

    /// The findings come out as core states them: with the `code` the CLI used to
    /// drop, and a severity that is core's enum and not whatever string arrived.
    #[test]
    fn findings_are_read_as_core_states_them() {
        let response = json!({
            "lintResult": {
                "packVersion": "1.2.0",
                "assessedAt": "2026-11-23T10:00:00Z",
                "findings": [{
                    "code": "BATTERY_CAPACITY_WH_MISMATCH",
                    "field": "/productGroupData/ratedCapacityKwh",
                    "severity": "WARNING",
                    "message": "does not match the Wh figure"
                }]
            }
        });
        let result = lint_result_of(&response)
            .expect("core's own shape parses")
            .expect("a lint result is present");
        assert_eq!(result.pack_version, "1.2.0");
        assert_eq!(result.findings.len(), 1);
        assert_eq!(result.findings[0].code, "BATTERY_CAPACITY_WH_MISMATCH");
        assert_eq!(result.findings[0].severity, LintSeverity::Warning);
    }

    /// A finding core cannot read is an error, not "No findings": the list would
    /// otherwise be empty because the parse failed, which reads as a clean bill.
    #[test]
    fn a_lint_result_core_cannot_read_is_an_error_not_an_empty_list() {
        let response = json!({
            "lintResult": {
                "packVersion": "1.2.0",
                "assessedAt": "2026-11-23T10:00:00Z",
                "findings": [{
                    "code": "X", "field": "/a", "severity": "blocking", "message": "m"
                }]
            }
        });
        let err = lint_result_of(&response).expect_err("`blocking` is not a lint severity");
        assert!(
            err.to_string().contains("not the shape dpp-core states"),
            "{err}"
        );
    }

    /// A node that sent no lint result sent none: nothing to report, nothing wrong.
    #[test]
    fn no_lint_result_is_reported_as_none() {
        assert!(lint_result_of(&json!({ "id": "x" })).unwrap().is_none());
        assert!(
            lint_result_of(&json!({ "lintResult": null }))
                .unwrap()
                .is_none()
        );
    }

    /// The shape a node actually returns, captured from a live `/lint` call
    /// against an imported battery rather than written from the schema.
    #[test]
    fn reads_the_envelope_field_not_the_lint_result() {
        let response = json!({
            "id": "01a08610-bce5-79e2-b85f-bdbe158446b2",
            "lintResult": { "packVersion": "1.2.0", "findings": [] },
            "publishReadiness": {
                "ready": true,
                "blockers": [],
                "passportScope": {
                    "status": "required",
                    "note": "Art. 77(1) requires a battery passport for an industrial \
                             battery with a capacity greater than 2 kWh."
                }
            }
        });
        let r = parse_publish_readiness(&response).expect("publishReadiness is on the envelope");
        assert!(r.ready);
        assert!(r.blockers.is_empty());
        let scope = r.scope.expect("passportScope is reported");
        assert_eq!(scope.status, ScopeStatus::Art77(PassportScope::Required));
        assert!(scope.note.is_some());
    }

    /// A destruction names the discard record that documents it, and the record
    /// id goes out as the node's `discardRecordId`, beside the derogation point.
    #[test]
    fn a_destruction_names_the_discard_record_that_documents_it() {
        let payload = super::eol_payload(
            "destroyed",
            Some("damagedOrContaminated"),
            Some(false),
            None,
            Some("0196a3f0-0000-7000-8000-000000000001"),
        )
        .expect("a destruction with a record is a valid declaration");
        assert_eq!(
            payload["discardRecordId"],
            "0196a3f0-0000-7000-8000-000000000001"
        );
        assert_eq!(payload["reason"]["derogation"], "damagedOrContaminated");
    }

    /// A discard record documents a destruction and nothing else, so it is refused
    /// for every other reason before anything is sent.
    #[test]
    fn a_discard_record_is_refused_for_anything_but_a_destruction() {
        for reason in ["recycled", "exported", "lost"] {
            let err = super::eol_payload(
                reason,
                None,
                None,
                None,
                Some("0196a3f0-0000-7000-8000-000000000001"),
            )
            .expect_err("only a destruction names a discard record");
            assert!(
                err.to_string()
                    .contains("--discard-record applies only to --reason destroyed"),
                "{err}"
            );
        }
    }

    /// Without the flag the payload carries no discard record, so an EOL sent
    /// without one is unchanged from before the flag existed.
    #[test]
    fn without_a_discard_record_the_payload_carries_none() {
        let payload = super::eol_payload("destroyed", None, Some(true), None, None)
            .expect("a destruction with unsold stated is valid without a record");
        assert!(payload.get("discardRecordId").is_none(), "{payload}");
    }

    /// Blockers are addressed to a field, which is the whole reason they are a
    /// list rather than a sentence — a caller completing a draft attaches each
    /// message to the input it belongs to.
    #[test]
    fn a_blocker_keeps_the_field_it_is_addressed_to() {
        let response = json!({
            "publishReadiness": {
                "ready": false,
                "blockers": [
                    { "field": "/productGroupData/batteryModelId", "message": "is mandatory" }
                ]
            }
        });
        let r = parse_publish_readiness(&response).expect("present");
        assert!(!r.ready);
        assert_eq!(r.blockers.len(), 1);
        assert_eq!(r.blockers[0].field, "/productGroupData/batteryModelId");
        assert_eq!(r.blockers[0].message, "is mandatory");
        assert!(r.scope.is_none(), "a node may omit the scope report");
    }

    /// A node that predates the field reports nothing, and that must not read
    /// as "not ready" — which would tell an operator their passport is blocked
    /// when nothing has been asked.
    #[test]
    fn an_older_node_reports_nothing_rather_than_not_ready() {
        let response = json!({ "id": "x", "lintResult": { "findings": [] } });
        assert!(parse_publish_readiness(&response).is_none());
    }
}
