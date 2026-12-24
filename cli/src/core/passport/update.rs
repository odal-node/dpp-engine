//! Update: change a draft in place.

use anyhow::{Context, Result};
use serde_json::Value;

use super::list::action_get;
use crate::{
    config::Config,
    http::{OdalClient, describe_error},
};

/// Change a draft, and return it as the node holds it now.
///
/// Each member of `patch` replaces the stored one as a whole: a `productGroupData`
/// with one member in it leaves the draft with that member and no other.
///
/// The node applies the members a draft may change and answers `200` whatever else
/// the patch holds, so a mistyped or a fixed one would read as done. Which members
/// those are is the node's to say, so its answer is held against what was sent rather
/// than the patch against a list kept here.
pub async fn action_update(
    id: &str,
    patch: &Value,
    client: &OdalClient,
    cfg: &Config,
) -> Result<Value> {
    let before = action_get(id, client, cfg).await?;
    let url = format!("{}/api/v1/dpp/{id}", cfg.vault_url);
    let (status, body) = client.put_json(&url, patch).await?;
    if !status.is_success() {
        anyhow::bail!("update failed: {}", describe_error(status, &body));
    }
    let after: Value =
        serde_json::from_str(&body).context("the node changed the draft but did not say how")?;
    let ignored = not_applied(&before, patch, &after);
    anyhow::ensure!(
        ignored.is_empty(),
        "the draft was saved without {}: the node does not change {} on a draft. Everything \
         else in the change was applied",
        ignored.join(", "),
        if ignored.len() == 1 { "that" } else { "those" },
    );
    Ok(after)
}

/// What the node works out from the content, again at every change of it. It can differ
/// from before and still not be what was sent.
const WORKED_OUT: &str = "complianceResult";

/// The members of `sent` that ask for a change and did not bring it.
fn not_applied<'a>(before: &Value, sent: &'a Value, after: &Value) -> Vec<&'a str> {
    let Some(sent) = sent.as_object() else {
        return Vec::new();
    };
    sent.iter()
        .filter(|(key, value)| {
            let (before, after) = (&before[key.as_str()], &after[key.as_str()]);
            let asks = !same(before, value) && !same(figure(before), value);
            asks && (same(before, after) || *key == WORKED_OUT && !same(after, value))
        })
        .map(|(key, _)| key.as_str())
        .collect()
}

/// The number in a figure the node stores with what qualifies it, which is what a
/// change sends for it.
fn figure(stored: &Value) -> &Value {
    ["valueKg", "overall"]
        .iter()
        .find_map(|number| stored.get(number))
        .unwrap_or(stored)
}

/// Whether two values say the same thing. JSON has one kind of number, so `400` and
/// `400.0` do.
fn same(a: &Value, b: &Value) -> bool {
    match (a, b) {
        (Value::Number(a), Value::Number(b)) => a.as_f64() == b.as_f64(),
        (Value::Array(a), Value::Array(b)) => {
            a.len() == b.len() && a.iter().zip(b).all(|(a, b)| same(a, b))
        }
        (Value::Object(a), Value::Object(b)) => {
            a.len() == b.len()
                && a.iter()
                    .all(|(key, a)| b.get(key).is_some_and(|b| same(a, b)))
        }
        _ => a == b,
    }
}

#[cfg(test)]
mod tests {
    use super::not_applied;
    use serde_json::json;

    #[test]
    fn a_member_the_node_left_alone_is_named() {
        let before = json!({ "productName": "A", "batchId": "1" });
        let sent = json!({ "productName": "B", "batchId": "2", "prodcutName": "C" });
        let after = json!({ "productName": "B", "batchId": "1" });
        assert_eq!(
            not_applied(&before, &sent, &after),
            ["batchId", "prodcutName"]
        );
    }

    /// Sent back as it was read, a member asks for nothing.
    #[test]
    fn a_member_that_was_not_changed_is_not() {
        let before = json!({ "batchId": "1", "productGroupData": { "nominalVoltageV": 400.0 } });
        let sent = json!({ "batchId": "1", "productGroupData": { "nominalVoltageV": 400 } });
        assert_eq!(not_applied(&before, &sent, &before), [""; 0]);

        let before = json!({ "co2ePerUnit": { "valueKg": 4.5 } });
        let sent = json!({ "co2ePerUnit": 4.5 });
        assert_eq!(not_applied(&before, &sent, &before), [""; 0]);
        assert_eq!(not_applied(&before, &before, &before), [""; 0]);
        let sent = json!({ "co2ePerUnit": 5 });
        assert_eq!(not_applied(&before, &sent, &before), ["co2ePerUnit"]);
    }

    #[test]
    fn what_the_node_works_out_itself_is_not_taken_from_a_patch() {
        let before = json!({ "productName": "A", "complianceResult": { "status": "unknown" } });
        let after = json!({ "productName": "B", "complianceResult": { "status": "failed" } });
        let mut sent = json!({ "productName": "B", "complianceResult": { "status": "passed" } });
        assert_eq!(not_applied(&before, &sent, &after), ["complianceResult"]);
        sent["complianceResult"] = before["complianceResult"].clone();
        assert_eq!(not_applied(&before, &sent, &after), [""; 0]);
    }
}
