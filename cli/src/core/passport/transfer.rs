//! Transfer of responsibility: the four ways a pending handover ends.
//!
//! A transfer is a two-step handover with three terminal outcomes, not a single
//! write, so each verb is its own route and its own command. `initiate` signs a
//! pending record onto the chain; `accept` countersigns and completes it;
//! `reject` and `cancel` both end it without a handover and differ only in who
//! walked away. All four are refused unless the passport is published.

use anyhow::Result;
use serde_json::{Value, json};

use super::super::types::{TransferInitiateParams, TransferOutcome};
use crate::{
    config::Config,
    http::{OdalClient, describe_error},
};

/// The three ways a pending transfer ends without a handover, plus the one way
/// it completes. Each is a distinct route; the verb is the last path segment.
pub async fn action_transfer_resolve(
    id: &str,
    verb: &str,
    client: &OdalClient,
    cfg: &Config,
) -> Result<TransferOutcome> {
    let url = format!("{}/api/v1/dpp/{id}/transfer/{verb}", cfg.vault_url);
    let (status, body) = client.post_empty(&url).await?;
    if !status.is_success() {
        anyhow::bail!("transfer {verb} failed: {}", describe_error(status, &body));
    }
    Ok(read_outcome(&body))
}

pub async fn action_transfer_initiate(
    params: &TransferInitiateParams,
    client: &OdalClient,
    cfg: &Config,
) -> Result<TransferOutcome> {
    let mut payload = json!({
        "fromOperator": operator(
            &params.from_did, &params.from_name, &params.from_role, &params.from_country,
        ),
        "toOperator": operator(
            &params.to_did, &params.to_name, &params.to_role, &params.to_country,
        ),
        "reason": params.reason,
    });
    if let Some(notes) = &params.notes {
        payload["notes"] = json!(notes);
    }

    let url = format!(
        "{}/api/v1/dpp/{}/transfer/initiate",
        cfg.vault_url, params.id
    );
    let (status, body) = client.post_json(&url, &payload).await?;
    if !status.is_success() {
        anyhow::bail!(
            "transfer initiate failed: {}",
            describe_error(status, &body)
        );
    }
    Ok(read_outcome(&body))
}

/// The operators a passport's handovers name, each by its DID.
#[derive(Debug, Default, PartialEq)]
pub struct Handovers {
    /// Who took the passport over last. `None` when it was never handed over.
    pub responsible: Option<String>,
    /// Whom the open handover goes to: its id, and the operator.
    pub open: Option<(String, String)>,
}

/// Read from the history, because no route answers with the transfer chain.
pub async fn action_handovers(id: &str, client: &OdalClient, cfg: &Config) -> Result<Handovers> {
    let url = format!("{}/api/v1/dpp/{id}/history", cfg.vault_url);
    let (status, body) = client.get(&url).await?;
    if !status.is_success() {
        anyhow::bail!("failed to fetch history: {}", describe_error(status, &body));
    }
    let entries: Vec<Value> = serde_json::from_str(&body)?;
    Ok(handovers(&entries))
}

/// `entries` are oldest first.
fn handovers(entries: &[Value]) -> Handovers {
    let mut found = Handovers::default();
    for told in entries.iter().map(|entry| &entry["metadata"]) {
        let text = |name: &str| told[name].as_str().unwrap_or_default().to_owned();
        match told["event"].as_str() {
            Some("transfer.initiated") => {
                found.open = Some((text("transferId"), text("toOperator")));
            }
            Some("transfer.accepted") => {
                found.open = None;
                found.responsible = Some(text("toOperator"));
            }
            Some(ended) if ended.starts_with("transfer.") => found.open = None,
            _ => {}
        }
    }
    found
}

fn operator(did: &str, name: &str, role: &str, country: &str) -> Value {
    json!({ "did": did, "name": name, "role": role, "country": country })
}

/// Read the fields a human wants back out of a `TransferRecord`, tolerating a
/// body that does not carry them: the transition already succeeded by the time
/// this runs, so a missing display field must not turn a completed transfer
/// into a reported failure.
fn read_outcome(body: &str) -> TransferOutcome {
    let v: Value = serde_json::from_str(body).unwrap_or(Value::Null);
    let text = |k: &str| v.get(k).and_then(Value::as_str).map(str::to_owned);
    let operator_name = |k: &str| {
        v.get(k)
            .and_then(|o| o.get("name"))
            .and_then(Value::as_str)
            .map(str::to_owned)
    };
    TransferOutcome {
        status: text("status"),
        from: operator_name("fromOperator"),
        to: operator_name("toOperator"),
        reason: text("reason"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_history_says_who_is_responsible_and_what_is_open() {
        let told = |event: &str, id: &str, to: &str| {
            json!({ "action": "transferred", "metadata": {
                "event": event, "transferId": id, "toOperator": to
            }})
        };
        let mut entries = vec![json!({ "action": "published", "metadata": null })];
        assert_eq!(handovers(&entries), Handovers::default());

        entries.push(told("transfer.initiated", "1", "did:web:b"));
        entries.push(told("transfer.rejected", "1", "did:web:b"));
        assert_eq!(handovers(&entries), Handovers::default());

        entries.push(told("transfer.initiated", "2", "did:web:b"));
        entries.push(told("transfer.accepted", "2", "did:web:b"));
        entries.push(told("transfer.initiated", "3", "did:web:c"));
        assert_eq!(
            handovers(&entries),
            Handovers {
                responsible: Some("did:web:b".to_owned()),
                open: Some(("3".to_owned(), "did:web:c".to_owned())),
            }
        );
    }
}
