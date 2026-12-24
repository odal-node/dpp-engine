//! A passport's content, filled in a form: make one, change a draft, correct a
//! published one.

use anyhow::{Context, Result};
use console::style;
use serde_json::{Map, Value, json};

use super::{Attempts, choose, confirm, hint, optional, print_err};
use crate::{
    config::Config,
    console::schema_form::{Marked, fill, may_hold_personal_data},
    core::{
        catalog::{action_schema_list, action_schema_show},
        onboarding::action_operator_show,
        passport::{action_amend, action_create, action_update},
    },
    http::OdalClient,
    stateless::render::plain,
};

/// The members a passport has beside its product-group data that can be changed on a
/// draft and corrected on a published passport.
fn changeable() -> Value {
    json!({
        "productName": { "type": "string", "description": "What the product is called" },
        "co2ePerUnit": {
            "type": "number",
            "description": "Kilograms of CO2 equivalent for one unit"
        },
        "repairabilityScore": { "type": "number", "description": "From 0 to 10" },
        "componentRefs": {
            "type": "array",
            "items": {
                "type": "object",
                "required": ["reference"],
                "properties": {
                    "reference": {
                        "type": "object",
                        "required": ["uri", "publicJwsHash"],
                        "properties": {
                            "uri": {
                                "type": "string",
                                "description": "Where the component's passport is read"
                            },
                            "publicJwsHash": {
                                "type": "string",
                                "description": "SHA-256 of its publicJwsSignature, as 64 hex digits"
                            }
                        }
                    },
                    "role": { "type": "string", "description": "What it is in the product: cell, outer shell" }
                }
            }
        }
    })
}

/// The members that are fixed once the draft exists.
fn fixed_at_creation() -> Value {
    json!({
        "manufacturer": {
            "type": "object",
            "required": ["name", "address"],
            "properties": {
                "name": { "type": "string", "description": "Legal name of the manufacturer" },
                "address": { "type": "string", "description": "Postal address of the manufacturer" }
            }
        },
        "batchId": { "type": "string", "description": "The batch or lot, as printed on the product" },
        "placedOnMarketDate": {
            "type": "string",
            "format": "date",
            "description": "When it was or will be placed on the market, as YYYY-MM-DD"
        },
        "commodityCode": { "type": "string", "description": "The CN or HS code of the product" }
    })
}

/// The form's schema: the passport's own members around the product group's.
///
/// A `$ref` in the group's schema points into that document, so its definitions come
/// along to the top.
fn passport_schema(group: &Value, mut members: Map<String, Value>, needed: &[&str]) -> Value {
    members.insert("productGroupData".to_owned(), group.clone());
    json!({
        "type": "object",
        "required": needed,
        "properties": members,
        "definitions": group["definitions"],
    })
}

fn members(of: Value) -> Map<String, Value> {
    match of {
        Value::Object(members) => members,
        _ => Map::new(),
    }
}

async fn group_schema(group: &str, client: &OdalClient, cfg: &Config) -> Result<Value> {
    let text = action_schema_show(group, None, client, cfg).await?;
    serde_json::from_str(&text).context("the node's schema is not JSON")
}

/// Make a passport from nothing. Returns the draft's id.
pub(super) async fn create(client: &OdalClient, cfg: &Config) -> Result<Option<String>> {
    let groups = match action_schema_list(client, cfg).await {
        Ok(rows) => rows.into_iter().map(|row| row.product_group).collect(),
        Err(e) => {
            print_err(format!("{e:#}"));
            return Ok(None);
        }
    };
    let Some(group) = choose("What kind of product is it?", groups)? else {
        return Ok(None);
    };
    // Most operators make what they sell, so the form starts from their own name.
    let mut draft = Map::new();
    if let Ok(operator) = action_operator_show(client, cfg).await {
        draft.insert(
            "manufacturer".to_owned(),
            json!({ "name": operator["legalName"], "address": operator["address"] }),
        );
    }
    draft.insert(
        "productGroupData".to_owned(),
        json!({ "productGroup": group }),
    );
    fill_and_create(&group, draft, client, cfg).await
}

/// Make the passport that replaces `old`: the same content to start from, and the
/// statement that it replaces it. Returns the draft's id.
pub(super) async fn create_replacement(
    old: &Value,
    client: &OdalClient,
    cfg: &Config,
) -> Result<Option<String>> {
    let mut draft = content(old);
    for member in members(fixed_at_creation()).keys() {
        if let Some(value) = old.get(member).filter(|v| !v.is_null()) {
            draft.insert(member.to_owned(), value.clone());
        }
    }
    draft.insert("supersedesId".to_owned(), old["id"].clone());
    let group = old["productGroup"].as_str().unwrap_or_default().to_owned();
    fill_and_create(&group, draft, client, cfg).await
}

/// Ask until the node takes the draft or the person leaves. What was typed stays when
/// the node refuses it.
async fn fill_and_create(
    group: &str,
    mut draft: Map<String, Value>,
    client: &OdalClient,
    cfg: &Config,
) -> Result<Option<String>> {
    let schema = match group_schema(group, client, cfg).await {
        Ok(schema) => schema,
        Err(e) => {
            print_err(format!("{e:#}"));
            return Ok(None);
        }
    };
    let mut asked = members(changeable());
    asked.extend(members(fixed_at_creation()));
    let form = passport_schema(
        &schema,
        asked,
        &["productName", "manufacturer", "productGroupData"],
    );
    let mut answered = Vec::new();
    let mut attempts = Attempts::new();
    loop {
        if !fill("New passport", "Create the draft", &form, &mut draft)? {
            left_unsaved();
            return Ok(None);
        }
        if !state_personal_data(&schema, &mut draft, &mut answered)? {
            continue;
        }
        let body = Value::Object(draft.clone());
        match action_create(&body, attempts.key(), client, cfg).await {
            Ok(id) => {
                println!("\n  {} Draft created: {id}", style("✓").green());
                hint("odal passport import <file.json>");
                println!();
                return Ok(Some(id));
            }
            Err(e) => attempts.failed(&e),
        }
    }
}

/// Change a draft.
pub(super) async fn edit(doc: &Value, client: &OdalClient, cfg: &Config) -> Result<()> {
    println!(
        "\n  {} The manufacturer, the batch and the kind of product were fixed when the draft was\n  \
         made. To change one of those, make a new passport and retire this draft.\n",
        style("ℹ").cyan()
    );
    let id = doc["id"].as_str().unwrap_or_default();
    change(doc, "Save the draft", client, cfg, async |patch| {
        action_update(id, &patch, client, cfg).await?;
        println!("\n  {} Draft saved.", style("✓").green());
        hint(&format!("odal passport update {id} --patch <file.json>"));
        println!();
        Ok(true)
    })
    .await
}

/// Correct a published passport, which makes its successor. Returns the successor's id.
pub(super) async fn correct(
    doc: &Value,
    client: &OdalClient,
    cfg: &Config,
) -> Result<Option<String>> {
    println!(
        "\n  {} A published passport is signed, so it is not changed. A corrected one is published\n  \
         in its place, the label goes on working, and this one stays on record as superseded.\n",
        style("ℹ").cyan()
    );
    let id = doc["id"].as_str().unwrap_or_default();
    let successor = std::cell::OnceCell::new();
    change(
        doc,
        "Go on to publish the correction",
        client,
        cfg,
        async |patch| {
            let Some(reason) = optional("Why is it corrected?")? else {
                return Ok(false);
            };
            if !confirm("Publish the corrected passport in place of this one?")? {
                return Ok(false);
            }
            let done = action_amend(id, patch, reason.as_deref(), client, cfg).await?;
            println!("\n  {} Corrected.", style("✓").green());
            println!("  The passport in force now: {}", done.successor);
            hint(&format!("odal passport amend {id} --patch <file.json>"));
            println!();
            let _ = successor.set(done.successor);
            Ok(true)
        },
    )
    .await?;
    Ok(successor.into_inner())
}

/// Ask for changes to `doc` and `send` them, again while the node refuses them.
async fn change(
    doc: &Value,
    done: &str,
    client: &OdalClient,
    cfg: &Config,
    send: impl AsyncFn(Value) -> Result<bool>,
) -> Result<()> {
    let group = doc["productGroup"].as_str().unwrap_or_default();
    let schema = match group_schema(group, client, cfg).await {
        Ok(schema) => schema,
        Err(e) => {
            print_err(format!("{e:#}"));
            return Ok(());
        }
    };
    let before = content(doc);
    // The node changes these and does not take one away again. The components are a list,
    // and an empty one is a change.
    let needed: Vec<&str> = before
        .keys()
        .map(String::as_str)
        .filter(|name| *name != COMPONENTS)
        .collect();
    let form = passport_schema(&schema, members(changeable()), &needed);
    let mut after = before.clone();
    if let Some(stated) = doc.get("personalData") {
        after.insert("personalData".to_owned(), stated.clone());
    }
    // What the passport states, it states of what stands in it now.
    let mut answered = may_hold_personal_data(&schema, &doc["productGroupData"]);
    let title = plain(doc["productName"].as_str().unwrap_or("Passport"));
    loop {
        if !fill(&title, done, &form, &mut after)? {
            left_unsaved();
            return Ok(());
        }
        if !state_personal_data(&schema, &mut after, &mut answered)? {
            continue;
        }
        let patch = changes(doc, &before, &after);
        if patch.is_empty() {
            println!("\n  {} Nothing was changed.\n", style("ℹ").cyan());
            return Ok(());
        }
        match send(Value::Object(patch)).await {
            Ok(true) => return Ok(()),
            Ok(false) => {}
            Err(e) => print_err(format!("{e:#}")),
        }
    }
}

const COMPONENTS: &str = "componentRefs";

/// What turns the content `before` of `doc` into `after`.
fn changes(
    doc: &Value,
    before: &Map<String, Value>,
    after: &Map<String, Value>,
) -> Map<String, Value> {
    let mut patch: Map<String, Value> = after
        .iter()
        .filter(|(name, value)| before.get(*name).or(doc.get(*name)) != Some(*value))
        .map(|(name, value)| (name.clone(), value.clone()))
        .collect();
    if before.contains_key(COMPONENTS) && !after.contains_key(COMPONENTS) {
        patch.insert(COMPONENTS.to_owned(), json!([]));
    }
    patch
}

fn left_unsaved() {
    println!("\n  {} Left without saving.\n", style("ℹ").cyan());
}

/// The content of `doc` a person may change, as it is sent.
fn content(doc: &Value) -> Map<String, Value> {
    // Two figures are stored with what qualifies them and sent as the bare number.
    let figure = |name: &str, inner: &str| match &doc[name] {
        Value::Object(figure) => figure.get(inner).cloned(),
        other => Some(other.clone()),
    };
    [
        ("productName", Some(doc["productName"].clone())),
        ("co2ePerUnit", figure("co2ePerUnit", "valueKg")),
        (
            "repairabilityScore",
            figure("repairabilityScore", "overall"),
        ),
        (COMPONENTS, Some(doc[COMPONENTS].clone())),
        ("productGroupData", Some(doc["productGroupData"].clone())),
    ]
    .into_iter()
    .filter_map(|(name, value)| Some((name.to_owned(), value.filter(|v| !v.is_null())?)))
    .filter(|(_, value)| value.as_array().is_none_or(|entries| !entries.is_empty()))
    .collect()
}

/// Ask about every filled-in field that can hold personal data, once for what stands in
/// it: `answered` is what was asked before, and an answer does not go for a value that
/// came later. `false` sends the person back to the form, to take the data out.
fn state_personal_data(
    group: &Value,
    draft: &mut Map<String, Value>,
    answered: &mut Vec<Marked>,
) -> Result<bool> {
    let data = draft.get("productGroupData").unwrap_or(&Value::Null);
    let mut stated = draft
        .get("personalData")
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default();
    let before = stated.len();
    for marked in may_hold_personal_data(group, data) {
        let field = marked.0.clone();
        if stated.contains_key(&field) && answered.contains(&marked) {
            continue;
        }
        const NOBODY: &str = "No, it identifies nobody";
        const SOMEBODY: &str = "Yes, or I am not sure";
        match choose(
            &format!("{field}: can what you entered identify a person?"),
            vec![NOBODY, SOMEBODY],
        )? {
            Some(NOBODY) => {
                // A record that is held outside for this field stays the statement.
                stated
                    .entry(field)
                    .or_insert_with(|| json!({ "held": "nothing" }));
                answered.push(marked);
            }
            Some(_) => {
                println!(
                    "\n  {} Then it must not be in the passport, which is signed and cannot be\n  \
                     erased. Leave {field} out here, save the draft, and hold the data outside it\n  \
                     under Personal data.\n",
                    style("⚠").yellow()
                );
                return Ok(false);
            }
            None => return Ok(false),
        }
    }
    if stated.len() > before {
        draft.insert("personalData".to_owned(), Value::Object(stated));
    }
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_content_is_what_the_node_takes_back() {
        let doc = json!({
            "id": "x", "status": "draft", "productName": "A",
            "co2ePerUnit": { "valueKg": 4.5, "lifecycleStage": null },
            "repairabilityScore": 7.5,
            "componentRefs": [],
            "productGroupData": { "productGroup": "battery" }
        });
        assert_eq!(
            Value::Object(content(&doc)),
            json!({
                "productName": "A", "co2ePerUnit": 4.5, "repairabilityScore": 7.5,
                "productGroupData": { "productGroup": "battery" }
            })
        );
    }

    #[test]
    fn a_change_is_what_differs_and_the_last_component_can_go() {
        let doc = json!({
            "productName": "A", "co2ePerUnit": { "valueKg": 4.5 },
            "componentRefs": [{ "role": "cell" }], "personalData": { "x": { "held": "nothing" } }
        });
        let before = content(&doc);
        let mut after = before.clone();
        after.insert("personalData".to_owned(), doc["personalData"].clone());
        assert_eq!(changes(&doc, &before, &after), Map::new());
        after.insert("productName".to_owned(), json!("B"));
        after.remove(COMPONENTS);
        assert_eq!(
            Value::Object(changes(&doc, &before, &after)),
            json!({ "productName": "B", "componentRefs": [] })
        );
    }
}
