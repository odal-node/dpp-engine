//! A battery from the day it is placed on the market to the day it is recycled, in the node
//! an operator runs, assessed by the battery plugin of a dpp-core checkout.
//!
//! The batteries are the ones the demo ships (`ops/demo/passports`). Each file is what an
//! operator is shown first, so each is published here as it is, but for the day: from
//! 18 February 2027 most of them owe a passport, and the files are dated before it.
//!
//! Run with:
//! ```sh
//! (cd "$DPP_CORE_DIR" && just build-plugins)
//! DPP_CORE_DIR=… cargo test -p dpp-node --features core-plugin-tests \
//!     --test batteries_through_the_node
//! ```

#![cfg(feature = "core-plugin-tests")]

mod node_process;

use std::path::Path;

use dpp_rules::batteries::battery_facts::BatteryFacts;
use dpp_rules::batteries::passport_content::{mandatory_alternatives, mandatory_fields};
use dpp_rules::common::date::CalendarDate;
use node_process::Node;
use node_process::core_plugins::{core, node_with};
use reqwest::{Method, StatusCode};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

const PASSPORTS: &str = "/vault/api/v1/dpp";
/// Inside the obligation, and before the due diligence report is owed.
const PLACED: &str = "2027-03-01";

/// The demo batteries, by the name of their file.
fn demo() -> Vec<(String, Value)> {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../ops/demo/passports");
    let mut batteries: Vec<(String, Value)> = std::fs::read_dir(&dir)
        .expect("the demo passports")
        .map(|entry| entry.expect("an entry").path())
        .filter(|path| path.extension().is_some_and(|kind| kind == "json"))
        .map(|path| {
            let text = std::fs::read_to_string(&path).expect("a demo passport");
            let mut body: Value = serde_json::from_str(&text).expect("JSON");
            body["placedOnMarketDate"] = PLACED.into();
            (path.file_stem().unwrap().to_str().unwrap().to_owned(), body)
        })
        .collect();
    batteries.sort_by(|a, b| a.0.cmp(&b.0));
    batteries
}

/// The first demo battery of a kind.
fn demo_of(battery_type: &str) -> Value {
    demo()
        .into_iter()
        .map(|(_, body)| body)
        .find(|body| body["productGroupData"]["batteryType"] == battery_type)
        .unwrap_or_else(|| panic!("the demo has no {battery_type} battery"))
}

async fn post(node: &Node, path: &str, body: Value) -> (StatusCode, Value) {
    node.admin(Method::POST, path, Some(body)).await
}

async fn create(node: &Node, serial: &str, mut body: Value) -> Value {
    body["carrierSerial"] = serial.into();
    let (status, made) = post(node, PASSPORTS, body).await;
    assert_eq!(status, StatusCode::CREATED, "{serial}: {made}");
    made
}

fn id(passport: &Value) -> &str {
    passport["id"].as_str().expect("an id")
}

async fn publish(node: &Node, passport: &Value) -> (StatusCode, Value) {
    let path = format!("{PASSPORTS}/{}/publish", id(passport));
    node.admin(Method::POST, &path, None).await
}

async fn published(node: &Node, serial: &str, body: Value) -> Value {
    let made = create(node, serial, body).await;
    let (status, answer) = publish(node, &made).await;
    assert_eq!(status, StatusCode::OK, "{serial}: {answer}\n{}", node.log());
    answer
}

/// What anybody gets, with no key and no credential.
async fn anybody(node: &Node, path: &str) -> (StatusCode, Value) {
    let answer = node.http.get(node.url(path)).send().await.expect("reached");
    let status = answer.status();
    (status, answer.json().await.unwrap_or(Value::Null))
}

/// What a JSON says, whatever way it is written: 32 and 32.0 are one number, and a member
/// that is null says nothing.
fn meaning(value: &Value) -> Value {
    match value {
        Value::Number(number) => json!(number.as_f64()),
        Value::Array(items) => items.iter().map(meaning).collect(),
        Value::Object(members) => members
            .iter()
            .filter(|(_, member)| !member.is_null())
            .map(|(name, member)| (name.clone(), meaning(member)))
            .collect::<serde_json::Map<_, _>>()
            .into(),
        other => other.clone(),
    }
}

fn codes(passport: &Value, list: &str) -> Vec<String> {
    passport["complianceResult"][list]
        .as_array()
        .into_iter()
        .flatten()
        .map(|finding| finding["code"].as_str().expect("a code").to_owned())
        .collect()
}

/// The schema new batteries are written in.
fn schema() -> Value {
    let catalog = dpp_domain::ProductGroupCatalog::new();
    let version = catalog.current_schema_version("battery").unwrap();
    let file = core().join(format!("crates/dpp-domain/schemas/battery/v{version}.json"));
    serde_json::from_str(&std::fs::read_to_string(file).expect("the schema")).expect("JSON")
}

/// What anybody may see of `value`. Regulation (EU) 2023/1542, Annex XIII: point 1 is for
/// everybody, and what follows it is for some. The schema marks which is which, on a field
/// and on the members inside it. `hidden` counts what is left out.
fn public_part(value: &Value, node: &Value, schema: &Value, hidden: &mut usize) -> Value {
    let node = match node["$ref"].as_str() {
        Some(at) => schema.pointer(&at[1..]).expect("a definition"),
        None => node,
    };
    match value {
        Value::Array(items) => items
            .iter()
            .map(|item| public_part(item, &node["items"], schema, hidden))
            .collect(),
        Value::Object(members) => {
            let mut seen = serde_json::Map::new();
            for (name, member) in members.iter().filter(|(_, member)| !member.is_null()) {
                let field = &node["properties"][name];
                let marked = field["x-disclosure"].as_str().unwrap_or("public");
                if marked == "public" {
                    seen.insert(name.clone(), public_part(member, field, schema, hidden));
                } else {
                    *hidden += 1;
                }
            }
            seen.into()
        }
        other => meaning(other),
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn each_demo_battery_is_published_and_anybody_sees_its_public_part() {
    let (node, _pg, _plugins) = node_with(&["battery".to_owned()]).await;
    let schema = schema();
    let mut hidden = 0;
    for (name, body) in demo() {
        // A serial has at most 20 characters.
        let serial = format!("DEMO-{}", &name[..2]);
        let made = create(&node, &serial, body.clone()).await;
        let result = &made["complianceResult"];
        assert_eq!(result["complianceStatus"], "NOT_ASSESSED", "{name}");
        let by = result["rulesetVersion"].as_str().unwrap_or_default();
        assert!(by.starts_with("product-group-battery@"), "{name}: {by}");
        // Nothing the plugin would have the operator change before publishing.
        let announced: Vec<String> = codes(&made, "warnings")
            .into_iter()
            .filter(|code| code.starts_with("battery.annex_"))
            .collect();
        assert!(announced.is_empty(), "{name}: {announced:?}");

        let (status, answer) = publish(&node, &made).await;
        assert_eq!(status, StatusCode::OK, "{name}: {answer}");
        assert!(answer["jwsSignature"].is_string(), "{name}");

        let (status, seen) = anybody(&node, &format!("/vault/public/dpp/{}", id(&made))).await;
        assert_eq!(status, StatusCode::OK, "{name}: {seen}");
        assert_eq!(
            meaning(&seen["productGroupData"]),
            public_part(&body["productGroupData"], &schema, &schema, &mut hidden),
            "{name}"
        );

        // The printed label leads to it.
        let gtin = &body["productGroupData"]["productIdentifier"]["gtin"];
        let label = format!(
            "/vault/public/dpp/by-gtin/{}?serial={serial}",
            gtin.as_str().unwrap()
        );
        let (status, by_label) = anybody(&node, &label).await;
        assert_eq!(status, StatusCode::OK, "{name}: {by_label}");
        assert_eq!(by_label["id"], made["id"], "{name}");
    }
    assert!(hidden > 30, "hardly anything was there to hide: {hidden}");
}

/// Everything a battery owes, taken away one at a time. The draft says so when it is made,
/// and publishing is refused for that and for nothing else.
#[tokio::test(flavor = "multi_thread")]
async fn a_battery_is_refused_for_each_point_it_owes_and_for_that_alone() {
    let (node, _pg, _plugins) = node_with(&["battery".to_owned()]).await;
    let facts = BatteryFacts {
        placed_on_market: CalendarDate::parse_iso(PLACED),
        ..BatteryFacts::default()
    };
    for battery_type in ["ev", "lmt", "industrial"] {
        let whole = demo_of(battery_type);
        let mut owed: Vec<Vec<&str>> = mandatory_fields(battery_type, facts)
            .map(|field| vec![field])
            .collect();
        owed.extend(mandatory_alternatives(battery_type, facts).map(<[&str]>::to_vec));
        let mut asked = 0;
        for fields in owed {
            let named = fields[0];
            let mut battery = whole.clone();
            for field in &fields {
                let (block, key) = field.rsplit_once('.').unwrap_or(("", field));
                let block = battery["productGroupData"]
                    .pointer_mut(&if block.is_empty() {
                        String::new()
                    } else {
                        format!("/{block}")
                    })
                    .and_then(Value::as_object_mut);
                if let Some(block) = block {
                    block.remove(key);
                }
            }
            let serial = format!("{battery_type}-{asked}");
            battery["carrierSerial"] = serial.clone().into();
            let (status, made) = post(&node, PASSPORTS, battery).await;
            if status != StatusCode::CREATED {
                // A battery does not exist without these, on any day.
                let always = [
                    "batteryType",
                    "batteryChemistry",
                    "nominalVoltageV",
                    "nominalCapacityAh",
                ];
                assert!(status.is_client_error(), "{named}: {status} {made}");
                assert!(always.contains(&named), "{battery_type} {named}: {made}");
                assert!(made.to_string().contains(named), "{named}: {made}");
                continue;
            }
            asked += 1;
            let warned = &made["complianceResult"]["warnings"];
            assert!(
                warned.to_string().contains(named),
                "{battery_type} {named}: {warned}"
            );
            let (status, refusal) = publish(&node, &made).await;
            assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{named}");
            let at: Vec<&str> = refusal["errors"]
                .as_array()
                .into_iter()
                .flatten()
                .map(|error| error["field"].as_str().unwrap_or_default())
                .collect();
            let expected = format!("/productGroupData/{}", named.replace('.', "/"));
            assert_eq!(at, [expected], "{battery_type}: {refusal}");
        }
        assert!(asked > 30, "{battery_type}: only {asked} points were asked");
    }
}

/// One electric vehicle battery: sold, aged, given a second life as storage by another use,
/// handed to a recycler, and recycled.
#[tokio::test(flavor = "multi_thread")]
async fn a_battery_is_followed_from_the_market_to_the_recycler() {
    let (node, _pg, _plugins) = node_with(&["battery".to_owned()]).await;
    let new = published(&node, "EV-1", demo_of("ev")).await;
    let gtin = "09590000000045";
    let label = format!("/vault/public/dpp/by-gtin/{gtin}?serial=EV-1");

    // Five years on. What was published stays as it was, and a successor states what was
    // measured. The label on the battery leads to the one that is true now.
    let mut measured = demo_of("ev")["productGroupData"].clone();
    measured["stateOfHealth"]["socePct"] = 74.5.into();
    measured["dynamicPerformance"]["capacityFadePct"] = 25.5.into();
    let (status, aged) = post(
        &node,
        &format!("{PASSPORTS}/{}/amend", id(&new)),
        json!({ "patch": { "productGroupData": measured }, "reason": "measured at service" }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{aged}");
    assert_eq!(aged["supersedesId"], new["id"]);
    assert_eq!(aged["productGroupData"]["stateOfHealth"]["socePct"], 74.5);
    let by = aged["complianceResult"]["rulesetVersion"].as_str().unwrap();
    assert!(by.starts_with("product-group-battery@"), "{by}");
    let (_, at_label) = anybody(&node, &label).await;
    assert_eq!(at_label["id"], aged["id"], "the label leads to the present");

    // A second life. Art. 77(7): a new passport, linked to the one of the battery it was. The
    // battery is storage now, so another list of content applies. Art. 8(4) and Art. 47 leave
    // it out of the shares of recycled content and of due diligence, whatever the day.
    let mut storage = demo_of("ev");
    storage["productName"] = "Stationary storage from a vehicle battery".into();
    storage["placedOnMarketDate"] = "2032-06-01".into();
    storage["lifeStatus"] = "repurposed".into();
    let predecessor = aged["publicJwsSignature"].as_str().expect("a public proof");
    storage["derivedFrom"] = json!([{
        "reference": {
            "uri": format!("https://dpp.example/dpp/{}", id(&aged)),
            "publicJwsHash": hex::encode(Sha256::digest(predecessor)),
        },
        "operation": "repurposing",
    }]);
    let battery = storage["productGroupData"].as_object_mut().unwrap();
    battery.remove("capacityThresholdForExhaustionPct");
    battery.insert("batteryType".into(), "industrial".into());
    battery.insert("batteryStatus".into(), "repurposed".into());
    battery.insert("nominalCapacityAh".into(), 157.0.into());
    battery.insert("ratedCapacityKwh".into(), 55.7.into());
    battery.insert(
        "stateOfHealth".into(),
        json!({
            "parameterSet": "stationaryOrLmt",
            "remainingCapacityPct": 74.5,
            "selfDischargeRatePctPerMonth": 2.4,
        }),
    );
    let storage = published(&node, "ESS-1", storage).await;
    assert_eq!(storage["lifeStatus"], "repurposed");
    assert_eq!(
        storage["complianceResult"]["complianceStatus"],
        "NOT_ASSESSED"
    );
    assert_eq!(
        storage["derivedFrom"][0]["operation"], "repurposing",
        "{storage}"
    );

    // Recycling ends a waste battery, and this one is in use.
    let recycled = json!({ "reason": { "kind": "recycled" } });
    let path = format!("{PASSPORTS}/{}", id(&storage));
    let (status, refusal) = post(&node, &format!("{path}/eol"), recycled.clone()).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{refusal}");
    let (status, handed) = post(
        &node,
        &format!("{path}/transfer/initiate"),
        json!({
            "fromOperator": {
                "did": "did:web:operator.example", "name": "Example GmbH",
                "role": "manufacturer", "euOperatorId": null, "country": "DE",
            },
            "toOperator": {
                "did": "did:web:recycler.example", "name": "Example Recycling",
                "role": "recycler", "euOperatorId": null, "country": "DE",
            },
            "reason": "wasteHandover",
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{handed}");
    let (status, refusal) = post(&node, &format!("{path}/eol"), recycled.clone()).await;
    assert_eq!(
        status,
        StatusCode::UNPROCESSABLE_ENTITY,
        "nobody took it yet: {refusal}"
    );
    let (status, taken) = post(&node, &format!("{path}/transfer/accept"), json!({})).await;
    assert_eq!(status, StatusCode::OK, "{taken}");
    let (status, ended) = post(&node, &format!("{path}/eol"), recycled).await;
    assert_eq!(status, StatusCode::OK, "{ended}");
    assert_eq!(ended["status"], "deactivated");

    // An end is an end, and the life of the first battery is not touched by it.
    let (status, _) = post(
        &node,
        &format!("{path}/amend"),
        json!({ "patch": { "productName": "Again" }, "reason": "no" }),
    )
    .await;
    assert!(status.is_client_error(), "{status}");
    let (_, at_label) = anybody(&node, &label).await;
    assert_eq!(at_label["id"], aged["id"]);

    // Nothing of it is lost: who did what, in order.
    let (status, history) = node
        .admin(Method::GET, &format!("{path}/history"), None)
        .await;
    assert_eq!(status, StatusCode::OK, "{history}");
    let history = history.to_string();
    for step in ["created", "published", "deactivated"] {
        assert!(history.contains(step), "{step}: {history}");
    }
}

/// A key of the operator's, as the importer is called with.
async fn key(node: &Node) -> String {
    let (status, made) = post(
        node,
        "/vault/api/v1/api-keys",
        json!({ "name": "spreadsheets", "scope": "write" }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{made}");
    made["secret"].as_str().expect("the key").to_owned()
}

/// The spreadsheet a node hands out for each kind of battery, sent back as it is but for a
/// German text beside the English one. Each becomes a passport anybody can read.
#[tokio::test(flavor = "multi_thread")]
async fn each_battery_spreadsheet_is_sent_back_and_published() {
    let (node, _pg, _plugins) = node_with(&["battery".to_owned()]).await;
    let key = key(&node).await;
    for kind in ["ev", "lmt", "industrial"] {
        let template = node
            .http
            .get(node.url(&format!("/integrator/api/v1/templates/battery-{kind}")))
            .send()
            .await
            .expect("reached")
            .text()
            .await
            .expect("a spreadsheet");
        let (header, example) = template.trim_end().split_once('\n').expect("two rows");
        let sheet = format!("{header},extinguishingAgent_de-DE\n{example},Wasser oder CO2\n");
        let form = reqwest::multipart::Form::new().part(
            "file",
            reqwest::multipart::Part::text(sheet).file_name("batteries.csv"),
        );
        let answer = node
            .http
            .post(node.url(&format!("/integrator/api/v1/import/battery-{kind}")))
            .bearer_auth(&key)
            .multipart(form)
            .send()
            .await
            .expect("reached");
        let status = answer.status();
        let report: Value = answer.json().await.expect("a report");
        assert_eq!(status, StatusCode::OK, "{kind}: {report}");
        assert_eq!(report["errorCount"], 0, "{kind}: {report}");

        let id = report["created"][0]["passportId"].as_str().expect("an id");
        let path = format!("{PASSPORTS}/{id}");
        let (_, draft) = node.admin(Method::GET, &path, None).await;
        let announced: Vec<String> = codes(&draft, "warnings")
            .into_iter()
            .filter(|code| code.starts_with("battery.annex_"))
            .collect();
        assert!(announced.is_empty(), "{kind}: {announced:?}");
        let (status, answer) = publish(&node, &draft).await;
        assert_eq!(status, StatusCode::OK, "{kind}: {answer}");
        let (_, seen) = anybody(&node, &format!("/vault/public/dpp/{id}")).await;
        let agent = &seen["productGroupData"]["extinguishingAgent"];
        assert_eq!(agent["de-DE"], "Wasser oder CO2", "{kind}: {seen}");
        assert!(agent["en-IE"].is_string(), "{kind}: {seen}");
    }
}
