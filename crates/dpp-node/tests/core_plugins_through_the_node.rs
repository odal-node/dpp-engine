//! The product group plugins of a dpp-core checkout, in the node an operator runs.
//!
//! `dpp-plugin-host` has a test that runs the plugins in its host. What only the binary can
//! show is the rest of the way: that a node finds and verifies them when it starts, that a
//! passport sent to it is assessed by them, and that the publish gate and the signature see
//! what they said.
//!
//! Run with:
//! ```sh
//! (cd "$DPP_CORE_DIR" && just build-plugins)
//! DPP_CORE_DIR=… cargo test -p dpp-node --features core-plugin-tests \
//!     --test core_plugins_through_the_node
//! ```

#![cfg(feature = "core-plugin-tests")]

mod node_process;

use node_process::Node;
use node_process::core_plugins::{full, node_with, product_groups};
use reqwest::{Method, StatusCode};
use serde_json::{Value, json};

/// The statement that no field of `group` which could hold personal data holds any. A
/// document with every field stated fills all of them.
fn no_personal_data(group: &str) -> Value {
    let catalog = dpp_domain::ProductGroupCatalog::new();
    let version = catalog
        .current_schema_version(group)
        .expect("a product group of the catalog");
    dpp_domain::personal_data_marks(group, version)
        .expect("the schema of that version")
        .into_iter()
        .map(|field| (field, json!({ "held": "nothing" })))
        .collect::<serde_json::Map<_, _>>()
        .into()
}

/// `serial` keeps the passports apart: every full document has the same GTIN.
async fn create(node: &Node, serial: &str, data: Value, placed: Option<&str>) -> Value {
    let group = data["productGroup"]
        .as_str()
        .expect("a product group")
        .to_owned();
    let mut passport = json!({
        "productName": format!("Every field of {group}"),
        "manufacturer": { "name": "Example GmbH", "address": "Example Str. 1, Berlin" },
        "materials": [],
        "carrierSerial": serial,
        "personalData": no_personal_data(&group),
        "productGroupData": data,
    });
    if let Some(day) = placed {
        passport["placedOnMarketDate"] = day.into();
    }
    let (status, body) = node
        .admin(Method::POST, "/vault/api/v1/dpp", Some(passport))
        .await;
    assert_eq!(
        status,
        StatusCode::CREATED,
        "{group}: {body}\n{}",
        node.log()
    );
    body
}

async fn publish(node: &Node, passport: &Value) -> (StatusCode, Value) {
    let id = passport["id"].as_str().expect("an id");
    node.admin(
        Method::POST,
        &format!("/vault/api/v1/dpp/{id}/publish"),
        None,
    )
    .await
}

/// One node for everything here: it compiles eleven plugins when it starts.
#[tokio::test(flavor = "multi_thread")]
async fn a_node_assesses_every_product_group_with_the_plugins_it_was_given() {
    let (node, _pg, _plugins) = node_with(&product_groups()).await;

    // Every product group is assessed, by its own plugin, and nothing here breaks a law.
    for group in product_groups() {
        let created = create(&node, &group, full(&group), None).await;
        let result = &created["complianceResult"];
        assert_eq!(
            result["complianceStatus"], "NOT_ASSESSED",
            "{group}: {result}"
        );
        let by = result["rulesetVersion"].as_str().unwrap_or_default();
        assert!(
            by.starts_with(&format!("product-group-{group}@")),
            "{group}: {result}"
        );

        let (status, body) = publish(&node, &created).await;
        assert!(
            status.is_success(),
            "{group}: {status} {body}\n{}",
            node.log()
        );
        // What the signature covers is what the plugin said.
        for part in [
            "complianceStatus",
            "rulesetVersion",
            "violations",
            "warnings",
        ] {
            assert_eq!(
                body["complianceResult"][part], result[part],
                "{group}: {part}"
            );
        }
    }

    // The law on recycled content governs a battery by the date it is placed on the market,
    // which is on the passport and not in the battery's data: the node hands it over. A
    // starter battery owes no passport, and the law on recycled content covers it.
    let starter = |lead: f64| {
        json!({
            "productGroup": "battery",
            "productIdentifier": { "scheme": "gs1", "gtin": "09506000134352" },
            "batteryType": "starting-lighting-ignition",
            "batteryChemistry": "lead-acid",
            "nominalVoltageV": 12.0,
            "nominalCapacityAh": 70.0,
            "recycledContentLeadPct": lead,
        })
    };
    let placed = Some("2032-01-31");

    let enough = create(&node, "LEAD-90", starter(90.0), placed).await;
    let (status, body) = publish(&node, &enough).await;
    assert!(status.is_success(), "{status} {body}");

    let short = create(&node, "LEAD-50", starter(50.0), placed).await;
    let result = &short["complianceResult"];
    assert_eq!(result["complianceStatus"], "NON_COMPLIANT", "{result}");
    assert_eq!(
        result["violations"][0]["code"], "battery.recycled_content.lead_below_2031_target",
        "{result}"
    );
    let (status, body) = publish(&node, &short).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
    assert!(
        body.to_string().contains("binding compliance violations"),
        "{body}"
    );

    // The same battery, placed before the law binds, is published.
    let before = create(&node, "LEAD-50-EARLY", starter(50.0), Some("2031-08-17")).await;
    let (status, body) = publish(&node, &before).await;
    assert!(status.is_success(), "{status} {body}");

    // An electric vehicle battery owes a passport, and what a passport may state has no place
    // for recycled shares yet. One with enough is refused for stating them, and one with too
    // little for the violation, which the node looks at first.
    for (cobalt, serial, why) in [
        (
            16.0,
            "EV-COBALT-16",
            "'recycledContentCobaltPct' is not to be filled",
        ),
        (1.0, "EV-COBALT-1", "binding compliance violations"),
    ] {
        let mut vehicle = full("battery");
        vehicle
            .as_object_mut()
            .unwrap()
            .remove("placedOnMarketDate");
        vehicle["recycledContentCobaltPct"] = cobalt.into();
        let vehicle = create(&node, serial, vehicle, placed).await;
        let (status, body) = publish(&node, &vehicle).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
        assert!(body.to_string().contains(why), "{serial}: {body}");
    }

    // A toy owes its CE marking from August 2030. No passport is owed for one today, so the
    // node keeps what the plugin found and makes no binding verdict of it.
    let mut toy = full("toy");
    toy["ceMarking"] = false.into();
    let toy = create(&node, "TOY-NO-CE", toy, Some("2030-09-01")).await;
    let result = &toy["complianceResult"];
    assert_eq!(
        result["violations"][0]["code"], "toy.ce_marking.missing",
        "{result}"
    );
    assert_eq!(result["complianceStatus"], "NOT_ASSESSED", "{result}");

    // A draft is judged again when its data changes. The day that decides which law governs
    // it was fixed when it was made, and a node that cannot change it says so.
    let edited = create(&node, "EDITED", starter(90.0), placed).await;
    let path = format!(
        "/vault/api/v1/dpp/{}",
        edited["id"].as_str().expect("an id")
    );
    for (lead, status) in [
        (50.0, "NON_COMPLIANT"),
        (85.0, "NOT_ASSESSED"),
        (84.9, "NON_COMPLIANT"),
    ] {
        let change = json!({ "productGroupData": starter(lead) });
        let (code, body) = node.admin(Method::PUT, &path, Some(change)).await;
        assert!(code.is_success(), "{lead}: {code} {body}");
        assert_eq!(
            body["complianceResult"]["complianceStatus"], status,
            "{lead}: {body}"
        );
    }
    let another_day = json!({ "placedOnMarketDate": "2031-08-17" });
    let (code, body) = node.admin(Method::PUT, &path, Some(another_day)).await;
    assert_eq!(code, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
    assert!(body.to_string().contains("/placedOnMarketDate"), "{body}");

    // Everybody at once: each request gets the verdict of its own data.
    let asked = futures::future::join_all((0..44).map(|n| {
        let (node, groups) = (&node, product_groups());
        async move {
            let group = &groups[n % groups.len()];
            let made = create(node, &format!("CROWD-{n}"), full(group), None).await;
            let (status, body) = publish(node, &made).await;
            assert!(status.is_success(), "{group}: {status} {body}");
            let by = body["complianceResult"]["rulesetVersion"]
                .as_str()
                .unwrap_or_default();
            assert!(
                by.starts_with(&format!("product-group-{group}@")),
                "{group}: {by}"
            );
        }
    }))
    .await;
    assert_eq!(asked.len(), 44);
}
