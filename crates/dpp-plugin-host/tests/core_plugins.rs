//! The product group plugins of a dpp-core checkout, run by this host.
//!
//! The other tests use plugins written for them. This one takes the plugins an operator
//! installs, signs them, installs them as `odal plugin install` does, and has each assess
//! a passport's data that states every field.
//!
//! Run with:
//! ```sh
//! (cd "$DPP_CORE_DIR" && just build-plugins)
//! DPP_CORE_DIR=… cargo test -p dpp-plugin-host --features core-plugin-tests --test core_plugins
//! ```

#![cfg(feature = "core-plugin-tests")]

use std::path::PathBuf;

use chrono::NaiveDate;
use dpp_common::plugin_admin::PluginAdmin;
use dpp_domain::{
    ProductGroupCatalog,
    compliance::{ComplianceResult, ComplianceStatus},
    ports::compliance::ComplianceRegistry,
    product_group::ProductGroupData,
};
use dpp_plugin_host::{WasmPluginHost, runtime::build_engine};
use ed25519_dalek::{Signer, SigningKey};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

fn core() -> PathBuf {
    std::env::var_os("DPP_CORE_DIR")
        .map(PathBuf::from)
        .expect("DPP_CORE_DIR names the dpp-core checkout whose plugins are run")
}

/// A host with the plugins of these product groups installed, and the directory they are
/// kept in. A test asks for the ones it needs: each is compiled, and that is most of its time.
fn node(groups: &[&str]) -> (WasmPluginHost, tempfile::TempDir) {
    let publisher = SigningKey::from_bytes(&[11; 32]);
    let dir = tempfile::tempdir().expect("a directory for the plugins");
    let host = WasmPluginHost::with_runtime(
        build_engine().expect("an engine"),
        Some(publisher.verifying_key()),
        dir.path().to_owned(),
    );
    for group in groups {
        let file = core()
            .join("plugins/target/wasm32-unknown-unknown/release")
            .join(format!("product_group_{group}.wasm"));
        let wasm = std::fs::read(&file).unwrap_or_else(|e| panic!("{}: {e}", file.display()));
        let signature = publisher.sign(&Sha256::digest(&wasm)).to_bytes().to_vec();
        let installed = host
            .install(group, wasm, signature)
            .unwrap_or_else(|e| panic!("{group}: {e}"));
        assert_eq!(installed.abi_version, "2.0");
    }
    (host, dir)
}

fn product_groups() -> Vec<String> {
    let mut groups: Vec<String> = std::fs::read_dir(core().join("plugins/product-groups"))
        .expect("the plugins of the checkout")
        .filter_map(|entry| entry.ok()?.file_name().into_string().ok())
        .filter_map(|name| name.strip_prefix("product-group-").map(str::to_owned))
        .collect();
    groups.sort();
    assert!(!groups.is_empty());
    groups
}

fn names(groups: &[String]) -> Vec<&str> {
    groups.iter().map(String::as_str).collect()
}

/// A product group's data with every field stated.
fn document(group: &str) -> Value {
    let file = core()
        .join("crates/dpp-domain/tests/fixtures/full-documents")
        .join(format!("{group}.json"));
    let text = std::fs::read_to_string(&file).unwrap_or_else(|e| panic!("{}: {e}", file.display()));
    serde_json::from_str(&text).expect("JSON")
}

/// A battery states the day itself, and the passport and the battery have to agree on it.
fn place_on_the_market(document: &mut Value, day: &str) {
    if let Some(stated) = document.get_mut("placedOnMarketDate") {
        *stated = day.into();
    }
}

/// That data, changed by `edit`, and read as a passport reads it.
fn data(group: &str, edit: impl FnOnce(&mut Value)) -> ProductGroupData {
    let mut document = document(group);
    edit(&mut document);
    serde_json::from_value(document).unwrap_or_else(|e| panic!("{group}: {e}"))
}

fn assess(
    host: &WasmPluginHost,
    group: &str,
    data: &ProductGroupData,
    placed: Option<&str>,
) -> ComplianceResult {
    let placed = placed.map(|day| day.parse::<NaiveDate>().expect("a date"));
    ComplianceRegistry::compute(host, group, data, placed)
        .unwrap_or_else(|e| panic!("{group}: {e}"))
}

#[test]
fn every_product_group_of_the_catalog_is_assessed_by_its_plugin() {
    let groups = product_groups();
    let (host, _dir) = node(&names(&groups));
    // Unsold goods are a yearly disclosure and no product, so they have no plugin.
    let mut catalogued: Vec<String> = ProductGroupCatalog::new()
        .keys()
        .into_iter()
        .filter(|key| *key != "unsold-goods")
        .map(str::to_owned)
        .collect();
    catalogued.sort();
    assert_eq!(groups, catalogued);

    for group in groups {
        let result = assess(&host, &group, &data(&group, |_| ()), None);
        assert_eq!(
            result.compliance_status,
            ComplianceStatus::NotAssessed,
            "{group}: {result:?}"
        );
        assert!(result.violations.is_empty(), "{group}: {result:?}");
        // Only toys state no carbon figure.
        assert_eq!(result.co2e_score.is_some(), group != "toy", "{group}");
        let by = result.ruleset_version.expect("the plugin is named");
        assert!(by.starts_with(&format!("product-group-{group}@")), "{by}");
    }
}

/// The date is on the passport and not in the battery's data.
#[test]
fn a_battery_is_judged_by_the_law_of_the_day_it_was_placed_on_the_market() {
    let (host, _dir) = node(&["battery"]);
    let battery = data("battery", |d| {
        d.as_object_mut().unwrap().remove("placedOnMarketDate");
        d["recycledContentCobaltPct"] = 1.0.into();
    });
    let code = "battery.recycled_content.cobalt_below_2031_target";

    let bound = assess(&host, "battery", &battery, Some("2032-01-31"));
    assert_eq!(bound.compliance_status, ComplianceStatus::NonCompliant);
    assert!(bound.violations.iter().any(|v| v.code == code), "{bound:?}");

    let earlier = assess(&host, "battery", &battery, Some("2030-06-01"));
    assert_eq!(earlier.compliance_status, ComplianceStatus::NotAssessed);
    assert!(earlier.violations.is_empty());
    assert!(
        earlier.warnings.iter().any(|w| w.code == code),
        "{earlier:?}"
    );
}

/// A figure or a class that no law limits is no verdict, and a plugin that refuses the data
/// is an error and not a determination.
#[test]
fn what_no_law_limits_is_not_judged_and_bad_data_is_refused() {
    let (host, _dir) = node(&["electronics", "textile"]);
    let poor = data("electronics", |d| {
        d["energyEfficiencyClass"] = "G".into();
        d["repairabilityScore"]["overall"] = 1.0.into();
    });
    let result = assess(&host, "electronics", &poor, Some("2032-01-31"));
    assert_eq!(result.compliance_status, ComplianceStatus::NotAssessed);
    assert_eq!(result.repairability_index, Some(1.0));

    let impossible = data("textile", |d| {
        d["fibreComposition"][0]["pct"] = 1.0.into();
    });
    let refused = ComplianceRegistry::compute(&host, "textile", &impossible, None);
    let message = refused.expect_err("fibres that do not add up").to_string();
    assert!(message.contains("/fibreComposition"), "{message}");
}

/// Where every value of `document` is, inside lists and objects too.
fn places(document: &Value, at: &str, found: &mut Vec<String>) {
    let mut inside = |key: &str, value: &Value| {
        let at = format!("{at}/{}", key.replace('~', "~0").replace('/', "~1"));
        found.push(at.clone());
        places(value, &at, found);
    };
    match document {
        Value::Object(fields) => fields.iter().for_each(|(key, value)| inside(key, value)),
        // One entry stands for the others.
        Value::Array(entries) => entries.iter().take(1).for_each(|value| inside("0", value)),
        _ => {}
    }
}

/// What a person, a spreadsheet or another program could put where `value` is.
fn instead_of(value: &Value) -> Vec<Value> {
    let mut other = vec![Value::Null];
    match value {
        Value::Number(_) => other.extend([
            json!(0),
            json!(-0.0),
            json!(-1),
            json!(1),
            json!(0.1 + 0.2),
            json!(100),
            json!(100.000_1),
            json!(1e12),
            json!(f64::MAX),
        ]),
        Value::String(_) => other.extend([
            json!(""),
            json!(" "),
            json!("x"),
            json!("Größe \"L\"\\\u{1F50B}\n漢字"),
            json!("x".repeat(20_000)),
        ]),
        Value::Bool(set) => other.push(json!(!set)),
        Value::Array(entries) => {
            other.push(json!([]));
            if let Some(entry) = entries.first() {
                other.push(json!([entry, entry]));
                other.push(vec![entry.clone(); 500].into());
            }
        }
        Value::Object(_) => other.push(json!({})),
        Value::Null => {}
    }
    other
}

/// The node checks a product group's data before a plugin sees it. What passes there, the
/// plugin has to be able to read: if it refuses, the passport cannot be made, and nothing the
/// person can correct is wrong with it.
#[test]
fn what_the_node_takes_as_valid_its_plugin_can_read() {
    let groups = product_groups();
    let (host, _dir) = node(&names(&groups));
    // Rules on top of the schema that a plugin holds and the node leaves to it: shares that
    // add up, text that is not only blank, and a figure that can still be converted. The
    // plugin has to say where, or the person cannot correct it.
    let by_rule = [
        ("aluminium", "/alloyGrade"),
        ("construction", "/functionalUnit"),
        ("steel", "/co2ePerTonneSteel"),
        ("textile", "/careInstructions"),
        ("textile", "/chemicalComplianceStandard"),
        ("textile", "/fibreComposition"),
    ];
    let mut refused = Vec::new();
    for group in groups {
        let whole = document(&group);
        let mut at = Vec::new();
        places(&whole, "", &mut at);
        let mut asked = 0;
        for place in at.iter().filter(|place| *place != "/productGroup") {
            let (parent, key) = place.rsplit_once('/').expect("a pointer has a parent");
            let value = whole.pointer(place).expect("the place is there");
            let mut changed: Vec<Value> = instead_of(value)
                .into_iter()
                .map(|value| {
                    let mut document = whole.clone();
                    *document.pointer_mut(place).unwrap() = value;
                    document
                })
                .collect();
            let mut without = whole.clone();
            if let Some(Value::Object(fields)) = without.pointer_mut(parent) {
                fields.remove(key);
                changed.push(without);
            }
            for mut document in changed {
                let stated = document.pointer(place).cloned();
                // Before the law on batteries binds, and after its last date.
                for placed in [None, Some("2037-01-31")] {
                    if let Some(day) = placed {
                        place_on_the_market(&mut document, day);
                    }
                    let Ok(data) = serde_json::from_value::<ProductGroupData>(document.clone())
                    else {
                        continue;
                    };
                    if dpp_domain::validate_product_group_data(&data).is_err() {
                        continue;
                    }
                    asked += 1;
                    let placed = placed.map(|day| day.parse().expect("a date"));
                    if let Err(e) = ComplianceRegistry::compute(&host, &group, &data, placed) {
                        let stated: String = format!("{stated:?}").chars().take(60).collect();
                        let known = by_rule.iter().any(|(of, field)| {
                            *of == group
                                && place.starts_with(field)
                                && e.message.contains(&format!("{field}: "))
                        });
                        if !known {
                            refused.push(format!("{group} {place} = {stated}: {e}"));
                        }
                    }
                }
            }
        }
        eprintln!("{group}: {asked} documents in {} places", at.len());
        assert!(asked > at.len(), "{group}: hardly any document was valid");
    }
    refused.dedup();
    assert!(
        refused.is_empty(),
        "{}:\n{}",
        refused.len(),
        refused.join("\n")
    );
}

/// Regulation (EU) 2023/1542, Art. 8(2) and 8(3), on their first day and the day before, for
/// each kind of battery, at the minimum and just below it.
#[test]
fn the_law_on_recycled_content_starts_on_its_day_and_at_its_figure() {
    let (host, _dir) = node(&["battery"]);
    let (first, second) = ("2031-08-18", "2036-08-18");
    let (before_first, before_second) = ("2031-08-17", "2036-08-17");
    // Kind, capacity, metal, share, placed, and whether the law is broken.
    let cases = [
        ("ev", 60.0, "Cobalt", 16.0, first, false),
        ("ev", 60.0, "Cobalt", 15.99, first, true),
        ("ev", 60.0, "Cobalt", 15.99, before_first, false),
        ("ev", 60.0, "Cobalt", 25.99, before_second, false),
        ("ev", 60.0, "Cobalt", 25.99, second, true),
        ("ev", 60.0, "Cobalt", 26.0, second, false),
        (
            "starting-lighting-ignition",
            0.8,
            "Lead",
            84.99,
            first,
            true,
        ),
        (
            "starting-lighting-ignition",
            0.8,
            "Lead",
            85.0,
            second,
            false,
        ),
        // A cell of this chemistry has no lead, so nothing is owed for it.
        ("ev", 60.0, "Lead", 1.0, second, false),
        ("ev", 60.0, "Lithium", 5.99, first, true),
        ("ev", 60.0, "Lithium", 6.0, first, false),
        ("ev", 60.0, "Lithium", 11.99, second, true),
        ("ev", 60.0, "Nickel", 5.99, first, true),
        ("ev", 60.0, "Nickel", 14.99, second, true),
        ("ev", 60.0, "Nickel", 15.0, second, false),
        // Light means of transport come with the second date.
        ("lmt", 0.5, "Cobalt", 1.0, before_second, false),
        ("lmt", 0.5, "Cobalt", 1.0, second, true),
        // Exempt with exclusively external storage, which the data does not state.
        ("industrial", 60.0, "Cobalt", 1.0, second, false),
        ("starting-lighting-ignition", 0.8, "Lead", 50.0, first, true),
        ("portable", 0.05, "Cobalt", 1.0, second, false),
        // None at all is a share, and below every minimum.
        ("ev", 60.0, "Cobalt", 0.0, first, true),
        ("ev", 60.0, "Cobalt", 0.0, "9999-12-31", true),
        ("ev", 60.0, "Cobalt", 0.0, "1970-01-01", false),
    ];
    for (kind, capacity, metal, share, placed, broken) in cases {
        let data: ProductGroupData = serde_json::from_value(json!({
            "productGroup": "battery",
            "productIdentifier": { "scheme": "gs1", "gtin": "09506000134352" },
            "batteryType": kind,
            "batteryChemistry": if kind == "starting-lighting-ignition" { "lead-acid" } else { "NMC" },
            "nominalVoltageV": 48.0,
            "nominalCapacityAh": 20.0,
            "ratedCapacityKwh": capacity,
            format!("recycledContent{metal}Pct"): share,
        }))
        .expect("a battery");
        let result = assess(&host, "battery", &data, Some(placed));
        assert_eq!(
            result.compliance_status == ComplianceStatus::NonCompliant,
            broken,
            "{kind} of {capacity} kWh with {share} % {metal}, placed {placed}: {result:?}"
        );
    }
}

/// Requests come at the same time, and each has a plugin of its own to answer it.
#[test]
fn the_same_question_has_the_same_answer_when_many_ask_at_once() {
    let groups = product_groups();
    let (host, _dir) = node(&names(&groups));
    let ask = |group: &String| {
        let day = "2032-01-31";
        let data = data(group, |document| place_on_the_market(document, day));
        let mut result = assess(&host, group, &data, Some(day));
        result.assessed_at = Default::default();
        serde_json::to_value(result).expect("a determination")
    };
    let alone: Vec<Value> = groups.iter().map(ask).collect();
    std::thread::scope(|scope| {
        for _ in 0..8 {
            scope.spawn(|| {
                for _ in 0..5 {
                    assert_eq!(groups.iter().map(ask).collect::<Vec<_>>(), alone);
                }
            });
        }
    });
}
