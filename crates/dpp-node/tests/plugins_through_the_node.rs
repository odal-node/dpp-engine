//! What becomes of a product group plugin in the node an operator runs: installed, replaced,
//! refused, failing, and there again after a restart.
//!
//! The plugins here are made up, so that they can say and do what a test needs. The plugins
//! of a dpp-core checkout are in `core_plugins_through_the_node.rs`.

#![cfg(feature = "integration-tests")]

mod node_process;

use std::path::Path;
use std::time::{Duration, Instant};

use dpp_dal::test_harness::{TestPg, start_pg};
use dpp_plugin_host::support::{Does, Fake, NON_COMPLIANT, NOT_ASSESSED};
use ed25519_dalek::{Signer, SigningKey};
use node_process::{ADMIN_USER, Node, Settings};
use reqwest::multipart::{Form, Part};
use reqwest::{Method, StatusCode};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

const PLUGINS: &str = "/vault/api/v1/plugins";
const PASSPORTS: &str = "/vault/api/v1/dpp";

fn publisher() -> SigningKey {
    SigningKey::from_bytes(&[11; 32])
}

fn signed(by: &SigningKey, artifact: &[u8]) -> Vec<u8> {
    by.sign(&Sha256::digest(artifact)).to_bytes().to_vec()
}

/// A node that takes the plugins of [`publisher`] and keeps them in `plugins`.
fn settings(plugins: &Path) -> Settings<'static> {
    Settings {
        env: vec![
            ("PLUGINS_DIR", plugins.display().to_string()),
            (
                "PLUGIN_SIGNING_KEY",
                hex::encode(publisher().verifying_key().as_bytes()),
            ),
        ],
        ..Settings::default()
    }
}

async fn node(pg: &TestPg, plugins: &Path) -> Node {
    let node = Node::start_with(&pg.app_url, &pg.admin_url, settings(plugins)).await;
    node.state_the_operator().await;
    node
}

/// Send `form` as `odal plugin install` does.
async fn upload(node: &Node, form: Form) -> (StatusCode, Value) {
    let response = node
        .http
        .post(node.url(PLUGINS))
        .basic_auth(ADMIN_USER, Some(&node.admin_password))
        .multipart(form)
        .send()
        .await
        .expect("the request reaches the node");
    let status = response.status();
    let text = response.text().await.expect("an answer");
    (status, serde_json::from_str(&text).unwrap_or(text.into()))
}

fn form(file: &'static str, artifact: Vec<u8>, signature: Vec<u8>) -> Form {
    Form::new()
        .part("wasm", Part::bytes(artifact).file_name(file))
        .part("sig", Part::bytes(signature))
}

async fn install(node: &Node, plugin: &Fake<'_>) {
    let wasm = plugin.component();
    let signature = signed(&publisher(), &wasm);
    let form =
        form("plugin.wasm", wasm, signature).text("productGroup", plugin.product_group.to_owned());
    let (status, body) = upload(node, form).await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    assert_eq!(body["productGroup"], plugin.product_group);
    assert_eq!(body["abiVersion"], "2.0");
}

/// The least a battery that owes no passport states.
fn battery() -> Value {
    json!({
        "productGroup": "battery",
        "productIdentifier": { "scheme": "gs1", "gtin": "09506000134352" },
        "batteryType": "starting-lighting-ignition",
        "batteryChemistry": "lead-acid",
        "nominalVoltageV": 12.0,
        "nominalCapacityAh": 70.0,
    })
}

fn textile() -> Value {
    json!({
        "productGroup": "textile",
        "productIdentifier": { "scheme": "gs1", "gtin": "09506000134352" },
        "fibreComposition": [{ "fibre": "cotton", "pct": 100.0 }],
        "countryOfOrigin": "DE",
        "careInstructions": "30 °C",
        "chemicalComplianceStandard": "OEKO-TEX 100",
    })
}

async fn draft(node: &Node, serial: &str, data: Value) -> Value {
    let (status, body) = node
        .admin(
            Method::POST,
            PASSPORTS,
            Some(json!({
                "productName": serial,
                "manufacturer": { "name": "Example GmbH", "address": "Example Str. 1, Berlin" },
                "materials": [],
                "carrierSerial": serial,
                "productGroupData": data,
            })),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    body
}

fn path(passport: &Value) -> String {
    format!("{PASSPORTS}/{}", passport["id"].as_str().expect("an id"))
}

async fn publish(node: &Node, passport: &Value) -> (StatusCode, Value) {
    let publish = format!("{}/publish", path(passport));
    node.admin(Method::POST, &publish, None).await
}

fn judged_by(passport: &Value) -> &str {
    passport["complianceResult"]["rulesetVersion"]
        .as_str()
        .unwrap_or_default()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_plugin_judges_from_its_installation_on_and_never_what_is_published() {
    let pg = start_pg().await;
    let plugins = tempfile::tempdir().expect("a directory for the plugins");
    let first = node(&pg, plugins.path()).await;
    let before = draft(&first, "BEFORE", battery()).await;
    assert!(!judged_by(&before).starts_with("product-group-battery@"));

    install(&first, &Fake::battery(1.5)).await;
    let after = draft(&first, "AFTER", battery()).await;
    assert_eq!(judged_by(&after), "product-group-battery@1.2.3");
    // A draft from before is judged again when it is published, by the plugin of that day.
    let (status, published) = publish(&first, &before).await;
    assert!(status.is_success(), "{published}");
    assert_eq!(judged_by(&published), "product-group-battery@1.2.3");

    let stricter = Fake {
        version: "2.0.0",
        ..Fake::that(Does::Assess(NON_COMPLIANT, vec![], 1))
    };
    install(&first, &stricter).await;
    // What was signed says who judged it, and stays as it is.
    let (_, still) = first.admin(Method::GET, &path(&before), None).await;
    assert_eq!(still["complianceResult"], published["complianceResult"]);
    // A draft the plugin before let pass does not get past this one.
    let (status, refused) = publish(&first, &after).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{refused}");
    assert!(refused.to_string().contains("Something is wrong."));

    drop(first);
    let mut again = Node::spawn(&pg.app_url, settings(plugins.path()));
    again.wait_ready().await;
    let restarted = draft(&again, "RESTARTED", battery()).await;
    assert_eq!(judged_by(&restarted), "product-group-battery@2.0.0");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_plugin_that_must_not_run_is_refused_and_the_one_before_keeps_serving() {
    let pg = start_pg().await;
    let plugins = tempfile::tempdir().expect("a directory for the plugins");
    let node = node(&pg, plugins.path()).await;
    install(&node, &Fake::battery(1.5)).await;

    const FILE: &str = "product-group-battery.wasm";
    let ours = publisher();
    let good = Fake {
        version: "9.9.9",
        ..Fake::battery(9.0)
    }
    .component();
    let with = |artifact: Vec<u8>| {
        let signature = signed(&ours, &artifact);
        form(FILE, artifact, signature)
    };
    let other = |change: Fake<'static>| with(change.component());
    let refused = StatusCode::UNPROCESSABLE_ENTITY;
    let malformed = StatusCode::BAD_REQUEST;
    let cases = [
        (
            "signed by somebody else",
            form(
                FILE,
                good.clone(),
                signed(&SigningKey::from_bytes(&[12; 32]), &good),
            ),
            refused,
        ),
        (
            "the signature of another file",
            form(FILE, good.clone(), signed(&ours, b"other")),
            refused,
        ),
        (
            "no signature",
            form(FILE, good.clone(), Vec::new()),
            refused,
        ),
        ("nothing", with(Vec::new()), refused),
        (
            "no plugin at all",
            with(b"PK\x03\x04 a zip".to_vec()),
            refused,
        ),
        (
            "cut off halfway",
            with(good[..good.len() / 2].to_vec()),
            refused,
        ),
        ("a plain module", with(b"\0asm\x01\0\0\0".to_vec()), refused),
        (
            "a precompiled one",
            with(b"\x7fELF\x02\x01\x01".to_vec()),
            refused,
        ),
        (
            "for another contract",
            other(Fake {
                contract: "3.0.0",
                ..Fake::battery(9.0)
            }),
            refused,
        ),
        (
            "asks for something",
            other(Fake {
                imports: true,
                ..Fake::battery(9.0)
            }),
            refused,
        ),
        (
            "of another product group",
            other(Fake {
                product_group: "toy",
                ..Fake::battery(9.0)
            }),
            refused,
        ),
        (
            "a path for a product group",
            with(good.clone()).text("productGroup", "../battery"),
            refused,
        ),
        (
            "no part with the signature",
            Form::new().part("wasm", Part::bytes(good.clone()).file_name(FILE)),
            malformed,
        ),
        (
            "nothing that names the product group",
            Form::new()
                .part("wasm", Part::bytes(good.clone()))
                .part("sig", Part::bytes(signed(&ours, &good))),
            malformed,
        ),
    ];
    for (what, form, expected) in cases {
        let (status, body) = upload(&node, form).await;
        assert_eq!(status, expected, "{what}: {body}");
        let told = body["detail"].as_str().unwrap_or_default();
        assert!(!told.is_empty(), "{what}: {body}");
        assert!(
            !body
                .to_string()
                .contains(&plugins.path().display().to_string()),
            "{what}: names a path of the node: {body}"
        );
    }
    let unnamed = node
        .http
        .post(node.url(PLUGINS))
        .multipart(with(good.clone()))
        .send()
        .await
        .expect("an answer");
    assert_eq!(unnamed.status(), StatusCode::UNAUTHORIZED);

    let mut kept: Vec<String> = std::fs::read_dir(plugins.path())
        .expect("the plugins")
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    kept.sort();
    assert_eq!(kept, [FILE.to_owned(), format!("{FILE}.sig")]);
    let judged = draft(&node, "STILL-SERVING", battery()).await;
    assert_eq!(judged_by(&judged), "product-group-battery@1.2.3");
}

/// The node without the plugin would publish with no rules, so it does not start, and says
/// which file it is and why.
#[tokio::test(flavor = "multi_thread")]
async fn a_node_does_not_start_with_a_plugin_it_cannot_run() {
    let pg = start_pg().await;
    let ours = publisher();
    let good = Fake::battery(1.5).component();
    let toy = Fake {
        product_group: "toy",
        ..Fake::battery(1.5)
    }
    .component();
    let theirs = SigningKey::from_bytes(&[12; 32]);
    let cases = [
        (
            "product-group-battery.wasm",
            b"\0asm\x01\0\0\0".to_vec(),
            &ours,
            "Build it again",
        ),
        (
            "product-group-battery.cwasm",
            b"\x7fELF\x02".to_vec(),
            &ours,
            "signed `.wasm`",
        ),
        (
            "product-group-battery.cwasm",
            good.clone(),
            &ours,
            "signed `.wasm`",
        ),
        (
            "product-group-battery.wasm",
            toy,
            &ours,
            "serves `toy`, not `battery`",
        ),
        (
            "product-group-battery.wasm",
            good,
            &theirs,
            "failed to load",
        ),
    ];
    for (file, artifact, by, why) in cases {
        let plugins = tempfile::tempdir().expect("a directory for the plugins");
        std::fs::write(plugins.path().join(file), &artifact).unwrap();
        std::fs::write(
            plugins.path().join(format!("{file}.sig")),
            signed(by, &artifact),
        )
        .unwrap();
        let mut node = Node::spawn(&pg.app_url, settings(plugins.path()));
        let deadline = Instant::now() + Duration::from_secs(30);
        let status = loop {
            if let Some(status) = node.child.try_wait().expect("poll dpp-node") {
                break status;
            }
            assert!(
                Instant::now() < deadline,
                "{why}: still running\n{}",
                node.log()
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        };
        assert!(!status.success(), "{why}: {}", node.log());
        assert!(node.log().contains(why), "{why}: {}", node.log());
        assert!(node.log().contains(file), "{why}: {}", node.log());
    }
}

/// A plugin that fails costs a determination and not the node.
#[tokio::test(flavor = "multi_thread")]
async fn a_plugin_that_fails_leaves_the_node_and_the_other_product_groups_alone() {
    let pg = start_pg().await;
    let plugins = tempfile::tempdir().expect("a directory for the plugins");
    let node = node(&pg, plugins.path()).await;
    for (serial, does) in [
        ("LOOPS", Does::Loop),
        ("GROWS", Does::GrowMemory),
        ("REPEATS", Does::Repeat),
        ("FAILS", Does::Fail("no reason")),
        ("CONTRADICTS", Does::Assess(NOT_ASSESSED, vec![], 1)),
        (
            "NOT-A-NUMBER",
            Does::Assess(NOT_ASSESSED, vec![("co2e_score", f64::NAN)], 0),
        ),
    ] {
        install(&node, &Fake::that(does)).await;
        let made = draft(&node, serial, battery()).await;
        assert!(made["complianceResult"].is_null(), "{serial}: {made}");
        // A battery's obligation is live, so nothing is published unjudged.
        let (status, refused) = publish(&node, &made).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{serial}");
        assert!(
            refused
                .to_string()
                .contains("determination could not be made"),
            "{serial}: {refused}"
        );
        // Another product group does not notice.
        let other = draft(&node, &format!("{serial}-T"), textile()).await;
        let (status, body) = publish(&node, &other).await;
        assert!(status.is_success(), "{serial}: {body}");

        install(&node, &Fake::battery(1.5)).await;
        let (status, body) = publish(&node, &made).await;
        assert!(status.is_success(), "{serial}: {body}");
        assert_eq!(judged_by(&body), "product-group-battery@1.2.3");
    }

    // Where no obligation is live, a passport is published, and says that nobody judged it.
    install(
        &node,
        &Fake {
            product_group: "textile",
            ..Fake::that(Does::Fail("no reason"))
        },
    )
    .await;
    let made = draft(&node, "UNJUDGED", textile()).await;
    let (status, body) = publish(&node, &made).await;
    assert!(status.is_success(), "{body}");
    assert!(body["complianceResult"].is_null(), "{body}");
}

/// Two versions replace each other while passports are made and published.
#[tokio::test(flavor = "multi_thread")]
async fn a_plugin_replaced_under_load_loses_no_request() {
    let pg = start_pg().await;
    let plugins = tempfile::tempdir().expect("a directory for the plugins");
    let node = node(&pg, plugins.path()).await;
    let newer = || Fake {
        version: "2.0.0",
        ..Fake::battery(2.5)
    };
    install(&node, &Fake::battery(1.5)).await;

    let passports = futures::future::join_all((0..40).map(|n| {
        let node = &node;
        async move {
            let made = draft(node, &format!("LOAD-{n}"), battery()).await;
            let (status, body) = publish(node, &made).await;
            assert!(status.is_success(), "{body}");
            body
        }
    }));
    let swaps = async {
        for _ in 0..5 {
            install(&node, &newer()).await;
            install(&node, &Fake::battery(1.5)).await;
        }
    };
    let (passports, ()) = futures::future::join(passports, swaps).await;
    for passport in passports {
        // The verdict and the version that gave it belong together.
        let figure = &passport["complianceResult"]["co2eScore"];
        match judged_by(&passport) {
            "product-group-battery@1.2.3" => assert_eq!(figure, 1.5),
            "product-group-battery@2.0.0" => assert_eq!(figure, 2.5),
            other => panic!("judged by {other:?}: {passport}"),
        }
    }
}
