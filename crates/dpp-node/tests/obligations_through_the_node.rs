//! The obligation calendar as an operator meets it: through the `dpp-node` binary,
//! started with the variables a deployment sets.
//!
//! The parts have tests of their own. What only the binary can show is that `main`
//! puts them together: that the notice pass is started by its switch and by nothing
//! else, and that the calendar the route reads is the one laid over the signed
//! ruleset the node was given.

#![cfg(feature = "integration-tests")]

mod node_process;

use std::time::{Duration, Instant};

use dpp_dal::pg::PgWebhookRepo;
use dpp_dal::test_harness::{TestPg, start_pg, temp_keystore_passphrase};
use dpp_domain::{DateBasis, ObligationCalendar};
use dpp_types::{CreateWebhookRequest, WebhookSubscriptionStore};
use node_process::{Node, Settings};
use reqwest::{Method, StatusCode};
use serde_json::json;

/// What a node has announced, as its database holds it.
#[derive(Debug, Default, PartialEq, Eq)]
struct Announced {
    /// A pass writes this on its first run, whether or not a notice is due.
    passes_begun: i64,
    notices: i64,
    deliveries: i64,
}

async fn announced(pg: &TestPg) -> Announced {
    let count = async |table: &'static str| -> i64 {
        sqlx::query_scalar(sqlx::AssertSqlSafe(format!("SELECT count(*) FROM {table}")))
            .fetch_one(pg.dal.pool())
            .await
            .expect("count rows")
    };
    Announced {
        passes_begun: count("odal.obligation_notice_state").await,
        notices: count("odal.obligation_notice").await,
        deliveries: count("odal.webhook_delivery").await,
    }
}

/// A receiver for every event, so an announced notice is queued for delivery.
async fn subscribe_to_everything(pg: &TestPg) {
    PgWebhookRepo::new(pg.dal.clone())
        .create(
            &CreateWebhookRequest {
                url: "https://receiver.example/hook".into(),
                events: vec!["*".into()],
                description: None,
            },
            // A fresh secret per run: no secret is written into the source, tests
            // included.
            &format!("whsec_{}", uuid::Uuid::now_v7().simple()),
        )
        .await
        .expect("create subscription");
}

/// Lead times that put a notice of the next dated obligation on today, whatever day
/// the test runs, and on tomorrow, in case midnight falls before the pass.
fn lead_days_due_today() -> String {
    let today = chrono::Utc::now().date_naive();
    let ahead = ObligationCalendar::new()
        .events()
        .iter()
        .filter(|event| event.basis == DateBasis::Sourced)
        .map(|event| (event.date - today).num_days())
        .filter(|days| *days > 2)
        .min()
        .expect("the calendar holds a sourced date ahead, or there is nothing to announce");
    format!("{ahead},{}", ahead - 1)
}

/// **A node with the switch off announces nothing.**
///
/// Two nodes alike in everything but `OBLIGATION_NOTICES`, each on its own database,
/// with a notice due today and a receiver subscribed. The one that announces is the
/// clock: the silent one started before it, so once a pass has run there, one would
/// have run here too.
#[tokio::test(flavor = "multi_thread")]
async fn a_node_with_the_switch_off_announces_nothing() {
    let (silent_pg, announcing_pg) = tokio::join!(start_pg(), start_pg());
    subscribe_to_everything(&silent_pg).await;
    subscribe_to_everything(&announcing_pg).await;
    let lead_days = ("OBLIGATION_NOTICE_LEAD_DAYS", lead_days_due_today());

    let _silent = Node::start_with(
        &silent_pg.app_url,
        &silent_pg.admin_url,
        Settings {
            env: vec![lead_days.clone()],
            ..Settings::default()
        },
    )
    .await;
    let announcing = Node::start_with(
        &announcing_pg.app_url,
        &announcing_pg.admin_url,
        Settings {
            env: vec![lead_days, ("OBLIGATION_NOTICES", "on".to_owned())],
            ..Settings::default()
        },
    )
    .await;

    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        let so_far = announced(&announcing_pg).await;
        if so_far.passes_begun > 0 && so_far.notices > 0 && so_far.deliveries > 0 {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "the node with the switch on announced nothing within 60s ({so_far:?}), so it \
             cannot say how long the other one had:\n{}",
            announcing.log()
        );
        tokio::time::sleep(Duration::from_millis(250)).await;
    }

    assert_eq!(
        announced(&silent_pg).await,
        Announced::default(),
        "a node that was not asked to announce anything did"
    );
}

/// **A date a signed ruleset offers against the build's own is reported by the
/// route.** The build keeps its date, and says which one it overruled and where that
/// came from.
#[tokio::test(flavor = "multi_thread")]
async fn a_date_the_build_overrules_reaches_the_obligations_route_as_a_conflict() {
    const OBLIGATION: &str = "battery.due-diligence-report";
    const VERSION: &str = "2026-Q4.1";

    // A throwaway publisher: the node pins the public half of its key.
    let (key_dir, passphrase) = temp_keystore_passphrase();
    let publisher =
        dpp_crypto::keystore::KeyStore::create(key_dir.path().join("publisher.enc"), &passphrase)
            .expect("create the publisher's key store");
    let key = publisher.generate_key("publisher").expect("generate a key");
    let bundle = dpp_node::infra::ruleset::sign_bundle(
        &publisher,
        "publisher",
        VERSION,
        chrono::Utc::now() - chrono::Duration::days(1),
        vec![],
        std::collections::BTreeMap::new(),
        json!({ "obligations": [{
            "id": OBLIGATION,
            "date": "2027-09-01",
            "kind": "contentRequirement",
            "citation": "moved by a bundle",
            "summary": "moved by a bundle",
            "productGroup": "battery",
            "categories": [],
            "basis": "sourced",
        }]}),
    )
    .expect("sign the bundle");
    let bundle_path = key_dir.path().join("ruleset.json");
    std::fs::write(
        &bundle_path,
        serde_json::to_vec(&bundle).expect("serialise the bundle"),
    )
    .expect("write the bundle");

    let pg = start_pg().await;
    let node = Node::start_with(
        &pg.app_url,
        &pg.admin_url,
        Settings {
            env: vec![
                ("RULESET_BUNDLE_PATH", bundle_path.display().to_string()),
                (
                    "RULESET_PUBLISHER_PUBKEY",
                    base64::Engine::encode(
                        &base64::engine::general_purpose::URL_SAFE_NO_PAD,
                        key.public_key().as_bytes(),
                    ),
                ),
            ],
            ..Settings::default()
        },
    )
    .await;

    let (status, body) = node
        .admin(
            Method::GET,
            "/vault/api/v1/obligations?from=2027-08-01&to=2027-09-30",
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");

    let conflicts = body["conflicts"].as_array().expect("conflicts is a list");
    assert_eq!(conflicts.len(), 1, "{body}\n{}", node.log());
    assert_eq!(conflicts[0]["id"], OBLIGATION);
    assert_eq!(conflicts[0]["buildDate"], "2027-08-18");
    assert_eq!(conflicts[0]["bundleDate"], "2027-09-01");
    assert_eq!(conflicts[0]["bundle"]["bundleVersion"], VERSION);

    let dates: Vec<&str> = body["events"]
        .as_array()
        .expect("events is a list")
        .iter()
        .filter(|event| event["id"] == OBLIGATION)
        .filter_map(|event| event["date"].as_str())
        .collect();
    assert_eq!(
        dates,
        ["2027-08-18"],
        "the build's own date is the one held"
    );
}
