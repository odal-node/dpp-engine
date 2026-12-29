//! Every `odal` command, run by the real `odal` against a real node, in the order an
//! operator meets them: set the node up, bring products in, publish, correct, hand
//! over, end.
//!
//! The commands have tests of their own in `cli/tests`, against a stand-in that
//! answers what the test expects of a node. What only a real one can show is that the
//! two still agree. `odal passport publish` stopped after 20 drafts for as long as
//! every stand-in had fewer.
//!
//! It is three walks and not a test per command, because each step needs what the one
//! before it left, and a node takes seconds to start. One brings products in and
//! publishes them, one takes passports to their end, and one looks after the node. After
//! a step the node is asked what it holds, not `odal` what it did. Each walk ends by
//! holding the commands that ran against `odal --help`, so a command nobody added here
//! fails one of them.

#![cfg(feature = "integration-tests")]

mod node_process;
mod odal_cli;

use dpp_dal::test_harness::{TestPg, start_pg};
use node_process::{Node, Settings, printed};
use odal_cli::{Odal, bootstrap_args, is_in};
use reqwest::{Method, StatusCode};
use serde_json::{Value, json};

/// Commands that need what a test node does not have. Each says what.
const NOT_RUN: [(&str, &str); 3] = [
    ("up", "starts the Compose stack"),
    ("down", "stops the Compose stack"),
    ("update", "rebuilds or pulls the images"),
];

/// The commands the walk to a passport's end answers for, by the words they begin with.
const ENDINGS: [&str; 6] = [
    "passport eol",
    "passport export",
    "passport retire",
    "passport supersede",
    "passport suspend",
    "passport transfer",
];

/// Those of the walk that looks after the node. Every command in neither list belongs to
/// the walk that publishes.
const UPKEEP: [&str; 8] = [
    "credential",
    "key",
    "obligations",
    "product-group",
    "profile",
    "schema",
    "unsold-goods",
    "webhook",
];

/// A field the textile schema marks as able to hold personal data.
const FIELD: &str = "repairHistoryUrl";

/// The host in the node's DID.
const HOST: &str = "node.example";

struct Walk {
    node: Node,
    odal: Odal,
    key: String,
    _pg: TestPg,
}

impl Walk {
    /// A passport as the node holds it.
    async fn passport(&self, id: &str) -> Value {
        let path = format!("/vault/api/v1/dpp/{id}");
        let (status, body) = self
            .node
            .with_key(&self.key, Method::GET, &path, None)
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        body
    }

    async fn expect_status(&self, id: &str, status: &str) {
        let passport = self.passport(id).await;
        assert_eq!(passport["status"], status, "{passport}");
    }

    /// What the node lists at `path`.
    async fn list(&self, path: &str) -> Vec<Value> {
        let path = format!("/vault/api/v1/{path}");
        let (status, body) = self
            .node
            .with_key(&self.key, Method::GET, &path, None)
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        body.as_array().cloned().unwrap_or_else(|| panic!("{body}"))
    }

    /// The ids `odal passport list` gives for `filter`, newest first.
    fn listed(&self, filter: &[&str]) -> Vec<String> {
        let mut args = vec!["passport", "list", "--json"];
        args.extend(filter);
        let page: Value = serde_json::from_str(&self.odal.ok(&args)).expect("a JSON page");
        page["rows"]
            .as_array()
            .unwrap_or_else(|| panic!("no rows in {page}"))
            .iter()
            .map(|row| row["id"].as_str().expect("an id").to_owned())
            .collect()
    }

    /// The id of the passport called `name`.
    fn named(&self, name: &str) -> String {
        let ids = self.listed(&["--q", name]);
        assert_eq!(ids.len(), 1, "one passport called {name}");
        ids[0].clone()
    }

    fn import(&self, name: &str, body: &Value) -> String {
        let file = self.odal.file("import.json", body.to_string());
        self.odal.ok(&["passport", "import", &file]);
        self.named(name)
    }

    fn hand_over(&self, id: &str, reason: &str) {
        let did = format!("did:web:{HOST}");
        self.odal.ok(&[
            "passport",
            "transfer",
            "initiate",
            id,
            "--from-did",
            &did,
            "--from-name",
            "Operator Paths GmbH",
            "--from-role",
            "manufacturer",
            "--from-country",
            "DE",
            "--to-did",
            "did:web:recycler.example",
            "--to-name",
            "Nord Recycling GmbH",
            "--to-role",
            "recycler",
            "--to-country",
            "DE",
            "--reason",
            reason,
            "--notes",
            "Collected on Monday",
        ]);
    }

    /// Fail for each command that is this walk's own and that it did not run.
    fn ran_every_command(&self, is_its_own: impl Fn(&str) -> bool) {
        let every = self.odal.every_command();
        let ran = self.odal.has_run(&every);
        let missed: Vec<&String> = every
            .iter()
            .filter(|c| is_its_own(c) && !ran.contains(c))
            .filter(|c| !NOT_RUN.iter().any(|(n, _)| n == c))
            .collect();
        assert!(missed.is_empty(), "no step here runs {missed:?}");
    }
}

#[test]
fn a_port_is_claimed_by_one_test_at_a_time() {
    let (port, _claim) = (10_000..20_000)
        .find_map(|port| Some((port, node_process::claim(port)?)))
        .expect("a free port");
    assert!(node_process::claim(port).is_none(), "{port} claimed twice");
}

#[test]
fn a_subcommand_is_not_a_run_of_the_command_above_it() {
    let every = ["registry", "registry handle", "key"].map(str::to_owned);
    let command = |line| odal_cli::command_of(&every, line).map(String::as_str);
    assert_eq!(command("registry"), Some("registry"));
    assert_eq!(command("registry handle"), Some("registry handle"));
    assert_eq!(command("key create reader"), Some("key"));
    assert_eq!(command("keys"), None);
}

fn battery(name: &str, gtin: &str) -> Value {
    let mut body: Value = serde_json::from_str(include_str!(
        "../../../ops/demo/passports/06-battery-portable-nimh.json"
    ))
    .expect("the demo passport is JSON");
    body["productName"] = json!(name);
    body["productGroupData"]["productIdentifier"]["gtin"] = json!(gtin);
    body
}

#[tokio::test(flavor = "multi_thread")]
async fn products_are_brought_in_and_published_by_command() {
    let walk = set_up().await;
    let first = bring_products_in(&walk).await;
    publish(&walk, &first).await;
    prove(&walk, &first).await;
    correct(&walk, &first).await;
    erase(&walk).await;
    what_this_node_refuses(&walk, &first);
    walk.ran_every_command(|c| !is_in(&ENDINGS, c) && !is_in(&UPKEEP, c));
}

#[tokio::test(flavor = "multi_thread")]
async fn passports_come_to_their_end_by_command() {
    let walk = set_up().await;
    let sold = walk.import("Walk Battery", &battery("Walk Battery", "09590000000069"));
    walk.odal.ok(&["passport", "publish", &sold]);
    withdraw_and_return(&walk, &sold).await;
    hand_over_and_end(&walk, &sold).await;
    replace_and_export(&walk).await;
    walk.ran_every_command(|c| is_in(&ENDINGS, c));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_node_is_looked_after_by_command() {
    let walk = set_up().await;
    administer(&walk).await;
    record_a_discard(&walk).await;
    ask_what_the_node_knows(&walk);
    walk.ran_every_command(|c| is_in(&UPKEEP, c));
}

/// From nothing to a node that may publish a battery.
async fn set_up() -> Walk {
    let pg = start_pg().await;
    // Named as a deployment is, by a public host: a handover to or from an address
    // nobody else can reach is refused.
    let settings = Settings {
        env: vec![("DID_WEB_BASE_URL", format!("https://{HOST}"))],
        ..Settings::default()
    };
    let node = Node::start_with(&pg.app_url, &pg.admin_url, settings).await;
    let odal = Odal::new(&node.admin_password);
    odal.init(&node.base);

    // No resolver runs here, and `status` has to say so and not only print it.
    let status = odal.refused(&["status"]);
    assert!(
        status.contains("vault") && status.contains("resolver"),
        "{status}"
    );

    odal.ok(&bootstrap_args());
    let key = odal.saved_key();
    let walk = Walk {
        node,
        odal,
        key,
        _pg: pg,
    };
    let odal = &walk.odal;
    assert!(odal.ok(&["whoami"]).contains("admin"));

    odal.ok(&[
        "operator",
        "set",
        "--trade-name",
        "Paths",
        "--responsible-role",
        "manufacturer",
        "--responsible-basis",
        "marketSurveillanceArt4",
    ]);
    let operator = odal.ok(&["operator", "show"]);
    assert!(
        operator.contains("Paths") && operator.contains("marketSurveillanceArt4"),
        "{operator}"
    );

    for (name, value) in [
        ("Old Plant", "4012345000009"),
        ("New Plant", "4012345000016"),
    ] {
        odal.ok(&[
            "facility",
            "add",
            "--name",
            name,
            "--value",
            value,
            "--country",
            "DE",
        ]);
    }
    let facilities = walk.list("facilities").await;
    let id_of = |rows: &[Value], key: &str, value: &str| {
        let row = rows.iter().find(|r| r[key] == value);
        row.unwrap_or_else(|| panic!("{value} in {rows:?}"))["id"]
            .as_str()
            .unwrap()
            .to_owned()
    };
    let (old, new) = (
        id_of(&facilities, "name", "Old Plant"),
        id_of(&facilities, "name", "New Plant"),
    );
    odal.ok(&["facility", "set-default", &new]);
    odal.ok(&["facility", "remove", &old]);
    let listed = odal.ok(&["facility", "list"]);
    assert!(
        listed.contains("New Plant") && !listed.contains("Old Plant"),
        "{listed}"
    );
    assert!(!odal.ok(&["facility", "audit", &old]).trim().is_empty());

    odal.ok(&[
        "operator-id",
        "add",
        "--scheme",
        "duns",
        "--value",
        "150483782",
    ]);
    odal.ok(&[
        "operator-id",
        "add",
        "--scheme",
        "lei",
        "--value",
        "529900T8BM49AURSDO55",
    ]);
    let ids = walk.list("operator-identifiers").await;
    let (duns, lei) = (id_of(&ids, "scheme", "duns"), id_of(&ids, "scheme", "lei"));
    odal.ok(&["operator-id", "set-primary", &lei]);
    odal.ok(&["operator-id", "remove", &duns]);
    let listed = odal.ok(&["operator-id", "list"]);
    assert!(
        listed.contains("529900T8BM49AURSDO55") && !listed.contains("150483782"),
        "{listed}"
    );
    assert!(!odal.ok(&["operator-id", "audit", &duns]).trim().is_empty());
    walk
}

/// The three ways in: our own template, a JSON body, and a file with a bad row.
async fn bring_products_in(walk: &Walk) -> String {
    let odal = &walk.odal;
    odal.ok(&["template", "textile", "-o", "textile.csv"]);
    odal.ok(&[
        "passport",
        "import",
        "textile.csv",
        "--product-group",
        "textile",
    ]);
    let from_template = walk.listed(&["--status", "draft"]);
    assert!(!from_template.is_empty(), "the template's own rows import");

    let body = battery("Walk Battery", "09590000000069");
    let file = odal.file("battery.json", body.to_string());
    odal.ok(&["passport", "validate", &file]);
    assert_eq!(
        walk.listed(&["--status", "draft"]),
        from_template,
        "a dry run stores nothing"
    );
    let id = walk.import("Walk Battery", &body);

    let half_bad = json!([battery("Good Row", "09590000000076"), { "productName": "Bad Row" }]);
    let file = odal.file("half-bad.json", half_bad.to_string());
    let said = odal.refused(&["passport", "import", &file]);
    assert!(said.contains("1 records failed"), "{said}");
    walk.named("Good Row");

    change_a_draft(walk, &id).await;
    hold_personal_data(walk, &from_template[0]).await;

    odal.ok(&["passport", "validate"]);
    let lint = odal.ok(&["passport", "lint", &id]);
    assert!(lint.contains("Publish readiness: ready"), "{lint}");
    id
}

async fn change_a_draft(walk: &Walk, id: &str) {
    let odal = &walk.odal;
    let before = walk.passport(id).await["repairabilityScore"].clone();
    let change = odal.file("change.json", r#"{"repairabilityScore":7.5}"#);
    odal.ok(&["passport", "update", id, "--patch", &change]);
    let after = walk.passport(id).await["repairabilityScore"].clone();
    assert_eq!(after["overall"], 7.5, "{after}");
    assert!(odal.ok(&["passport", "show", id]).contains("Walk Battery"));
    let whole: Value =
        serde_json::from_str(&odal.ok(&["passport", "show", id, "--json"])).expect("JSON");
    assert_eq!(whole, walk.passport(id).await);

    // The node answers 200 to this as well, and changes nothing.
    let change = odal.file("change.json", r#"{"batchId":"ANOTHER"}"#);
    let said = odal.refused(&["passport", "update", id, "--patch", &change]);
    assert!(said.contains("batchId"), "{said}");

    let versions = odal.ok(&["passport", "versions", id, "--json"]);
    let versions: Value = serde_json::from_str(&versions).expect("JSON");
    let earlier = &versions[0]["doc"];
    assert_eq!(earlier["repairabilityScore"], before, "{earlier}");
}

/// The record a passport names, made while it is a draft.
async fn hold_personal_data(walk: &Walk, id: &str) {
    let odal = &walk.odal;
    let content = odal.file("content.json", r#""https://repairs.example/log/42""#);
    odal.ok(&[
        "personal-data",
        "add",
        id,
        "--field",
        FIELD,
        "--basis",
        "consent",
        "--file",
        &content,
    ]);
    let stated = &walk.passport(id).await["personalData"][FIELD];
    assert_eq!(stated["held"], "outside", "{stated}");
    assert_eq!(stated["lawfulBasis"], "consent");
    let listed = odal.ok(&["personal-data", "list", id]);
    assert!(
        listed.contains(stated["record"].as_str().expect("a record")),
        "{listed}"
    );
}

/// Consent withdrawn once the passport is out, when nothing in it can change.
async fn erase(walk: &Walk) {
    let odal = &walk.odal;
    for id in walk.listed(&["--status", "active"]) {
        let stated = walk.passport(&id).await["personalData"][FIELD].clone();
        let Some(record) = stated["record"].as_str() else {
            continue;
        };
        odal.ok(&["personal-data", "erase", record]);
        let listed = odal.ok(&["personal-data", "list", &id]);
        assert!(listed.contains("erased"), "{listed}");
        assert_eq!(walk.passport(&id).await["personalData"][FIELD], stated);
        return;
    }
    panic!("no published passport names a record");
}

async fn publish(walk: &Walk, first: &str) {
    let odal = &walk.odal;
    odal.ok(&["passport", "publish", first]);
    walk.expect_status(first, "active").await;
    // And every other draft at once.
    odal.ok(&["passport", "publish"]);
    assert!(walk.listed(&["--status", "draft"]).is_empty());

    let found = odal.ok(&[
        "passport",
        "find",
        "--product-group",
        "battery",
        "--identifier",
        "09590000000069",
        "--batch",
        "ODL-PORT-2026-0342",
    ]);
    assert!(found.contains(first), "{found}");
    let history = odal.ok(&["passport", "history", first]);
    assert!(
        history.contains("created") && history.contains("published"),
        "{history}"
    );
    odal.ok(&["passport", "tree", first]);
    odal.ok(&["passport", "stats", first]);
    odal.ok(&["stats"]);
    odal.ok(&["seal", "status"]);
    odal.ok(&["seal", "status", first]);
    odal.ok(&["registry"]);
    odal.ok(&["registry", first]);
}

/// The dossier `odal` writes is one the node and `odal` itself both accept, and one
/// that was changed is one neither does.
async fn prove(walk: &Walk, id: &str) {
    let odal = &walk.odal;
    odal.ok(&["passport", "evidence", id, "-o", "./dossier.json"]);
    odal.ok(&["verify", "./dossier.json"]);
    // Without the node somebody has to say what its key is.
    let did_url = walk.node.url("/.well-known/did.json");
    let offline = ["verify", "./dossier.json", "--offline"];
    odal.ok(&[&offline[..], &["--did-url", &did_url]].concat());
    let said = odal.run(&offline);
    assert_eq!(said.status.code(), Some(3), "{}", printed(&said));
    // Under a bare name it goes where exports go, and is found there again.
    odal.ok(&["passport", "evidence", id, "-o", "bare.json"]);
    odal.ok(&["verify", "bare.json"]);
    let record: Value = serde_json::from_str(&odal.read("./dossier.json")).expect("JSON");
    odal.ok(&[
        "verify",
        record["id"].as_str().expect("the stored dossier's id"),
    ]);

    let forged = odal
        .read("./dossier.json")
        .replace("Walk Battery", "Talk Battery");
    let forged = odal.file("forged.json", forged);
    for how in [&["verify", &forged][..], &["verify", &forged, "--offline"]] {
        assert_eq!(
            odal.run(how).status.code(),
            Some(1),
            "{}",
            printed(&odal.run(how))
        );
    }
}

async fn correct(walk: &Walk, id: &str) {
    let patch = walk
        .odal
        .file("patch.json", r#"{"productName":"Walk Battery Mk2"}"#);
    let said = walk.odal.ok(&[
        "passport",
        "amend",
        id,
        "--patch",
        &patch,
        "--reason",
        "wrong name",
        "--json",
    ]);
    let said: Value = serde_json::from_str(&said).expect("JSON");
    let successor = said["successor"]
        .as_str()
        .expect("the successor's id")
        .to_owned();
    walk.expect_status(id, "superseded").await;
    let corrected = walk.passport(&successor).await;
    assert_eq!(corrected["status"], "active", "{corrected}");
    assert_eq!(corrected["productName"], "Walk Battery Mk2");
    // Only what the correction names has changed.
    assert_eq!(
        corrected["productGroupData"],
        walk.passport(id).await["productGroupData"]
    );
}

async fn withdraw_and_return(walk: &Walk, id: &str) {
    walk.odal.ok(&["passport", "suspend", id]);
    walk.expect_status(id, "suspended").await;
    walk.odal.ok(&["passport", "publish", id]);
    walk.expect_status(id, "active").await;

    // A battery's record is kept for years, and the refusal says until when.
    let said = walk.odal.refused(&["passport", "retire", id]);
    let until = walk.passport(id).await["retentionUntil"].as_str().unwrap()[..10].to_owned();
    assert!(said.contains(&until), "until {until}: {said}");
    walk.expect_status(id, "active").await;
}

async fn hand_over_and_end(walk: &Walk, id: &str) {
    let odal = &walk.odal;
    walk.hand_over(id, "sale");
    odal.ok(&["passport", "transfer", "reject", id]);
    walk.hand_over(id, "sale");
    odal.ok(&["passport", "transfer", "cancel", id]);

    let early = odal.refused(&["passport", "eol", id, "--reason", "recycled"]);
    assert!(early.contains("wasteHandover"), "{early}");
    walk.hand_over(id, "wasteHandover");
    odal.ok(&["passport", "transfer", "accept", id]);
    odal.ok(&[
        "passport", "eol", id, "--reason", "recycled", "--notes", "Shredded",
    ]);
    walk.expect_status(id, "deactivated").await;
}

/// A successor made on its own, and everything the node holds in a file.
async fn replace_and_export(walk: &Walk) {
    let odal = &walk.odal;
    let old = walk.import("Old Model", &battery("Old Model", "09590000000076"));
    odal.ok(&["passport", "publish", &old]);
    let mut body = battery("Replacement", "09590000000076");
    body["supersedesId"] = json!(old);
    let new = walk.import("Replacement", &body);
    odal.ok(&["passport", "publish", &new]);
    odal.ok(&[
        "passport",
        "supersede",
        &old,
        "--superseded-by",
        &new,
        "--reason",
        "new model",
    ]);
    walk.expect_status(&old, "superseded").await;

    let all = walk.listed(&["--limit", "100"]);
    odal.ok(&["passport", "export", "-o", "./all.json"]);
    let exported: Value = serde_json::from_str(&odal.read("./all.json")).expect("JSON");
    assert_eq!(exported.as_array().map(Vec::len), Some(all.len()));
    odal.ok(&[
        "passport",
        "export",
        "--format",
        "csv",
        "--status",
        "superseded",
        "-o",
        "./old.csv",
    ]);
    assert_eq!(
        odal.read("./old.csv").lines().count(),
        2,
        "a header and one passport"
    );
}

async fn administer(walk: &Walk) {
    let odal = &walk.odal;
    // A key that may only read cannot publish, and going back to the old one works.
    odal.ok(&["key", "create", "reader", "--scope", "read", "--use"]);
    let reader = odal.saved_key();
    let said = odal.refused(&["webhook", "list"]);
    assert!(said.contains("admin-scoped"), "{said}");
    odal.ok(&["key", "use", &walk.key]);
    assert_eq!(odal.saved_key(), walk.key);
    odal.ok(&["key", "list"]);
    let keys = walk.list("api-keys").await;
    let id = keys.iter().find(|k| k["name"] == "reader").expect("listed")["id"].clone();
    odal.ok(&["key", "revoke", id.as_str().unwrap()]);
    let (status, _) = walk
        .node
        .with_key(&reader, Method::GET, "/vault/api/v1/dpps", None)
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    odal.ok(&[
        "webhook",
        "add",
        "https://receiver.example/hook",
        "--events",
        "dpp.passport.published",
        "--description",
        "ERP",
    ]);
    let hooks = walk.list("webhooks").await;
    let id = hooks[0]["id"].as_str().expect("an id");
    assert!(odal.ok(&["webhook", "list"]).contains("receiver.example"));
    odal.ok(&["webhook", "test", id]);
    odal.ok(&["webhook", "remove", id]);
    assert_eq!(walk.list("webhooks").await[0]["active"], false);

    let issued = odal.ok(&[
        "credential",
        "issue",
        "did:web:repairs.example",
        "--name",
        "Repairs Ltd",
        "--country",
        "DE",
        "--product-groups",
        "battery",
        "--valid-for-days",
        "7",
    ]);
    assert!(issued.contains("did:web:repairs.example"), "{issued}");

    odal.ok(&["key", "rotate", "--algorithm", "es256"]);
    let (_, did) = walk
        .node
        .admin(Method::GET, "/.well-known/did.json", None)
        .await;
    let methods = did["verificationMethod"].as_array().map(Vec::len);
    assert_eq!(
        methods,
        Some(2),
        "the new key beside the archived one: {did}"
    );

    odal.ok(&["profile", "create", "spare", "--node-url", &walk.node.base]);
    odal.ok(&["profile", "use", "spare"]);
    assert!(odal.ok(&["profile", "show"]).contains("spare"));
    odal.ok(&["profile", "use", "default"]);
    odal.ok(&["profile", "rename", "spare", "other"]);
    odal.ok(&["profile", "remove", "other"]);
    let profiles = odal.ok(&["profile", "list"]);
    assert!(
        profiles.contains("default") && !profiles.contains("other"),
        "{profiles}"
    );
}

async fn record_a_discard(walk: &Walk) {
    let odal = &walk.odal;
    let record = json!({
        "discardedOn": "2026-08-01",
        "cnCodes": ["420300"],
        "description": "Jackets, unsold season stock",
        "units": { "value": 1240 },
        "weight": { "grams": 860500 },
        "packagingIncluded": false,
        "treatment": "recycling",
        "receiver": { "name": "Nord Recycling GmbH" },
        "reason": "damagedOrContaminated"
    });
    let file = odal.file("discard.json", record.to_string());
    odal.ok(&["unsold-goods", "record", &file]);
    let year = ["--start", "2026-01-01", "--end", "2026-12-31"];
    let listed = odal.ok(&[&["unsold-goods", "list", "--json"][..], &year].concat());
    let listed: Value = serde_json::from_str(&listed).expect("JSON");
    let id = listed[0]["id"]
        .as_str()
        .unwrap_or_else(|| panic!("no id in {listed}"));
    let note = odal.file("note.pdf", "%PDF-1.4 delivery note");
    odal.ok(&[
        "unsold-goods",
        "attach",
        id,
        "--kind",
        "deliveryDocumentation",
        "--file",
        &note,
    ]);
    odal.ok(&["unsold-goods", "missing", id]);

    let header = json!({
        "entity": {
            "name": "Operator Paths GmbH",
            "identifier": { "type": "euid", "value": "DE-TEST-123" },
            "scope": { "type": "standalone" }
        },
        "lineDescriptions": [{ "cnCategories": ["42"], "description": "Clothing" }],
        "measuresTaken": "Repair and resale options were prioritised.",
        "measuresPlanned": "Forecast demand more closely."
    });
    let header = odal.file("disclosure.json", header.to_string());
    let disclosure = ["unsold-goods", "disclosure"];
    let of_the_year = [
        "--financial-year-start",
        "2026-01-01",
        "--financial-year-end",
        "2026-12-31",
        "--input",
        &header,
    ];
    let draft = odal.ok(&[&disclosure[..], &["draft", "--json"], &of_the_year].concat());
    let draft: Value = serde_json::from_str(&draft).expect("JSON");
    let lines = draft["report"]["lines"].as_array().map(Vec::len);
    assert_eq!(lines, Some(1), "{draft}");
    let published = odal.ok(&[&disclosure[..], &["publish"], &of_the_year].concat());
    assert!(
        published.contains("Published version 1 (report)"),
        "{published}"
    );
    let versions = odal.ok(&[&disclosure[..], &["list"]].concat());
    assert!(versions.contains("1 version(s)."), "{versions}");

    let period = ["--from", "2026-01-01", "--to", "2026-12-31"];
    let export = ["unsold-goods", "export", "--out", "discards.zip"];
    odal.ok(&[&export[..], &period].concat());
    let archive = std::fs::read(odal.home.path().join("discards.zip")).expect("the archive");
    assert!(archive.starts_with(b"PK"), "not a ZIP archive");

    // The year was published just now, so its documents are kept for years.
    let erasable = odal.ok(&["unsold-goods", "erasable"]);
    assert!(erasable.contains("No evidence files are"), "{erasable}");
    let note = "a".repeat(64);
    let erased = odal.ok(&["unsold-goods", "erase", &note, "--yes"]);
    assert!(erased.contains(&format!("Kept {note}")), "{erased}");
}

fn ask_what_the_node_knows(walk: &Walk) {
    let odal = &walk.odal;
    let coming = odal.ok(&["obligations", "--from", "2027-01-01", "--to", "2027-12-31"]);
    assert!(
        coming.contains("2027-02-18") && coming.contains("battery"),
        "{coming}"
    );
    assert!(odal.ok(&["product-group", "list"]).contains("battery"));
    odal.ok(&["product-group", "show", "battery"]);
    assert!(odal.ok(&["schema", "list"]).contains("textile"));
    odal.ok(&["schema", "show", "battery", "-o", "schema.json"]);
    let schema: Value = serde_json::from_str(&odal.read("schema.json")).expect("JSON");
    assert!(schema.is_object());
    odal.ok(&["schema", "check"]);
}

/// What this node was not set up for. Each is refused with the reason and a failing
/// exit code, never reported as done.
fn what_this_node_refuses(walk: &Walk, id: &str) {
    let odal = &walk.odal;
    let plugin = odal.file("plugin.wasm", "\0asm");
    odal.file("plugin.wasm.sig", "not a signature");
    const HANDLE: &str = "0199a3c2-7b10-7e4a-9c3d-2f1e8b6a5d40";
    let refusals: [(&[&str], &str); 5] = [
        (
            &["registry", "handle", id, HANDLE],
            "has not accepted this passport's submission yet",
        ),
        (
            &["registry", "abandon", id, "--reason", "never accepted"],
            "has not tried this registration yet",
        ),
        (&["seal", "repair", id], "This passport carries no seal"),
        (&["ruleset", "reload"], "no signed ruleset channel"),
        (&["plugin", "install", &plugin], "plugin rejected"),
    ];
    let other: Vec<String> = refusals
        .iter()
        .map(|(args, reason)| (args, reason, odal.refused(args)))
        .filter(|(_, reason, said)| !said.contains(*reason))
        .map(|(args, reason, said)| format!("{args:?} did not say {reason:?}: {said}"))
        .collect();
    assert!(other.is_empty(), "{}", other.join("\n"));

    // A passport is not a snapshot: it carries no bound, so none is proven.
    let copy = odal.file("snapshot.json", r#"{"id":"x"}"#);
    let did_url = walk.node.url("/.well-known/did.json");
    let checked = odal.run(&["snapshot", "verify", &copy, "--did-url", &did_url]);
    assert_eq!(checked.status.code(), Some(1), "{}", printed(&checked));
}
