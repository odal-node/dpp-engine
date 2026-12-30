//! A passport's whole life from the menu alone: a person sets a node up, makes and
//! imports products, publishes, corrects, hands over and ends them, and looks after the
//! node, without typing one `odal` command. Three walks, each on a machine `odal` never
//! ran on.
//!
//! The menu calls the same code as the commands, and those are run against a real node
//! by `odal_flow.rs`. What only this shows is that a person gets there: that the menu
//! offers the step in the state the passport is in, asks for everything the node wants,
//! and does what it says. A passport whose operator had not stated who is responsible
//! could not be published from the menu at all, and nothing noticed.
//!
//! The console names the command behind everything it does. Each walk ends by holding
//! those against `odal --help`, so a command the menu does not reach fails one of them.

#![cfg(all(unix, feature = "integration-tests"))]

mod node_process;
mod odal_cli;

use dpp_dal::test_harness::{TestPg, start_pg};
use node_process::{ADMIN_USER, Node, Settings};
use odal_cli::{Odal, is_in, terminal::Console};
use reqwest::{Method, StatusCode};
use serde_json::{Value, json};

/// Commands this does not see the menu name, and why.
const NOT_IN_THE_MENU: [(&str, &str); 5] = [
    ("init", "the guided set-up does it"),
    ("bootstrap", "the guided set-up does it"),
    (
        "up",
        "in the menu; starts the Compose stack, which this node is not",
    ),
    ("down", "in the menu; stops the Compose stack"),
    ("update", "in the menu; rebuilds or pulls the images"),
];

/// The commands the walk to a passport's end answers for, by the words they begin with.
const ENDINGS: [&str; 11] = [
    "passport amend",
    "passport eol",
    "passport export",
    "passport find",
    "passport retire",
    "passport supersede",
    "passport suspend",
    "passport transfer",
    "passport validate",
    "personal-data erase",
    "stats",
];

/// Those of the walk that looks after the node. Every command in neither list belongs to
/// the walk that publishes.
const UPKEEP: [&str; 15] = [
    "credential",
    "facility",
    "key",
    "obligations",
    "operator-id",
    "plugin",
    "product-group",
    "profile",
    "ruleset",
    "schema",
    "snapshot",
    "status",
    "unsold-goods",
    "webhook",
    "whoami",
];

const HOST: &str = "node.example";

/// The top menu, and the one of passports.
const TOP: &str = "What would you like to do?";
const PASSPORTS: &str = "Passports — what would you like to do?";

/// The two products of the textile template.
const SHIRT: &str = "Organic Cotton T-Shirt";
const JACKET: &str = "Recycled Poly Fleece Jacket";

struct Person {
    console: Console,
    node: Node,
    odal: Odal,
    key: String,
    _pg: TestPg,
}

impl Person {
    async fn get(&self, path: &str) -> Value {
        let path = format!("/vault/api/v1/{path}");
        let (status, body) = self
            .node
            .with_key(&self.key, Method::GET, &path, None)
            .await;
        assert_eq!(status, StatusCode::OK, "{path}: {body}");
        body
    }

    /// The passport called `name` that is not superseded.
    async fn named(&self, name: &str) -> Value {
        let page = self.get("dpps?limit=100").await;
        let mut found = page["dpps"]
            .as_array()
            .expect("a page")
            .iter()
            .filter(|p| p["productName"] == name && p["status"] != "superseded");
        let one = found.next().unwrap_or_else(|| panic!("no {name}")).clone();
        assert!(found.next().is_none(), "more than one {name}");
        one
    }

    async fn expect(&self, name: &str, status: &str) -> Value {
        let passport = self.named(name).await;
        assert_eq!(passport["status"], status, "{passport}");
        passport
    }

    /// From the passports menu to the menu of the passport called `name`.
    fn open(&mut self, name: &str) {
        let c = &mut self.console;
        c.pick(PASSPORTS, "Browse / search");
        c.pick("Filter by status:", "all");
        c.answer("Search (product", name);
        c.pick("Passports", name);
    }

    /// From the menu of the passport called `name` back to the passports menu.
    fn close(&mut self, name: &str) {
        self.console.leave(&format!("{name}  ["));
        self.console.leave("Passports");
    }

    /// Fail for each command that is this walk's own and that the menu did not name.
    fn leaves_after_every_command(mut self, is_its_own: impl Fn(&str) -> bool) {
        let every = self.odal.every_command();
        let named = self.console.commands(&every);
        let missed: Vec<&String> = every
            .iter()
            .filter(|c| is_its_own(c) && !named.contains(*c))
            .filter(|c| !NOT_IN_THE_MENU.iter().any(|(n, _)| n == c))
            .collect();
        assert!(missed.is_empty(), "the menu does not reach {missed:?}");
        self.console.pick(TOP, "Quit");
        self.console.said("Goodbye");
        self.console.close();
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_person_brings_products_in_and_publishes_them() {
    let mut person = set_up().await;
    state_who_is_responsible(&mut person);
    // A battery is not published without these two. Adding them in the menu is part of
    // looking after the node.
    let gln = ["--value", "4012345000009", "--country", "DE"];
    let plant = ["facility", "add", "--default", "--name", "Plant"];
    person.odal.ok(&[&plant[..], &gln].concat());
    let lei = ["--scheme", "lei", "--value", "529900T8BM49AURSDO55"];
    person
        .odal
        .ok(&[&["operator-id", "add", "--primary"][..], &lei].concat());
    person.console.pick(TOP, "Passports");
    create_and_edit(&mut person).await;
    import(&mut person).await;
    publish_and_prove(&mut person).await;
    person.console.leave(PASSPORTS);
    person.leaves_after_every_command(|c| !is_in(&ENDINGS, c) && !is_in(&UPKEEP, c));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_person_takes_passports_to_their_end() {
    let mut person = set_up().await;
    publish_the_template(&person).await;
    person.console.pick(TOP, "Passports");
    correct(&mut person).await;
    hand_over_and_end(&mut person).await;
    suspend_and_erase(&mut person).await;
    replace(&mut person).await;
    ask_about_all(&mut person).await;
    person.console.leave(PASSPORTS);
    person.leaves_after_every_command(|c| is_in(&ENDINGS, c));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_person_looks_after_the_node() {
    let mut person = set_up().await;
    register_the_operator(&mut person).await;
    record_a_discard(&mut person).await;
    look_up_the_rules(&mut person);
    look_after_the_node(&mut person).await;
    person.leaves_after_every_command(|c| is_in(&UPKEEP, c));
}

/// The two products of our own template, one of them with personal data held outside it.
/// By command: what the menu does for this is the walk that publishes.
async fn publish_the_template(person: &Person) {
    let odal = &person.odal;
    odal.ok(&["template", "textile", "-o", "textile.csv"]);
    let import = ["passport", "import", "textile.csv"];
    odal.ok(&[&import[..], &["--product-group", "textile"]].concat());
    let jacket = person.expect(JACKET, "draft").await;
    let id = jacket["id"].as_str().expect("an id");
    let content = odal.file("content.json", r#""https://repairs.example/log/42""#);
    let field = ["--field", "repairHistoryUrl", "--basis", "consent"];
    let add = ["personal-data", "add", id, "--file", &content];
    odal.ok(&[&add[..], &field].concat());
    odal.ok(&["passport", "publish"]);
}

/// An installation whose node is not running.
fn without_a_node() -> Odal {
    let odal = Odal::new("wrong");
    odal.file(
        ".env",
        "NODE_PORT=1\nRESOLVER_PORT=1\nADMIN_USERNAME=admin\nADMIN_PASSWORD=wrong\n",
    );
    std::fs::create_dir(odal.home.path().join("docker")).expect("docker/");
    odal.file("docker/docker-compose.yml", "services: {}\n");
    odal
}

/// The set-up is for a node on this machine, and the profile can be for another.
#[test]
fn a_profile_for_another_node_is_moved_only_on_a_yes() {
    let odal = without_a_node();
    let node = "https://node.example.com";
    odal.ok(&["profile", "create", "prod", "--node-url", node]);
    let mut c = Console::open(&odal);
    c.enter("Point 'prod' at this machine");
    c.said("Nothing was changed");
    assert!(odal.ok(&["profile", "show"]).contains(node));

    // A yes is for the profile that was shown, not for one put there meanwhile.
    let other = "https://other.example.com";
    c.pick(TOP, "Setup / Reconfigure");
    c.said("This set-up is for a node on this machine");
    odal.ok(&["profile", "create", "prod", "--force", "--node-url", other]);
    c.yes("Point 'prod' at this machine");
    c.said("was changed while you were asked");
    assert!(odal.ok(&["profile", "show"]).contains(other));

    c.pick(TOP, "Setup / Reconfigure");
    c.yes("Point 'prod' at this machine");
    c.said("Using local node at http://localhost:1/");
    c.leave("tart services now?");
    c.pick(TOP, "Quit");
    c.said("Goodbye");
    c.close();
    assert!(!odal.ok(&["profile", "show"]).contains(other));
}

/// Nothing answers where the node should be. The menu used to come back without a word,
/// as if the set-up had worked.
#[test]
fn a_set_up_that_stops_says_why() {
    let odal = without_a_node();
    let mut c = Console::open(&odal);
    c.no("tart services now?");
    c.said("Set-up stopped: ");
    c.pick(TOP, "Setup / Reconfigure");
    c.leave("tart services now?");
    c.said("Set-up stopped. Choose Setup / Reconfigure");
    c.pick(TOP, "Quit");
    c.said("Goodbye");
    c.close();
}

/// A machine `odal` never ran on: the console begins with the guided set-up.
async fn set_up() -> Person {
    let pg = start_pg().await;
    let settings = Settings {
        env: vec![("DID_WEB_BASE_URL", format!("https://{HOST}"))],
        ..Settings::default()
    };
    let node = Node::start_with(&pg.app_url, &pg.admin_url, settings).await;
    let odal = Odal::new(&node.admin_password);
    let port = node.base.rsplit(':').next().expect("a port").to_owned();
    odal.file(
        ".env",
        format!(
            "NODE_PORT={port}\nRESOLVER_PORT=1\nADMIN_USERNAME={ADMIN_USER}\nADMIN_PASSWORD={}\n",
            node.admin_password
        ),
    );
    // The set-up reads `.env` where a Compose file marks the installation, and takes the
    // standard port without one. That could be a node this machine runs for real.
    std::fs::create_dir(odal.home.path().join("docker")).expect("docker/");
    odal.file("docker/docker-compose.yml", "services: {}\n");
    let mut c = Console::open(&odal);
    c.said("Guided setup");
    c.said(&format!("Using local node at http://localhost:{port}/"));
    // It runs already.
    c.no("tart services now?");
    c.answer("Legal name:", "Console GmbH");
    c.answer("Country", "de");
    c.answer("Registered address:", "Musterstrasse 1, 10115 Berlin");
    c.answer("Contact email:", "ops@example.com");
    c.enter("did:web URL:");
    // It says where the key is, and does not show the key.
    c.said("API key minted and saved to");
    c.said("Setup complete");
    let key = odal.saved_key();
    assert!(!c.showed(&key), "the set-up showed the key it saved");
    Person {
        console: c,
        node,
        odal,
        key,
        _pg: pg,
    }
}

fn state_who_is_responsible(person: &mut Person) {
    let c = &mut person.console;
    const OPERATOR: &str = "Operator — what would you like to do?";
    c.pick(TOP, "Operator");
    c.pick(OPERATOR, "Who is responsible");
    c.pick("What are you for these products?", "manufacturer");
    c.pick("Under which law?", "marketSurveillanceArt4");
    c.yes("State that you are the manufacturer?");
    c.said("Operator updated");
    c.pick(OPERATOR, "View configuration");
    c.said("marketSurveillanceArt4");
    c.leave(OPERATOR);
}

/// Its facilities, and the identifiers it is known by.
async fn register_the_operator(person: &mut Person) {
    let c = &mut person.console;
    const IDENTITY: &str = "Registry identity — what would you like to do?";
    const FACILITIES: &str = "Facilities — what would you like to do?";
    c.pick(TOP, "Registry identity");
    c.pick(IDENTITY, "Facilities");
    for (name, gln) in [
        ("Old Plant", "4012345000009"),
        ("New Plant", "4012345000016"),
    ] {
        c.pick(FACILITIES, "Add");
        c.answer("name", name);
        c.enter("cheme");
        c.answer("dentifier value", gln);
        c.answer("Country", "DE");
        c.enter("Address (optional):");
        // Enter makes the first one the default, and leaves the second one beside it.
        c.enter("Make this the default facility?");
        c.said("Added facility");
    }
    c.pick(FACILITIES, "List");
    assert!(
        c.said("Old Plant").ends_with('*'),
        "the first is the default"
    );
    c.pick(FACILITIES, "Set default");
    c.pick("the default?", "New Plant");
    c.said("≡ odal facility set-default");
    let facilities = person.get("facilities").await;
    let default = chosen(&facilities, "isDefault", "identifierValue");
    assert_eq!(default, "4012345000016");
    let c = &mut person.console;
    c.pick(FACILITIES, "History");
    c.pick("Which facility?", "Old Plant");
    c.said("provenance");
    c.pick(FACILITIES, "Remove");
    c.pick("Remove which facility?", "Old Plant");
    c.yes("Remove this facility?");
    let removed = c.said("≡ odal facility remove");
    let removed = removed.rsplit(' ').next().expect("an id");
    // It is in no list any more, and what happened to it can still be read.
    c.pick(FACILITIES, "History");
    c.pick("Which facility?", "One that was removed");
    c.answer("Its id:", removed);
    c.said("≡ odal facility audit");
    // Esc on the last question is a no to the whole thing.
    c.pick(FACILITIES, "Add");
    c.answer("name", "Ghost Plant");
    c.enter("cheme");
    c.answer("dentifier value", "4012345000023");
    c.answer("Country", "DE");
    c.enter("Address (optional):");
    c.leave("Make this the default facility?");
    c.pick(FACILITIES, "List");
    c.said("New Plant");
    c.leave(FACILITIES);
    let kept = person.odal.ok(&["facility", "list"]);
    assert!(!kept.contains("Ghost Plant"), "{kept}");

    const IDS: &str = "Operator identifiers — what would you like to do?";
    c.pick(IDENTITY, "Operator identifiers");
    for (scheme, value) in [("duns", "150483782"), ("lei", "529900T8BM49AURSDO55")] {
        c.pick(IDS, "Add");
        c.pick("cheme", scheme);
        c.answer("alue", value);
        c.enter("abel");
        c.enter("primary");
        c.said("Added");
    }
    c.pick(IDS, "Set primary");
    c.pick("primary?", "lei");
    c.said("≡ odal operator-id set-primary");
    let ids = person.get("operator-identifiers").await;
    assert_eq!(chosen(&ids, "isPrimary", "value"), "529900T8BM49AURSDO55");
    let c = &mut person.console;
    c.pick(IDS, "History");
    c.pick("Which identifier?", "lei");
    c.said("provenance");
    c.pick(IDS, "Remove");
    c.pick("Remove which identifier?", "duns");
    c.yes("Remove this operator identifier?");
    c.pick(IDS, "List");
    c.said("529900T8BM49AURSDO55");
    c.leave(IDS);
    c.leave(IDENTITY);
}

/// The member `value` of the only one of `rows` that has the mark `which`.
fn chosen<'a>(rows: &'a Value, which: &str, value: &str) -> &'a str {
    let mut marked = rows
        .as_array()
        .expect("a list")
        .iter()
        .filter(|row| row[which] == true);
    let one = marked.next().unwrap_or_else(|| panic!("no {which}"));
    assert!(marked.next().is_none(), "more than one {which}: {rows}");
    one[value].as_str().expect("a value")
}

/// A passport typed in, one field at a time, and changed as a draft.
async fn create_and_edit(person: &mut Person) {
    const FORM: &str = "New passport   (";
    const DATA: &str = "productGroupData   (";
    let c = &mut person.console;
    c.pick(PASSPORTS, "Create one");
    c.pick("What kind of product is it?", "textile");
    // Asked too early, the form says what it lacks and stays.
    c.pick(FORM, "Create the draft");
    c.said("Still needed: productGroupData.careInstructions");
    c.pick(FORM, "productName");
    c.answer("productName:", "Console Shirt");
    c.pick(FORM, "productGroupData");
    c.pick(DATA, "productIdentifier");
    c.pick("productIdentifier:", "GTIN");
    c.pick("productIdentifier   (", "gtin");
    c.answer("gtin:", "10000000000015");
    c.pick("productIdentifier   (", "Done");
    c.pick(DATA, "fibreComposition");
    c.pick("fibreComposition:", "Add one");
    c.pick("fibreComposition   (", "fibre");
    c.answer("fibre:", "cotton");
    c.pick("fibreComposition   (", "pct");
    c.answer("pct:", "100");
    c.pick("fibreComposition   (", "Done");
    c.pick("fibreComposition:", "Done");
    c.pick(DATA, "countryOfOrigin");
    c.answer("countryOfOrigin:", "PT");
    c.pick(DATA, "careInstructions");
    c.answer("careInstructions:", "30°C machine wash");
    c.pick(DATA, "chemicalComplianceStandard");
    c.answer("chemicalComplianceStandard:", "REACH");
    c.pick(DATA, "Done");
    c.pick(FORM, "batchId");
    c.answer("batchId:", "CONSOLE-1");
    c.pick(FORM, "placedOnMarketDate");
    c.refused("placedOnMarketDate:", "1 March 2026", "Enter a day as");
    c.answer("placedOnMarketDate:", "2026-03-01");
    // The node refuses the check digit, and what was typed is still there.
    c.pick(FORM, "Create the draft");
    c.said("the draft was not created");
    c.pick(FORM, "productGroupData");
    c.pick(DATA, "productIdentifier");
    c.pick("productIdentifier:", "GTIN");
    c.pick("productIdentifier   (", "gtin");
    c.answer("gtin:", "10000000000014");
    c.pick("productIdentifier   (", "Done");
    c.pick(DATA, "Done");
    c.pick(FORM, "Create the draft");
    c.said("Draft created");
    c.leave("Console Shirt  [draft]");
    let made = person.expect("Console Shirt", "draft").await;
    assert_eq!(made["manufacturer"]["name"], "Console GmbH", "{made}");
    assert_eq!(made["batchId"], "CONSOLE-1");
    assert_eq!(
        made["productGroupData"]["fibreComposition"][0]["pct"],
        100.0
    );

    person.open("Console Shirt");
    let c = &mut person.console;
    const DRAFT: &str = "Console Shirt  [draft]";
    const EDIT: &str = "Console Shirt   (";
    c.pick(DRAFT, "Edit");
    c.pick(EDIT, "co2ePerUnit");
    c.answer("co2ePerUnit:", "2.5");
    c.pick(EDIT, "productGroupData");
    c.pick(DATA, "careInstructions");
    c.answer("careInstructions:", "Hand wash");
    // A field that can name a person is asked about, and this one does not.
    c.pick(DATA, "repairHistoryUrl");
    c.answer("repairHistoryUrl:", "https://repairs.example/how-to");
    c.pick(DATA, "Done");
    c.pick(EDIT, "Save the draft");
    c.pick(
        "can what you entered identify a person?",
        "No, it identifies nobody",
    );
    c.said("Draft saved");
    let edited = person.expect("Console Shirt", "draft").await;
    assert_eq!(edited["productGroupData"]["careInstructions"], "Hand wash");
    assert_eq!(
        edited["productGroupData"]["countryOfOrigin"], "PT",
        "the rest is kept"
    );
    assert_eq!(edited["co2ePerUnit"]["valueKg"], 2.5, "{edited}");
    assert_eq!(
        edited["personalData"]["repairHistoryUrl"]["held"],
        "nothing"
    );

    // The answer was given for that address. Another one is asked about again.
    let c = &mut person.console;
    c.pick(DRAFT, "Edit");
    c.pick(EDIT, "productGroupData");
    c.pick(DATA, "repairHistoryUrl");
    c.answer("repairHistoryUrl:", "https://repairs.example/how-to/2");
    c.pick(DATA, "Done");
    c.pick(EDIT, "Save the draft");
    c.pick(
        "can what you entered identify a person?",
        "No, it identifies nobody",
    );
    c.said("Draft saved");

    c.pick(DRAFT, "Edit");
    c.leave(EDIT);
    c.said("Left without saving");
    c.pick(DRAFT, "Earlier versions");
    c.pick("Which version do you want to see?", "Console Shirt");
    c.leave("Which version do you want to see?");
    c.pick(DRAFT, "View details");
    c.said("CONSOLE-1");
    person.close("Console Shirt");
}

/// Our own template, which does not say what kind of product its rows are.
async fn import(person: &mut Person) {
    let c = &mut person.console;
    c.pick(PASSPORTS, "Import template");
    c.pick("A template for what?", "textile");
    c.enter("Save it as:");
    c.said("Wrote the textile CSV template");
    c.pick(PASSPORTS, "Import");
    c.pick("Choose your import file:", "Type a path");
    c.answer("Path to CSV, TSV, or JSON file:", "textile.csv");
    c.pick("What kind of product is it?", "textile");
    c.yes("Check your drafts now");
    c.enter("All drafts pass. Publish them all now?");

    // One whose act asks who is responsible, and which states its own product group.
    let battery = include_str!("../../../ops/demo/passports/06-battery-portable-nimh.json");
    let mut battery: Value = serde_json::from_str(battery).expect("the demo passport is JSON");
    battery["productName"] = json!("Walk Battery");
    person.odal.file("battery.json", battery.to_string());
    let c = &mut person.console;
    c.pick(PASSPORTS, "Import");
    c.pick("Choose your import file:", "Type a path");
    c.answer("Path to CSV, TSV, or JSON file:", "battery.json");
    c.no("Check your drafts now");

    let body = json!({ "productName": "From a file" });
    person.odal.file("one.json", body.to_string());
    let c = &mut person.console;
    c.pick(PASSPORTS, "Check a file");
    c.answer("Path to the JSON file:", "one.json");
    c.said("odal passport validate one.json");

    // Personal data goes outside a draft, never into it.
    person.open(SHIRT);
    let c = &mut person.console;
    c.pick("[draft]", "Personal data");
    c.pick("Personal data", "Hold");
    c.pick("Which field is it about?", "repairHistoryUrl");
    c.answer("What is to be held:", "https://repairs.example/log/42");
    c.pick("On which basis of GDPR Art. 6(1)?", "consent");
    c.said("Held in record");
    c.pick("Personal data", "List");
    c.said("repairHistoryUrl");
    c.leave("Personal data");
    person.close(SHIRT);
    let held = person.expect(SHIRT, "draft").await;
    assert_eq!(
        held["personalData"]["repairHistoryUrl"]["held"], "outside",
        "{held}"
    );
}

async fn publish_and_prove(person: &mut Person) {
    person.open("Console Shirt");
    let c = &mut person.console;
    c.pick("Console Shirt  [draft]", "Check readiness");
    c.said("Publish readiness: ready");
    c.pick("Console Shirt  [draft]", "Publish");
    c.yes("Publish \"Console Shirt\"?");
    // The menu goes on with what a published passport offers.
    const ACTIVE: &str = "Console Shirt  [active]";
    c.pick(ACTIVE, "Evidence dossier");
    c.yes("Check the dossier now?");
    c.said("VERIFIED");
    // The saved one is not written over by the next without a yes.
    c.pick(ACTIVE, "Evidence dossier");
    c.enter("exists. Replace it?");
    for look in ["History", "Scan telemetry", "Component tree"] {
        c.pick(ACTIVE, look);
        c.said("≡ odal passport");
    }
    c.pick(ACTIVE, "EU registry");
    c.pick("EU registry", "Status");
    c.pick("EU registry", "Record a handle");
    c.answer("The registry's correlation id:", "CORR-1");
    c.pick("EU registry", "Give up");
    c.answer("Why is it given up?", "never sent");
    c.yes("Give up this submission?");
    c.leave("EU registry");
    c.pick(ACTIVE, "Seal");
    c.pick("Seal", "Status");
    c.pick("Seal", "Repair");
    c.yes("Ask for a new seal?");
    c.leave("Seal");
    person.close("Console Shirt");
    person.expect("Console Shirt", "active").await;

    let c = &mut person.console;
    c.pick(PASSPORTS, "Publish all drafts");
    c.yes("Publish all draft passports?");
    c.said("≡ odal passport publish");
    person.expect(SHIRT, "active").await;
    let battery = person.expect("Walk Battery", "active").await;
    let operator = &battery["responsibleOperator"];
    assert_eq!(operator["basis"], "marketSurveillanceArt4", "{operator}");
}

async fn correct(person: &mut Person) {
    let before = person.named(SHIRT).await;
    person.open(SHIRT);
    let c = &mut person.console;
    const EDIT: &str = "Organic Cotton T-Shirt   (";
    c.pick("[active]", "Correct");
    c.pick(EDIT, "productName");
    c.answer("productName:", "Console Shirt II");
    c.pick(EDIT, "Go on to publish the correction");
    c.answer("Why is it corrected?", "Wrong name");
    c.yes("Publish the corrected passport in place of this one?");
    c.said("The passport in force now");
    // The menu goes on with the passport in force.
    c.leave("Console Shirt II  [active]");
    c.leave("Passports");
    let after = person.expect("Console Shirt II", "active").await;
    assert_eq!(after["supersedesId"], before["id"]);
    assert_eq!(after["productGroupData"], before["productGroupData"]);
}

async fn suspend_and_erase(person: &mut Person) {
    person.open(JACKET);
    let c = &mut person.console;
    c.pick("[active]", "Suspend");
    c.yes("Suspend \"Recycled");
    c.pick("[suspended]", "Publish again");
    c.yes("back online?");
    c.pick("[active]", "Personal data");
    c.pick("Personal data", "Erase");
    c.pick("Erase which one?", "repairHistoryUrl");
    c.yes("Erase it for good?");
    c.said("Erased.");
    c.leave("Personal data");
    person.close(JACKET);
    let passport = person.expect(JACKET, "active").await;
    let id = passport["id"].as_str().expect("an id");
    let held = person.get(&format!("dpp/{id}/personal-data")).await;
    assert!(held["records"][0]["erasedAt"].is_string(), "{held}");
}

async fn hand_over_and_end(person: &mut Person) {
    const NAME: &str = "Console Shirt II";
    const ACTIVE: &str = "Console Shirt II  [active]";
    person.open(NAME);
    let c = &mut person.console;
    c.pick(ACTIVE, "Hand over");
    for (reason, end) in [
        ("sale", "Reject"),
        ("sale", "Cancel"),
        ("wasteHandover", "Accept"),
    ] {
        c.pick("Hand over", "Start");
        // What the node knows about itself stands there already.
        c.enter("Who is responsible now — legal name:");
        c.enter("Who is responsible now — DID");
        c.enter("Who is responsible now — country");
        c.pick("Who is responsible now — role:", "manufacturer");
        c.answer("Who takes over — legal name:", "Nord Recycling GmbH");
        c.answer("Who takes over — DID", "did:web:recycler.example");
        c.answer("Who takes over — country", "DE");
        c.pick("Who takes over — role:", "recycler");
        c.pick("Why is it handed over?", reason);
        c.enter("Note:");
        c.yes("Sign the handover?");
        c.said("Transfer initiated");
        c.pick("Hand over", end);
        c.yes("pen handover to did:web:recycler.example?");
        c.said(&format!("Transfer {}", end.to_lowercase()));
    }
    // Now it is the other operator who hands it on.
    c.pick("Hand over", "Start");
    c.answer(
        "Who is responsible now — legal name:",
        "Nord Recycling GmbH",
    );
    let did = c.enter("Who is responsible now — DID");
    assert!(did.ends_with("did:web:recycler.example"), "{did}");
    c.leave("Who is responsible now — country");
    c.pick("Hand over", "Accept");
    c.said("No handover is open");
    c.leave("Hand over");
    c.pick(ACTIVE, "End of life");
    c.pick("What happened to the product?", "recycled");
    c.answer("Note:", "Shredded");
    c.yes("Declare the end of life");
    c.leave("Console Shirt II  [deactivated]");
    c.leave("Passports");
    person.expect(NAME, "deactivated").await;
}

/// A new passport of the same product takes the place of one.
async fn replace(person: &mut Person) {
    const FORM: &str = "New passport   (";
    person.open(JACKET);
    let c = &mut person.console;
    c.pick("[active]", "Replace");
    c.said("No published passport says that it replaces this one");
    c.yes("Make the replacement now?");
    c.pick(FORM, "productName");
    c.answer("productName:", "Fleece Jacket 2");
    c.pick(FORM, "Create the draft");
    c.said("Draft created");
    // Left as a draft, it replaces nothing.
    c.leave("Fleece Jacket 2  [draft]");
    c.said("The replacement is not published yet");
    person.close(JACKET);

    person.open("Fleece Jacket 2");
    let c = &mut person.console;
    c.pick("Fleece Jacket 2  [draft]", "Publish");
    c.yes("Publish \"Fleece Jacket 2\"?");
    c.said("≡ odal passport publish");
    person.close("Fleece Jacket 2");
    let new = person.expect("Fleece Jacket 2", "active").await;
    let old = person.expect(JACKET, "active").await;
    assert_eq!(new["batchId"], old["batchId"]);
    assert!(new["batchId"].is_string(), "{new}");

    person.open(JACKET);
    let c = &mut person.console;
    c.pick("[active]", "Replace");
    c.pick("Which one replaces it?", "Fleece Jacket 2");
    c.answer("Why is it replaced?", "Wrong batch");
    c.yes("Replace it for good?");
    c.leave("[superseded]");
    c.leave("Passports");
    let old = person
        .get(&format!("dpp/{}", new["supersedesId"].as_str().unwrap()))
        .await;
    assert_eq!(old["status"], "superseded", "{old}");
    assert_eq!(old["productName"], JACKET);
}

async fn ask_about_all(person: &mut Person) {
    let c = &mut person.console;
    c.pick(PASSPORTS, "Find by identifier");
    c.pick("What kind of product is it?", "textile");
    c.answer("Its GTIN", "99999999999997");
    c.enter("Batch:");
    c.said("No passport carries it");
    c.pick(PASSPORTS, "Scan telemetry");
    c.said("≡ odal stats");
    c.pick(PASSPORTS, "Validate");
    c.said("≡ odal passport validate");
    c.pick(PASSPORTS, "Export");
    c.pick("Format?", "json");
    c.pick("Which passports?", "all");
    c.answer("Output file", "./all.json");
    c.said("≡ odal passport export");
    let all: Value = serde_json::from_str(&person.odal.read("all.json")).expect("JSON");
    let states: Vec<&str> = all
        .as_array()
        .expect("every passport")
        .iter()
        .filter_map(|p| p["status"].as_str())
        .collect();
    for state in ["active", "superseded", "deactivated"] {
        assert!(states.contains(&state), "no {state} in {states:?}");
    }

    // A draft nobody wants any more, of another batch than the passport in force.
    let next = person.odal.read("textile.csv").replace("BATCH-", "NEXT-");
    person.odal.file("next.csv", next);
    let c = &mut person.console;
    c.pick(PASSPORTS, "Import");
    c.pick("Choose your import file:", "Type a path");
    c.answer("Path to CSV, TSV, or JSON file:", "next.csv");
    c.pick("What kind of product is it?", "textile");
    c.enter("Check your drafts now");
    c.pick(PASSPORTS, "Browse / search");
    c.pick("Filter by status:", "draft");
    c.enter("Search (product");
    c.pick("Passports", "Fleece");
    c.pick("[draft]", "Retire");
    c.yes("for good?");
    c.leave("[retired]");
    c.said("No passports match");
}

async fn record_a_discard(person: &mut Person) {
    const GOODS: &str = "Unsold goods — what would you like to do?";
    const FORM: &str = "Discard   (";
    const DISCLOSURE: &str = "Disclosure of a year";
    let c = &mut person.console;
    c.pick(TOP, "Unsold goods");
    c.pick(GOODS, "Record");
    c.pick(FORM, "discardedOn");
    c.answer("discardedOn:", "2026-08-01");
    c.pick(FORM, "cnCodes");
    c.pick("cnCodes:", "Add one");
    c.answer("cnCodes:", "420300");
    c.pick("cnCodes:", "Done");
    c.pick(FORM, "description");
    c.answer("description:", "Jackets, unsold season stock");
    c.pick(FORM, "units");
    c.pick("units   (", "value");
    c.answer("value:", "1240");
    c.pick("units   (", "Done");
    c.pick(FORM, "weight");
    c.pick("weight   (", "grams");
    c.answer("grams:", "860500");
    c.pick("weight   (", "Done");
    c.pick(FORM, "packagingIncluded");
    c.pick("packagingIncluded:", "no");
    c.pick(FORM, "treatment");
    c.pick("treatment:", "recycling");
    c.pick(FORM, "receiver");
    c.pick("receiver   (", "name");
    c.answer("name:", "Nord Recycling GmbH");
    c.pick("receiver   (", "Done");
    c.pick(FORM, "reason");
    c.pick("reason:", "damagedOrContaminated");
    c.pick(FORM, "Record it");
    c.yes("Record this discard?");
    c.said("Recorded as");

    person.odal.file("note.pdf", "%PDF-1.4 delivery note");
    let c = &mut person.console;
    let year = |c: &mut Console| {
        c.answer("First day", "2026-01-01");
        c.answer("Last day", "2026-12-31");
    };
    c.pick(GOODS, "List");
    year(c);
    c.said("1 record(s)");
    c.pick(GOODS, "Attach");
    year(c);
    c.pick("Which record?", "Jackets");
    c.pick("What does it show?", "deliveryDocumentation");
    c.answer("Path to the document:", "note.pdf");
    c.answer("How many units", "1240");
    c.enter("How many grams");
    c.said("Attached note.pdf");
    c.said("Delivery figure: ");
    c.pick(GOODS, "Missing");
    year(c);
    c.pick("Which record?", "Jackets");
    c.said("≡ odal unsold-goods missing");

    let report = json!({
        "entity": {
            "name": "Console GmbH",
            "identifier": { "type": "euid", "value": "DE-TEST-123" },
            "scope": { "type": "standalone" }
        },
        "lineDescriptions": [{ "cnCategories": ["42"], "description": "Clothing" }],
        "measuresTaken": "Repair and resale options were prioritised.",
        "measuresPlanned": "Forecast demand more closely."
    });
    person.odal.file("report.json", report.to_string());
    let c = &mut person.console;
    c.pick(GOODS, "Disclosure");
    c.pick(DISCLOSURE, "Draft");
    year(c);
    c.answer("Path to the JSON file", "report.json");
    c.said("≡ odal unsold-goods disclosure draft");
    c.pick(DISCLOSURE, "Publish");
    year(c);
    c.pick("Where is the year disclosed?", "this node");
    c.answer("Path to the JSON file", "report.json");
    c.enter("Id of the version it corrects");
    c.yes("Publish it?");
    c.said("Published version 1 (report)");
    c.pick(DISCLOSURE, "List");
    c.said("1 version(s).");
    c.leave(DISCLOSURE);
    c.pick(GOODS, "Export");
    year(c);
    c.enter("Save it as:");
    c.said("Exported discard records");
    c.pick(GOODS, "Erasable");
    c.said("No evidence files are");
    c.pick(GOODS, "Erase");
    c.said("There is nothing to erase.");
    c.said("≡ odal unsold-goods erase");
    c.leave(GOODS);
}

fn look_up_the_rules(person: &mut Person) {
    const RULES: &str = "Rules — what would you like to see?";
    let c = &mut person.console;
    c.pick(TOP, "Rules");
    c.pick(RULES, "Coming obligations");
    c.said("2027-02-18");
    c.pick(RULES, "Product groups");
    c.pick("Which one in detail?", "battery");
    c.said("≡ odal product-group show battery");
    c.leave("Which one in detail?");
    c.pick(RULES, "Schemas");
    c.pick("Save which schema?", "battery");
    c.enter("Save it as:");
    c.said("Wrote the battery schema");
    c.pick(RULES, "Versions");
    c.said("≡ odal schema check");
    c.leave(RULES);
}

async fn look_after_the_node(person: &mut Person) {
    let c = &mut person.console;
    const HOOKS: &str = "Webhooks — what would you like to do?";
    c.pick(TOP, "Webhooks");
    c.pick(HOOKS, "Add");
    c.answer("Where to send the events:", "https://hooks.example/odal");
    c.answer(
        "Which events",
        "dpp.passport.published, dpp.passport.suspended",
    );
    c.enter("Label:");
    c.said("Signing secret");
    c.pick(HOOKS, "Test");
    c.pick("Test which one?", "hooks.example");
    c.pick(HOOKS, "Remove");
    c.pick("Remove which one?", "hooks.example");
    c.yes("Send it no more events?");
    c.pick(HOOKS, "List");
    c.said("≡ odal webhook list");
    c.leave(HOOKS);

    const CREDENTIALS: &str = "Access credentials — what would you like to do?";
    c.pick(TOP, "Access credentials");
    c.pick(CREDENTIALS, "Issue");
    c.answer("Legal name of the holder:", "Repairs Ltd");
    c.answer("Their DID:", "did:web:repairs.example");
    c.answer("Their country", "DE");
    c.pick("What do they do?", "authorised_repairer");
    c.enter("Which product groups");
    c.enter("For how many days:");
    c.yes("Issue it to Repairs Ltd for 30 days?");
    c.said("Issued an access credential");
    c.leave(CREDENTIALS);

    const NODE: &str = "Node — what would you like to do?";
    c.pick(TOP, "Node");
    c.pick(NODE, "EU registry");
    c.pick(NODE, "Seals");
    c.pick(NODE, "Reload the ruleset");
    c.said("≡ odal ruleset reload");
    c.pick(NODE, "Install a plugin");
    c.answer("Path to the .wasm file", "note.pdf");
    c.yes("Install it?");
    c.said("≡ odal plugin install");
    c.leave(NODE);

    const DOSSIERS: &str = "Dossiers — what would you like to do?";
    person.odal.file("snapshot.json", r#"{"id":"x"}"#);
    c.pick(TOP, "Dossiers");
    c.pick(DOSSIERS, "Check a snapshot");
    c.answer("Path or address of the snapshot:", "snapshot.json");
    c.answer(
        "The operator's public key",
        "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo",
    );
    c.said("≡ odal snapshot verify");
    c.pick(DOSSIERS, "Check a dossier");
    c.leave("Verify:");
    c.leave(DOSSIERS);

    c.pick(TOP, "Infrastructure");
    c.pick("Infrastructure — what would you like to do?", "Status");
    c.said("≡ odal status");
    c.leave("Infrastructure — what would you like to do?");

    const PROFILES: &str = "Environment — what would you like to do?";
    c.pick(TOP, "Environment");
    c.pick(PROFILES, "Create");
    c.answer("Profile name:", "second");
    // Nobody listens there. The address it suggests can be a node of this machine.
    c.answer("Vault URL:", "http://127.0.0.1:1/vault");
    c.said("Created profile 'second'");
    c.pick(PROFILES, "Rename");
    c.pick("Rename which profile?", "second");
    c.answer("Its new name:", "third");
    c.pick(PROFILES, "Switch");
    c.pick("Switch to profile:", "third");
    // The one the console works with is renamed and removed under it, and it goes on.
    c.pick(PROFILES, "Rename");
    c.pick("Rename which profile?", "third");
    c.answer("Its new name:", "fourth");
    c.pick(PROFILES, "Show");
    c.said("fourth");
    c.pick(PROFILES, "Remove");
    c.pick("Remove which profile?", "fourth");
    c.yes("Forget 'fourth'");
    c.said("The console works with 'default' now");
    c.pick(PROFILES, "List");
    c.pick(PROFILES, "Show");
    c.leave(PROFILES);

    const KEYS: &str = "API keys — what would you like to do?";
    c.pick(TOP, "API keys");
    c.pick(KEYS, "Create key");
    c.answer("Key name", "reader");
    c.pick("What may it do?", "read");
    c.said("created with read scope");
    c.enter("Set this as your active key for this profile?");
    c.pick(KEYS, "List keys");
    c.said("reader");
    c.pick(KEYS, "Revoke key");
    c.pick("Revoke which key?", "reader");
    c.yes("Revoke reader");
    c.pick(KEYS, "Which key is this");
    c.said("admin");
    let key = person.key.clone();
    c.pick(KEYS, "Use a key");
    c.answer("The key", &key);
    c.said("You're authenticated");
    c.pick(KEYS, "Rotate the signing key");
    c.pick("Why do you change the signing key?", "routine");
    c.pick("Which algorithm?", "same");
    c.yes("Make a new signing key?");
    c.said("Rotated this node's signing key");
    c.leave(KEYS);
}
