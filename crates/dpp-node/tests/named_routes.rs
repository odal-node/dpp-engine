//! Every route a message or the API description names is one the API serves.
//!
//! # The gap this closes
//!
//! The vault and the integrator register their routes without the prefix the node
//! mounts them under, so the spelling that is natural inside either crate is one a
//! caller cannot use. A publish refused for an incomplete operator said to use
//! `PATCH /api/v1/operator`, which answers `404`: on a node it is
//! `PATCH /vault/api/v1/operator`. The API description had the same mistake, in
//! that form and shortened to `PATCH /operator`.
//!
//! # The rule
//!
//! A method followed by a path is an operation listed under `paths` in the API
//! description, wherever it is written in:
//!
//! - any text of the API description itself;
//! - a string in `crates/*/src` or `cli/src`, and the CLI's help text.
//!
//! `openapi_contract.rs` holds `paths` to the routes the node, the resolver and the
//! standalone identity service register, so this gate reads that list and not the
//! routers.
//!
//! A comment is not read: inside a crate, a handler is rightly described by the
//! route its own router gives it.
//!
//! # What this cannot see
//!
//! A path written without its method, and a route that is served but is not the one
//! meant: `GET /dpp/{dppId}` is the resolver's public view, so text that means the
//! node's own read of a passport and says that passes.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use serde_json::Value;

const SPEC_JSON: &str = include_str!("../../../api/openapi.bundled.json");

const METHODS: &[&str] = &["GET", "POST", "PUT", "PATCH", "DELETE"];

/// Where clap reads the CLI's help text from: its `///` lines are printed.
const CLI_HELP: &str = "cli/src/cli_args.rs";

/// Every method and path `text` names, whether they are quoted together, apart or
/// not at all, and whether or not a line ends between them. The first line of an HTTP
/// request, which a test sends, tells nobody to use a route.
fn named(text: &str) -> Vec<(String, String)> {
    let words: Vec<&str> = text.split_whitespace().collect();
    words
        .windows(2)
        .enumerate()
        .filter_map(|(index, pair)| {
            let method = pair[0].trim_matches(|c: char| !c.is_ascii_alphabetic());
            let path = pair[1].trim_start_matches(['`', '\'', '"', '\\']);
            if !METHODS.contains(&method) || !path.starts_with('/') || path == "/" {
                return None;
            }
            if words
                .get(index + 2)
                .is_some_and(|next| next.starts_with("HTTP/"))
            {
                return None;
            }
            let end = path
                .find(['`', '"', '\'', '\\', '(', ')', ',', ';', '?'])
                .unwrap_or(path.len());
            let path = path[..end]
                .trim_end_matches(['.', ':'])
                // `format!` spells a literal brace twice.
                .replace("{{", "{")
                .replace("}}", "}");
            Some((method.to_owned(), path))
        })
        .collect()
}

/// An operation as it is compared: `{id}` and `{dppId}` are the same place in a
/// path, so a parameter's name is dropped.
fn operation(method: &str, path: &str) -> String {
    let segments: Vec<&str> = path
        .split('/')
        .map(|s| if s.starts_with('{') { "{}" } else { s })
        .collect();
    format!("{method} {}", segments.join("/"))
}

/// Every operation the API description lists.
fn served(spec: &Value) -> BTreeSet<String> {
    spec["paths"]
        .as_object()
        .expect("paths is not an object")
        .iter()
        .flat_map(|(path, item)| {
            METHODS
                .iter()
                .filter(|method| item.get(method.to_lowercase()).is_some())
                .map(|method| operation(method, path))
        })
        .collect()
}

/// Every string in the API description, with the place it stands.
fn spec_texts(node: &Value, place: &str, out: &mut Vec<(String, String)>) {
    match node {
        Value::String(text) => out.push((place.to_owned(), text.clone())),
        Value::Array(items) => {
            for (index, item) in items.iter().enumerate() {
                spec_texts(item, &format!("{place} > {index}"), out);
            }
        }
        Value::Object(members) => {
            for (name, member) in members {
                spec_texts(member, &format!("{place} > {name}"), out);
            }
        }
        _ => {}
    }
}

/// A Rust source without its comments, and with each string that runs over several
/// lines joined up. With `help`, the `///` lines stay.
fn message_text(source: &str, help: bool) -> String {
    source
        .lines()
        .map(str::trim)
        .filter_map(|line| match line.strip_prefix("///") {
            Some(doc) => help.then_some(doc),
            None => (!line.starts_with("//")).then_some(line),
        })
        .map(|line| line.trim_end_matches('\\'))
        .collect::<Vec<_>>()
        .join("\n")
        .replace("\\n", "\n")
}

fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let entries =
        fs::read_dir(dir).unwrap_or_else(|e| panic!("cannot scan {}: {e}", dir.display()));
    for entry in entries {
        let path = entry
            .unwrap_or_else(|e| panic!("cannot scan {}: {e}", dir.display()))
            .path();
        if path.is_dir() {
            rust_files(&path, out);
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.push(path);
        }
    }
}

/// Every Rust source a deployable is built from, with its path from the root.
fn source_texts() -> Vec<(String, String)> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let mut files = Vec::new();
    rust_files(&root.join("cli/src"), &mut files);
    for entry in fs::read_dir(root.join("crates")).expect("cannot scan crates/") {
        let src = entry.expect("cannot scan crates/").path().join("src");
        if src.is_dir() {
            rust_files(&src, &mut files);
        }
    }
    assert!(
        files.len() > 200,
        "found {} sources. Has the layout moved?",
        files.len()
    );

    files
        .into_iter()
        .map(|file| {
            let source = fs::read_to_string(&file)
                .unwrap_or_else(|e| panic!("cannot read {}: {e}", file.display()));
            let place = file
                .strip_prefix(&root)
                .unwrap_or(&file)
                .display()
                .to_string()
                .replace('\\', "/");
            let text = message_text(&source, place == CLI_HELP);
            (place, text)
        })
        .collect()
}

/// Each route `texts` name that is not in `served`, with the place that names it.
fn unserved(served: &BTreeSet<String>, texts: &[(String, String)]) -> Vec<String> {
    texts
        .iter()
        .flat_map(|(place, text)| {
            named(text)
                .into_iter()
                .filter(|(method, path)| !served.contains(&operation(method, path)))
                .map(move |(method, path)| format!("  {place}: {method} {path}"))
        })
        .collect()
}

#[test]
fn every_named_route_is_one_the_api_serves() {
    let spec: Value =
        serde_json::from_str(SPEC_JSON).expect("api/openapi.bundled.json is not valid JSON");
    let mut texts = source_texts();
    spec_texts(&spec, "api", &mut texts);

    let unserved = unserved(&served(&spec), &texts);
    assert!(
        unserved.is_empty(),
        "these name a route nothing serves, so a caller who follows one gets a `404`. Write \
         the path in full, as `paths` in api/openapi.yaml has it: the node mounts the vault \
         under `/vault` and the integrator under `/integrator`. For the API description, edit \
         the source under api/ and run `just openapi-bundle`:\n{}",
        unserved.join("\n")
    );
}

// What follows tests the gate. It is a scanner, so it can fail by finding too little.

fn one(method: &str, path: &str) -> Vec<(String, String)> {
    vec![(method.to_owned(), path.to_owned())]
}

#[test]
fn a_route_is_found_in_every_shape_it_is_written() {
    let operator = one("PATCH", "/vault/api/v1/operator");
    for text in [
        "Use `odal operator set` (or PATCH /vault/api/v1/operator).",
        "stated once (`PATCH /vault/api/v1/operator`, `responsibility`)",
        "`PATCH` `/vault/api/v1/operator`: update it",
        "PATCH '/vault/api/v1/operator': update it",
        "PATCH \"/vault/api/v1/operator\": update it",
        r#"PATCH \"/vault/api/v1/operator\": as a Rust string holds it"#,
        "see PATCH\n/vault/api/v1/operator",
        "\"PATCH /vault/api/v1/operator\"",
    ] {
        assert_eq!(named(text), operator, "in {text:?}");
    }
    assert_eq!(
        named("`GET /dpp/{dppId}/versions?asOf=` reads a past one"),
        one("GET", "/dpp/{dppId}/versions")
    );
    assert_eq!(
        named("record it with POST /dpp/{{dppId}}/registry/handle.\""),
        one("POST", "/dpp/{dppId}/registry/handle")
    );
}

#[test]
fn what_only_looks_like_a_route_is_not_one() {
    for text in [
        "a `422` naming `/carrierSerial`",
        "Method::GET => \"/vault\"",
        "the POST / PUT pair",
        "GET {url}/api/v1/dpp",
        "GET /01/09506000134352?name=a HTTP/1.1",
    ] {
        assert!(named(text).is_empty(), "{text:?} was read as a route");
    }
}

#[test]
fn a_message_is_read_and_a_comment_is_not() {
    let source = "/// `GET /api/v1/one`\n\
                  // GET /api/v1/two\n\
                  let m = \"use GET \\\n    /api/v1/three\\nor GET /api/v1/four\";\n";
    let paths = |help| -> Vec<String> {
        named(&message_text(source, help))
            .into_iter()
            .map(|(_, path)| path)
            .collect()
    };
    assert_eq!(paths(false), ["/api/v1/three", "/api/v1/four"]);
    assert_eq!(
        paths(true),
        ["/api/v1/one", "/api/v1/three", "/api/v1/four"]
    );
}

#[test]
fn a_route_without_its_prefix_or_with_another_method_is_refused() {
    let spec = serde_json::json!({
        "paths": { "/vault/api/v1/dpp/{dppId}": { "parameters": [], "get": {}, "put": {} } }
    });
    let text = "GET /vault/api/v1/dpp/{id}, GET /api/v1/dpp/{dppId}, GET /dpp/{dppId} \
                and DELETE /vault/api/v1/dpp/{dppId}";
    assert_eq!(
        unserved(&served(&spec), &[("here".to_owned(), text.to_owned())]),
        [
            "  here: GET /api/v1/dpp/{dppId}",
            "  here: GET /dpp/{dppId}",
            "  here: DELETE /vault/api/v1/dpp/{dppId}",
        ]
    );
}
