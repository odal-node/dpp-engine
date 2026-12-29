//! `docs/ops/METRICS-PLAN.md` lists every metric the code emits, and only those.
//!
//! The source is read rather than a recorder: a recorder sees only what a test
//! drives, so a counter added on a path no test takes would reach `/metrics` with
//! this suite still green.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

const CATALOGUE: &str = "docs/ops/METRICS-PLAN.md";

/// The macros of the `metrics` crate that emit a series. Only this workspace's own
/// crates use that crate, so their sources hold every name a binary can serve.
const MACROS: &[&str] = &["counter!(", "gauge!(", "histogram!("];

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("..").join("..")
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

/// The names `source` emits a series under, each with the line it does so on.
///
/// A name that is not written out as a literal is an error rather than a gap: it
/// could not be compared with anything.
fn names_in(source: &str) -> Vec<(usize, Result<String, ()>)> {
    // Comment lines are blanked rather than dropped, so line numbers still hold.
    let code: String = source
        .lines()
        .map(|line| {
            if line.trim_start().starts_with("//") {
                "\n".to_owned()
            } else {
                format!("{line}\n")
            }
        })
        .collect();

    let mut found = Vec::new();
    for call in MACROS {
        for (at, _) in code.match_indices(call) {
            let part_of_a_longer_name = code[..at]
                .chars()
                .next_back()
                .is_some_and(|c| c.is_alphanumeric() || c == '_');
            if part_of_a_longer_name {
                continue;
            }
            let line = code[..at].matches('\n').count() + 1;
            let name = code[at + call.len()..]
                .trim_start()
                .strip_prefix('"')
                .and_then(|rest| rest.split_once('"'))
                .map(|(name, _)| name.to_owned())
                .ok_or(());
            found.push((line, name));
        }
    }
    found
}

/// Every name the crates' sources emit, with one place that emits it.
fn emitted() -> BTreeMap<String, String> {
    let root = workspace_root();
    let mut files = Vec::new();
    let crates = fs::read_dir(root.join("crates")).expect("the crates directory");
    for member in crates {
        let src = member.expect("a crate").path().join("src");
        rust_files(&src, &mut files);
    }
    files.sort();

    let mut names = BTreeMap::new();
    for file in files {
        let source = fs::read_to_string(&file)
            .unwrap_or_else(|e| panic!("cannot read {}: {e}", file.display()));
        let shown = file.strip_prefix(&root).expect("under the workspace");
        for (line, name) in names_in(&source) {
            let place = format!("{}:{line}", shown.display());
            let name = name.unwrap_or_else(|()| {
                panic!("{place}: name the metric with a literal, so this test can read it")
            });
            names.entry(name).or_insert(place);
        }
    }
    names
}

/// The names the catalogue lists: the back-quoted words in the first cell of each
/// table row under `## Catalog`.
fn listed(document: &str) -> BTreeSet<String> {
    let (_, after) = document
        .split_once("\n## Catalog\n")
        .expect("the document has a `## Catalog` section");
    let catalogue = after.split("\n## ").next().expect("a section");
    catalogue
        .lines()
        .filter_map(|line| line.strip_prefix('|'))
        .filter_map(|row| row.split('|').next())
        .flat_map(|cell| cell.split('`').skip(1).step_by(2))
        .map(str::to_owned)
        .collect()
}

#[test]
fn the_metrics_catalogue_lists_what_the_code_emits_and_nothing_else() {
    let emitted = emitted();
    let document = fs::read_to_string(workspace_root().join(CATALOGUE)).expect("the catalogue");
    let listed = listed(&document);

    let mut wrong: Vec<String> = emitted
        .iter()
        .filter(|(name, _)| !listed.contains(*name))
        .map(|(name, place)| format!("`{name}` is emitted at {place} and not listed"))
        .collect();
    wrong.extend(
        listed
            .iter()
            .filter(|name| !emitted.contains_key(*name))
            .map(|name| format!("`{name}` is listed and nothing emits it")),
    );

    assert!(wrong.is_empty(), "{CATALOGUE}:\n{}", wrong.join("\n"));
}
