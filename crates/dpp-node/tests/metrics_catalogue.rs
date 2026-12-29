//! `docs/ops/METRICS-PLAN.md` lists every metric the code emits, and only those.
//!
//! The source is read rather than a recorder: a recorder sees only what a test
//! drives, so a counter added on a path no test takes would reach `/metrics` with
//! this suite still green.
//!
//! It is read as Rust tokens rather than as text. A comment is then gone, a string
//! holds no call, the three delimiters of a macro are one thing, and what only a test
//! build holds can be left out: a call there serves no metric.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use proc_macro2::{Delimiter, TokenStream, TokenTree};

const CATALOGUE: &str = "docs/ops/METRICS-PLAN.md";

/// The macros of the `metrics` crate that emit a series. Only this workspace's own
/// crates use that crate, so their sources hold every name a binary can serve.
const MACROS: &[&str] = &["counter", "gauge", "histogram"];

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

/// What one source file says.
struct Scan<'a> {
    file: &'a Path,
    /// Each name a series is emitted under, with the line it is on. A name that is
    /// not written out as a literal is an error rather than a gap: it could not be
    /// compared with anything.
    names: Vec<(usize, Result<String, ()>)>,
    /// The modules this file declares for test builds only and keeps elsewhere.
    test_modules: Vec<PathBuf>,
}

impl<'a> Scan<'a> {
    fn of(file: &'a Path, source: &str) -> Self {
        let tokens: TokenStream = source
            .parse()
            .unwrap_or_else(|e| panic!("cannot read {} as Rust: {e}", file.display()));
        let mut scan = Scan {
            file,
            names: Vec::new(),
            test_modules: Vec::new(),
        };
        scan.read(tokens);
        scan
    }

    fn read(&mut self, tokens: TokenStream) {
        let tokens: Vec<TokenTree> = tokens.into_iter().collect();
        let mut at = 0;
        while at < tokens.len() {
            if attribute(&tokens[at..]).is_some_and(|a| a == "cfg(test)") {
                at = self.leave_out(&tokens, at + 2);
                continue;
            }
            match &tokens[at..] {
                [
                    TokenTree::Ident(name),
                    TokenTree::Punct(bang),
                    TokenTree::Group(arguments),
                    ..,
                ] if bang.as_char() == '!' && MACROS.iter().any(|m| name == m) => {
                    let first = arguments.stream().into_iter().next();
                    let metric = first
                        .and_then(|token| match token {
                            TokenTree::Literal(literal) => quoted(&literal.to_string()),
                            _ => None,
                        })
                        .ok_or(());
                    self.names.push((name.span().start().line, metric));
                }
                [TokenTree::Group(group), ..] => self.read(group.stream()),
                _ => {}
            }
            at += 1;
        }
    }

    /// Step over the item that starts at `from`, and say where the next one begins.
    fn leave_out(&mut self, tokens: &[TokenTree], from: usize) -> usize {
        let dir = self.file.parent().expect("a source file is in a directory");
        let mut moved_to = None;
        for at in from..tokens.len() {
            if let Some(path) = attribute(&tokens[at..])
                .as_deref()
                .and_then(|a| a.strip_prefix("path="))
                .and_then(quoted)
            {
                moved_to = Some(dir.join(path));
            }
            match &tokens[at] {
                TokenTree::Group(body) if body.delimiter() == Delimiter::Brace => return at + 1,
                TokenTree::Punct(end) if end.as_char() == ';' => {
                    if let [.., TokenTree::Ident(keyword), TokenTree::Ident(name)] =
                        &tokens[from..at]
                        && keyword == "mod"
                    {
                        let module =
                            moved_to.unwrap_or_else(|| module_of(self.file, &name.to_string()));
                        self.test_modules.push(module);
                    }
                    return at + 1;
                }
                _ => {}
            }
        }
        tokens.len()
    }
}

/// The text of the attribute that starts `tokens`, without its spaces.
fn attribute(tokens: &[TokenTree]) -> Option<String> {
    match tokens {
        [TokenTree::Punct(hash), TokenTree::Group(inside), ..]
            if hash.as_char() == '#' && inside.delimiter() == Delimiter::Bracket =>
        {
            Some(inside.stream().to_string().replace(' ', ""))
        }
        _ => None,
    }
}

/// What a plain string literal holds.
fn quoted(literal: &str) -> Option<String> {
    let inside = literal.strip_prefix('"')?.strip_suffix('"')?;
    Some(inside.to_owned())
}

/// Where `mod name;` in `file` looks for its module, without the `.rs`.
fn module_of(file: &Path, name: &str) -> PathBuf {
    let dir = file.parent().expect("a source file is in a directory");
    let stem = file.file_stem().expect("a source file has a name");
    if ["lib", "main", "mod"].iter().any(|root| stem == *root) {
        dir.join(name)
    } else {
        dir.join(stem).join(name)
    }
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

    let sources: Vec<String> = files
        .iter()
        .map(|file| {
            fs::read_to_string(file)
                .unwrap_or_else(|e| panic!("cannot read {}: {e}", file.display()))
        })
        .collect();
    let scans: Vec<Scan> = files
        .iter()
        .zip(&sources)
        .map(|(file, source)| Scan::of(file, source))
        .collect();
    let test_modules: Vec<&PathBuf> = scans.iter().flat_map(|s| &s.test_modules).collect();

    let mut names = BTreeMap::new();
    for scan in &scans {
        // The module's own file, or one below it.
        let only_in_tests = test_modules.iter().any(|module| {
            scan.file.starts_with(module) || scan.file.with_extension("") == **module
        });
        if only_in_tests {
            continue;
        }
        let shown = scan.file.strip_prefix(&root).expect("under the workspace");
        for (line, name) in &scan.names {
            let place = format!("{}:{line}", shown.display());
            let Ok(name) = name else {
                panic!("{place}: name the metric with a literal, so this test can read it")
            };
            names.entry(name.clone()).or_insert(place);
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

#[test]
fn a_call_counts_however_it_is_delimited_and_not_in_a_comment_or_a_test() {
    let source = r##"
        //! counter!("in_a_module_comment")
        fn served() {
            metrics::counter!("round").increment(1);
            metrics::counter! {"curly"}.increment(1);
            gauge!["square", "label" => "value"].set(1.0);
            // counter!("in_a_line_comment")
            /* counter!("in_a_block_comment") */
            let accept = "*/*";
            select! { _ = tick() => histogram!("inside_another_macro").record(1.0) }
        }
        #[cfg(test)]
        const WAIT: u8 = 1;
        fn after_a_test_only_item() { counter!("after").increment(1); }
        #[cfg(test)]
        mod tests { fn t() { counter!("in_a_test_module").increment(1); } }
        #[cfg(test)]
        pub(crate) mod support;
        #[cfg(test)]
        #[path = "walk_tests.rs"]
        mod walk;
        #[cfg(not(test))]
        fn outside_tests() { counter!("not_in_a_test_build").increment(1); }
    "##;
    let scan = Scan::of(Path::new("src/inspect.rs"), source);
    let names: Vec<&str> = scan
        .names
        .iter()
        .map(|(_, name)| name.as_deref().expect("a literal"))
        .collect();
    assert_eq!(
        names,
        [
            "round",
            "curly",
            "square",
            "inside_another_macro",
            "after",
            "not_in_a_test_build"
        ]
    );
    assert_eq!(
        scan.test_modules,
        [
            PathBuf::from("src/inspect/support"),
            PathBuf::from("src/walk_tests.rs")
        ]
    );
    assert_eq!(
        module_of(Path::new("src/lib.rs"), "tests"),
        Path::new("src/tests")
    );
}
