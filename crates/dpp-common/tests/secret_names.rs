//! Every setting that can be read from a file is read by `dpp_common::secret`,
//! and by nothing else.
//!
//! A second reader of one of those names takes the variable only. A node whose
//! operator gave the file form would then run as if the secret were not set,
//! which for several of them means a placeholder adapter and no error.
//!
//! This reads the sources of every crate and of the CLI. It sees a read whose
//! name is written in the call: not one through a constant or a lookup, so a
//! new reader of those still needs a reviewer.

use std::path::{Path, PathBuf};

use dpp_common::secret::NAMES;

/// The names in `NAMES` that `source` reads from the environment itself: a call
/// of a function whose name ends in `var` or `var_os`, other than the two that
/// write, with one of them as its first argument.
fn direct_reads(source: &str) -> Vec<&'static str> {
    // As one text without comment lines, so that a call rustfmt has split over
    // several lines is still read.
    let code = source
        .lines()
        .filter(|line| !line.trim_start().starts_with("//"))
        .collect::<Vec<_>>()
        .join("\n");
    let is_identifier = |c: char| c.is_ascii_alphanumeric() || c == '_';
    let mut found = Vec::new();
    for (at, _) in code.match_indices('(') {
        let before = code[..at].trim_end();
        let called = before
            .rsplit(|c: char| !is_identifier(c))
            .next()
            .unwrap_or_default();
        if !(called.ends_with("var") || called.ends_with("var_os"))
            || ["set_var", "remove_var"].contains(&called)
        {
            continue;
        }
        let Some(argument) = code[at + 1..].trim_start().strip_prefix('"') else {
            continue;
        };
        let name = argument.split('"').next().unwrap_or_default();
        found.extend(NAMES.iter().find(|listed| **listed == name));
    }
    found
}

fn rust_sources(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).expect("a source directory") {
        let path = entry.expect("an entry").path();
        if path.is_dir() {
            rust_sources(&path, out);
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.push(path);
        }
    }
}

#[test]
fn a_secret_that_has_a_file_form_is_read_in_one_place() {
    let workspace = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let mut files = Vec::new();
    rust_sources(&workspace.join("cli/src"), &mut files);
    for entry in std::fs::read_dir(workspace.join("crates")).expect("the crates") {
        rust_sources(&entry.expect("a crate").path().join("src"), &mut files);
    }
    let own = Path::new("dpp-common/src/secret.rs");
    assert!(files.iter().any(|f| f.ends_with(own)), "{files:?}");

    let elsewhere: Vec<String> = files
        .iter()
        .filter(|f| !f.ends_with(own))
        .flat_map(|f| {
            let source = std::fs::read_to_string(f).expect("a source file");
            direct_reads(&source)
                .into_iter()
                .map(|name| format!("{}: {name}", f.display()))
        })
        .collect();
    assert!(
        elsewhere.is_empty(),
        "read these with `dpp_common::secret`, which takes the file form too: {elsewhere:#?}"
    );
}

#[test]
fn the_scan_finds_a_read_however_it_is_laid_out_and_no_write() {
    let source = r#"
        let a = std::env::var("REDIS_URL");
        let b = var("NATS_URL")?;
        let c = std::env::var_os(
            "ADMIN_PASSWORD",
        );
        let d = optional_var ("DATABASE_URL");
        // std::env::var("SEAL_EIDEASY_HMAC_KEY")
        std::env::set_var("KEY_STORE_PASSPHRASE", value);
        std::env::remove_var("KEY_STORE_PASSPHRASE");
        let e = secret::optional("REDIS_URL")?;
        let f = std::env::var("PORT");
    "#;
    assert_eq!(
        direct_reads(source),
        ["REDIS_URL", "NATS_URL", "ADMIN_PASSWORD", "DATABASE_URL"]
    );
}
