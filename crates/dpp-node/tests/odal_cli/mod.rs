//! The real `odal`, for the suites that run it against a real node.
//!
//! # 🚨 `odal` is another package's binary
//!
//! Cargo only exposes a package's own binaries to its tests, so this looks for
//! `odal` beside `dpp-node` and fails, saying so, when it is not there. Build it
//! first: `cargo build -p dpp-cli --bin odal`. `just test-integration` and CI do.

// Each suite uses its own part of this.
#![allow(dead_code)]

#[cfg(unix)]
pub mod terminal;

use std::cell::RefCell;
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use crate::node_process::{ADMIN_USER, printed};

/// The `odal` binary this workspace builds, beside `dpp-node`.
fn odal_binary() -> PathBuf {
    let path = Path::new(env!("CARGO_BIN_EXE_dpp-node"))
        .with_file_name(format!("odal{}", std::env::consts::EXE_SUFFIX));
    assert!(
        path.is_file(),
        "{} is not built. This test drives the real CLI, which is another package's \
         binary that cargo does not build for this one: run \
         `cargo build -p dpp-cli --bin odal` first (`just test-integration` and CI do).",
        path.display()
    );
    let version = Command::new(&path)
        .arg("--version")
        .output()
        .expect("run odal --version");
    assert_eq!(
        String::from_utf8_lossy(&version.stdout).trim(),
        format!("odal {}", env!("CARGO_PKG_VERSION")),
        "{} is from another version of this workspace; rebuild it",
        path.display()
    );
    path
}

/// Whether `command` begins with the words of one of `groups`.
pub fn is_in(groups: &[&str], command: &str) -> bool {
    groups.iter().any(|group| {
        command
            .strip_prefix(group)
            .is_some_and(|rest| rest.is_empty() || rest.starts_with(' '))
    })
}

/// `odal`, run as an operator runs it: its own home, the admin password from
/// the environment, and no terminal.
pub struct Odal {
    bin: PathBuf,
    pub home: tempfile::TempDir,
    admin_password: String,
    /// Every command run, up to its first argument that cannot be the name of one.
    ran: RefCell<BTreeSet<String>>,
}

/// The command of `every` that `line` runs: the longest that it begins with, so
/// `registry handle` is that and not also `registry`, which does something of its own.
pub fn command_of<'a>(every: &'a [String], line: &str) -> Option<&'a String> {
    every
        .iter()
        .filter(|command| {
            line.strip_prefix(command.as_str())
                .is_some_and(|rest| rest.is_empty() || rest.starts_with(' '))
        })
        .max_by_key(|command| command.len())
}

impl Odal {
    pub fn new(admin_password: impl Into<String>) -> Odal {
        Odal {
            bin: odal_binary(),
            home: tempfile::tempdir().expect("odal home"),
            admin_password: admin_password.into(),
            ran: RefCell::default(),
        }
    }

    /// `odal` with `args` and an operator's environment, for a suite that starts it
    /// its own way.
    pub fn command(&self, args: &[&str]) -> Command {
        let mut command = Command::new(&self.bin);
        command
            .args(args)
            .current_dir(self.home.path())
            .env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap_or_default())
            .env("HOME", self.home.path())
            .env("ADMIN_PASSWORD", &self.admin_password);
        command
    }

    pub fn run(&self, args: &[&str]) -> Output {
        let words: Vec<&str> = args
            .iter()
            .copied()
            .take_while(|a| a.bytes().all(|b| b.is_ascii_lowercase() || b == b'-'))
            .take_while(|a| !a.starts_with('-'))
            .collect();
        self.ran.borrow_mut().insert(words.join(" "));
        self.command(args)
            .stdin(Stdio::null())
            .output()
            .expect("run odal")
    }

    /// Run `args` and return everything it printed; fail unless it succeeded.
    pub fn ok(&self, args: &[&str]) -> String {
        let output = self.run(args);
        let printed = printed(&output);
        assert!(output.status.success(), "odal {args:?} failed:\n{printed}");
        printed
    }

    /// Run `args` and return everything it printed; fail unless it was refused.
    pub fn refused(&self, args: &[&str]) -> String {
        let output = self.run(args);
        let printed = printed(&output);
        assert!(
            !output.status.success(),
            "odal {args:?} reported success:\n{printed}"
        );
        printed
    }

    /// Those of `every` command (`passport transfer accept`) that were run.
    pub fn has_run<'a>(&self, every: &'a [String]) -> BTreeSet<&'a String> {
        let ran = self.ran.borrow();
        ran.iter()
            .filter_map(|line| command_of(every, line))
            .collect()
    }

    /// Every command `odal --help` offers, without its arguments: `passport list`.
    pub fn every_command(&self) -> Vec<String> {
        fn below(odal: &Odal, path: &[String], found: &mut Vec<String>) {
            let mut args: Vec<&str> = path.iter().map(String::as_str).collect();
            args.push("--help");
            let help = odal.command(&args).output().expect("run odal --help");
            let help = String::from_utf8(help.stdout).expect("help is UTF-8");
            let names: Vec<&str> = help
                .lines()
                .skip_while(|line| *line != "Commands:")
                .skip(1)
                .take_while(|line| !line.is_empty())
                // A name stands at two spaces, and the text beside it further in.
                .filter_map(|line| line.strip_prefix("  "))
                .filter(|line| !line.starts_with(' '))
                .filter_map(|line| line.split_whitespace().next())
                .filter(|name| *name != "help")
                .collect();
            if names.is_empty() || !path.is_empty() && help.contains("[COMMAND]") {
                found.push(path.join(" "));
            }
            for name in names {
                let mut path = path.to_vec();
                path.push(name.to_owned());
                below(odal, &path, found);
            }
        }
        let mut found = Vec::new();
        below(self, &[], &mut found);
        found
    }

    /// Save where the node is, as the first command an operator runs.
    pub fn init(&self, node: &str) {
        self.ok(&[
            "init",
            "--node-url",
            node,
            "--resolver-url",
            "http://127.0.0.1:1",
        ]);
    }

    /// The API key `odal bootstrap` saved for the default profile.
    pub fn saved_key(&self) -> String {
        let credentials =
            fs::read_to_string(self.home.path().join(".config/odal/credentials.toml"))
                .expect("bootstrap saves the key to ~/.config/odal/credentials.toml");
        credentials
            .lines()
            .find_map(|line| line.strip_prefix("default = \""))
            .and_then(|rest| rest.strip_suffix('"'))
            .expect("a default key in credentials.toml")
            .to_owned()
    }

    /// A file in `odal`'s own directory, which its commands name as it is.
    pub fn file(&self, name: &str, content: impl AsRef<[u8]>) -> String {
        fs::write(self.home.path().join(name), content).expect("write a file for odal");
        name.to_owned()
    }

    pub fn read(&self, name: &str) -> String {
        fs::read_to_string(self.home.path().join(name)).expect("read a file odal wrote")
    }
}

pub fn bootstrap_args() -> Vec<&'static str> {
    vec![
        "bootstrap",
        "--legal-name",
        "Operator Paths GmbH",
        "--country",
        "DE",
        "--address",
        "Musterstrasse 1, 10115 Berlin",
        "--contact-email",
        "ops@example.com",
        "--admin-user",
        ADMIN_USER,
    ]
}
