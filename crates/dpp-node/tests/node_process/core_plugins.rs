//! The product group plugins of a dpp-core checkout, in a node that knows its operator.

use std::path::{Path, PathBuf};

use dpp_dal::test_harness::{TestPg, start_pg};
use ed25519_dalek::{Signer, SigningKey};
use serde_json::Value;
use sha2::{Digest, Sha256};

use super::{Node, Settings};

pub fn core() -> PathBuf {
    std::env::var_os("DPP_CORE_DIR")
        .map(PathBuf::from)
        .expect("DPP_CORE_DIR names the dpp-core checkout whose plugins are run")
}

pub fn product_groups() -> Vec<String> {
    let mut groups: Vec<String> = std::fs::read_dir(core().join("plugins/product-groups"))
        .expect("the plugins of the checkout")
        .filter_map(|entry| entry.ok()?.file_name().into_string().ok())
        .filter_map(|name| name.strip_prefix("product-group-").map(str::to_owned))
        .collect();
    groups.sort();
    assert!(!groups.is_empty());
    groups
}

/// The plugins of these product groups, signed, under the names a node looks for.
fn put_signed_plugins_into(dir: &Path, groups: &[String], publisher: &SigningKey) {
    for group in groups {
        let file = core()
            .join("plugins/target/wasm32-unknown-unknown/release")
            .join(format!("product_group_{group}.wasm"));
        let wasm = std::fs::read(&file).unwrap_or_else(|e| panic!("{}: {e}", file.display()));
        let name = dir.join(format!("product-group-{group}.wasm"));
        std::fs::write(&name, &wasm).expect("write a plugin");
        std::fs::write(
            name.with_extension("wasm.sig"),
            publisher.sign(&Sha256::digest(&wasm)).to_bytes(),
        )
        .expect("write its signature");
    }
}

/// A product group's data with every field stated.
pub fn full(group: &str) -> Value {
    let file = core()
        .join("crates/dpp-domain/tests/fixtures/full-documents")
        .join(format!("{group}.json"));
    let text = std::fs::read_to_string(&file).unwrap_or_else(|e| panic!("{}: {e}", file.display()));
    serde_json::from_str(&text).expect("JSON")
}

/// A node that found the plugins of `groups` when it started, with what they and its
/// passports are kept in.
pub async fn node_with(groups: &[String]) -> (Node, TestPg, tempfile::TempDir) {
    let publisher = SigningKey::from_bytes(&[11; 32]);
    let plugins = tempfile::tempdir().expect("a directory for the plugins");
    put_signed_plugins_into(plugins.path(), groups, &publisher);

    let pg = start_pg().await;
    let node = Node::start_with(
        &pg.app_url,
        &pg.admin_url,
        Settings {
            env: vec![
                ("PLUGINS_DIR", plugins.path().display().to_string()),
                (
                    "PLUGIN_SIGNING_KEY",
                    hex::encode(publisher.verifying_key().as_bytes()),
                ),
            ],
            ..Settings::default()
        },
    )
    .await;
    node.state_the_operator().await;
    (node, pg, plugins)
}
