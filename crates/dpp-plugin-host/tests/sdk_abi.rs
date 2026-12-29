//! A plugin built with the SDK, run in this host.
//!
//! Compiles the minimal `abi-echo` fixture (`tests/fixtures/abi-echo`) to a component and
//! runs it. Unlike the plugins of `support`, which are written by hand, this one is what
//! `export_plugin!` produces, so it shows that the SDK and this host mean the same contract.
//!
//! Run with:
//! ```sh
//! rustup target add wasm32-unknown-unknown
//! cargo test -p dpp-plugin-host --features wasm-fixture-tests --test sdk_abi
//! ```

#![cfg(feature = "wasm-fixture-tests")]

use std::path::{Path, PathBuf};
use std::process::Command;

use dpp_plugin_host::{loader::LoadedPlugin, runtime::build_engine};
use dpp_plugin_traits::{ContractVersion, PluginContext};
use ed25519_dalek::{Signer, SigningKey, VerifyingKey};
use serde_json::json;
use sha2::{Digest, Sha256};

/// Compile the `abi-echo` fixture and return the artifact path.
///
/// The fixture is a workspace-detached crate, so this builds into its own
/// `target/` dir — no contention with the dpp-engine workspace target. It is built from
/// its own directory, where `.cargo/config.toml` selects the linker that writes components.
fn build_fixture_wasm() -> PathBuf {
    let fixture_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/abi-echo");
    let status = Command::new(env!("CARGO"))
        .current_dir(&fixture_dir)
        .args(["build", "--release", "--target", "wasm32-unknown-unknown"])
        .status()
        .expect("failed to spawn cargo to build the abi-echo fixture");
    assert!(
        status.success(),
        "abi-echo fixture failed to compile to wasm32-unknown-unknown \
         (is the target installed? `rustup target add wasm32-unknown-unknown`)"
    );
    let wasm = fixture_dir.join("target/wasm32-unknown-unknown/release/abi_echo.wasm");
    assert!(
        wasm.is_file(),
        "expected fixture wasm at {}",
        wasm.display()
    );
    wasm
}

/// Sign `wasm` the way a publisher does: a detached Ed25519 signature over its
/// SHA-256, written to `{wasm}.sig`. Returns the key the host must pin.
///
/// The host refuses an unsigned plugin unless `ALLOW_UNSIGNED_PLUGINS` is set,
/// and setting it means mutating the process environment. Signing instead loads
/// the fixture through the same verified path a production plugin takes.
fn sign_fixture(wasm: &Path) -> VerifyingKey {
    let key = SigningKey::from_bytes(&[11; 32]);
    let bytes = std::fs::read(wasm).expect("read fixture wasm");
    let signature = key.sign(&Sha256::digest(&bytes));
    let mut sig_path = wasm.as_os_str().to_owned();
    sig_path.push(".sig");
    std::fs::write(PathBuf::from(sig_path), signature.to_bytes()).expect("write fixture .sig");
    key.verifying_key()
}

/// One test, one fixture build: a single `#[test]` avoids parallel cargo
/// invocations racing on the fixture's target dir.
#[test]
fn a_plugin_built_with_the_sdk_runs_in_this_host() {
    let engine = build_engine().expect("build engine");
    let wasm = build_fixture_wasm();
    let publisher = sign_fixture(&wasm);

    let plugin = LoadedPlugin::from_file(&engine, &wasm, "abi-echo", Some(&publisher))
        .expect("load a plugin the SDK built");
    assert!(plugin.signature_verified());
    assert_eq!(plugin.contract, ContractVersion::CURRENT);
    assert_eq!(plugin.descriptor.schemas.len(), 1);
    assert_eq!(plugin.descriptor.schemas[0].max_version, "1.0.0");

    let context = |day: &str, schema: &str| PluginContext {
        law_in_force_on: Some(day.to_owned()),
        schema_version: Some(schema.to_owned()),
    };

    // Data goes in, a metric and a finding come out, and the plugin saw the date.
    let ok = plugin
        .invoke_calculate(&json!({ "co2e": 42.5 }), &context("2031-05-04", "1.0.0"))
        .expect("calculate on valid input");
    assert_eq!(ok.co2e_score, Some(42.5));
    assert_eq!(ok.warnings[0].message, "2031-05-04");
    assert_eq!(
        ok.ruleset_version.as_deref(),
        Some("product-group-abi-echo@0.0.0")
    );

    // Data the plugin refuses, and a schema version it does not declare, are errors.
    for (data, schema) in [
        (json!({ "missing": "co2e" }), "1.0.0"),
        (json!({ "co2e": 1.0 }), "1.1.0"),
    ] {
        let err = plugin
            .invoke_calculate(&data, &context("2031-05-04", schema))
            .expect_err("the plugin refuses this");
        assert!(
            err.to_string().starts_with("plugin reported an error"),
            "{err}"
        );
    }
}
