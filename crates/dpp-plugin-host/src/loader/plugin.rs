//! `LoadedPlugin`: a compiled, signature-verified product group plugin, ready to be
//! started once per call.

use std::path::Path;

use anyhow::Result;
use dpp_common::event_codes;
use ed25519_dalek::VerifyingKey;
use wasmtime::Engine;
use wasmtime::component::Component;

use dpp_domain::compliance::ComplianceResult;
use dpp_plugin_traits::{
    ContractVersion, PluginContext, PluginDescriptor, PluginRefusal, check_contract,
};

use super::signing::verify_plugin_signature_over;
use crate::host::plugin_result_to_compliance;
use crate::{answer, runtime};

/// Whether unsigned plugin loading is explicitly opted into, from the
/// `ALLOW_UNSIGNED_PLUGINS` value. Pure (takes the value) so it is testable
/// without mutating the process-global environment.
fn unsigned_allowed(env_value: Option<&str>) -> bool {
    matches!(env_value, Some(v) if v.eq_ignore_ascii_case("true"))
}

/// How a plain WebAssembly module starts. A component has another number in the last four
/// bytes.
const PLAIN_MODULE: &[u8] = b"\0asm\x01\0\0\0";

/// How a plugin precompiled by Wasmtime starts: it is an ELF file.
const NATIVE_CODE: &[u8] = b"\x7fELF";

/// Text a plugin wrote, fit for one line of a log or a message.
fn one_line(text: impl std::fmt::Display) -> String {
    text.to_string().replace(char::is_control, " ")
}

/// A compiled product group plugin this host has agreed to run.
pub struct LoadedPlugin {
    engine: Engine,
    component: Component,
    pub product_group_key: String,
    /// The version of the contract the plugin was built for.
    pub contract: ContractVersion,
    /// What the plugin said about itself when it was loaded.
    pub descriptor: PluginDescriptor,
    /// Whether this artifact's detached signature was checked against a pinned
    /// publisher key before it was compiled. Private and set only in
    /// [`from_file`](Self::from_file), at the one place the check happens, so
    /// nothing downstream has to infer it from whether a key was configured.
    signature_verified: bool,
}

impl LoadedPlugin {
    /// True when the artifact was signature-verified at load, false when it was
    /// loaded under `ALLOW_UNSIGNED_PLUGINS=true` with no key configured.
    ///
    /// An unverified plugin is code nobody vouched for deciding compliance
    /// determinations, so a caller rating the node's compliance trust must not
    /// count it as coverage.
    #[must_use]
    pub fn signature_verified(&self) -> bool {
        self.signature_verified
    }

    /// Compile a `.wasm` file into a `LoadedPlugin`.
    ///
    /// If `trusted_key` is `Some`, the loader verifies a detached Ed25519
    /// signature in `{path}.sig` over the SHA-256 digest of the `.wasm` file.
    /// If verification fails or the `.sig` file is missing, loading is refused.
    ///
    /// If `trusted_key` is `None`, signature verification is skipped. This is
    /// intended **only** for development and testing. Production deployments
    /// must always provide a key.
    pub fn from_file(
        engine: &Engine,
        path: &Path,
        product_group_key: &str,
        trusted_key: Option<&VerifyingKey>,
    ) -> Result<Self> {
        // Read the artifact once. The bytes that are verified are the bytes that are
        // loaded: a second read of the path could return a file written in between.
        let artifact = std::fs::read(path)
            .map_err(|e| anyhow::anyhow!("failed to read {}: {e}", path.display()))?;
        let signature_verified = if let Some(key) = trusted_key {
            if let Err(e) = verify_plugin_signature_over(path, &artifact, key) {
                tracing::warn!(
                    code = event_codes::PLUGIN_REFUSED,
                    path = %path.display(),
                    product_group = product_group_key,
                    error = %e,
                    "Wasm plugin refused — signature verification failed"
                );
                return Err(e);
            }
            true
        } else {
            // No trusted key configured. Unsigned loading is a development-only
            // convenience and must be explicitly opted into — otherwise a
            // misconfigured production deploy would silently run unverified
            // plugins. Fail closed unless `ALLOW_UNSIGNED_PLUGINS=true`.
            let allow_unsigned =
                unsigned_allowed(std::env::var("ALLOW_UNSIGNED_PLUGINS").ok().as_deref());
            if !allow_unsigned {
                return Err(anyhow::anyhow!(
                    "refusing to load unsigned plugin {}: no trusted key is configured and \
                     ALLOW_UNSIGNED_PLUGINS is not set (production must provide a key)",
                    path.display()
                ));
            }
            tracing::warn!(
                path = %path.display(),
                "loading Wasm plugin WITHOUT signature verification \
                 (ALLOW_UNSIGNED_PLUGINS=true) — not safe for production"
            );
            false
        };

        // A precompiled plugin is native code. Loading one runs it outside the sandbox, and it
        // keeps the code of the runtime that built it, so a fix in the runtime would not reach
        // it. The node compiles every plugin itself. A file of the kind is refused, never
        // skipped: its product group would run without rules.
        if artifact.starts_with(NATIVE_CODE)
            || path
                .extension()
                .is_some_and(|extension| extension == "cwasm")
        {
            return Err(anyhow::anyhow!(
                "refusing {}: it is a precompiled plugin (`.cwasm`), and this node compiles \
                 plugins itself. Put the signed `.wasm` of the same plugin in its place",
                path.display()
            ));
        }
        // What every plugin was before contract 2.0. The runtime would say that it cannot
        // parse the file, which does not tell an operator what to do.
        if artifact.starts_with(PLAIN_MODULE) {
            return Err(anyhow::anyhow!(
                "failed to compile {}: it is a plain WebAssembly module, as plugins were \
                 before plugin contract {}. Build it again with a dpp-plugin-sdk of that \
                 contract, and sign it again",
                path.display(),
                ContractVersion::CURRENT
            ));
        }
        tracing::info!(path = %path.display(), product_group = product_group_key, "compiling Wasm plugin");
        let component = Component::new(engine, &artifact)
            .map_err(|e| anyhow::anyhow!("failed to compile {}: {e}", path.display()))?;

        let refuse = |why: PluginRefusal| {
            let why = one_line(why);
            tracing::warn!(
                code = event_codes::PLUGIN_REFUSED,
                path = %path.display(),
                product_group = product_group_key,
                reason = %why,
                "Wasm plugin refused — this host does not run it"
            );
            anyhow::anyhow!("plugin '{product_group_key}' refused: {why}")
        };

        // Both questions are asked before any product data reaches the plugin, and the
        // first before any of its code runs: the names are part of the compiled file.
        let names = component.component_type();
        let contract = check_contract(
            names.imports(engine).map(|(name, _)| name),
            names.exports(engine).map(|(name, _)| name),
        )
        .map_err(refuse)?;
        let descriptor = answer::descriptor(runtime::call(engine, &component, |guest, store| {
            guest.call_describe(store)
        })?);
        // The key comes from the file name. A file under the wrong name would judge one
        // kind of product by the rules of another.
        descriptor
            .check_product_group(product_group_key)
            .map_err(refuse)?;

        tracing::debug!(
            product_group = product_group_key,
            contract = %contract,
            plugin_version = ?descriptor.version,
            "plugin describe() cached"
        );

        Ok(Self {
            engine: engine.clone(),
            component,
            product_group_key: product_group_key.to_owned(),
            contract,
            descriptor,
            signature_verified,
        })
    }

    /// Start the plugin and have it assess `data`.
    ///
    /// `context` is what the node knows and the data does not state. It goes beside the
    /// data, so a plugin is given the data the passport holds and nothing else.
    ///
    /// The result names the plugin and its version in `ruleset_version`. It is stored with
    /// the passport for years, and another version may come to another verdict.
    pub fn invoke_calculate(
        &self,
        data: &serde_json::Value,
        context: &PluginContext,
    ) -> Result<ComplianceResult> {
        let data = serde_json::to_string(data)?;
        let context = answer::context(context);
        let assessed = runtime::call(&self.engine, &self.component, |guest, store| {
            guest.call_calculate_metrics(store, &data, &context)
        })?
        .map_err(|e| anyhow::anyhow!("plugin reported an error: {}", one_line(answer::error(e))))?;
        let mut result = plugin_result_to_compliance(&answer::result(assessed)?);
        result.ruleset_version = Some(format!(
            "product-group-{}@{}",
            self.product_group_key, self.descriptor.version
        ));
        Ok(result)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::runtime::build_engine;
    use crate::support::{COMPLIANT, Does, Fake, NON_COMPLIANT, NOT_ASSESSED};
    use dpp_domain::compliance::ComplianceStatus;
    use ed25519_dalek::SigningKey;
    use serde_json::json;
    use tempfile::TempDir;

    fn write_plugin_file(dir: &TempDir, wasm: &[u8]) -> std::path::PathBuf {
        let path = dir.path().join("plugin.wasm");
        std::fs::write(&path, wasm).unwrap();
        path
    }

    /// Load a plugin without a trusted key — the development path. Opts into
    /// unsigned loading explicitly, mirroring what a real dev/CI deploy must do.
    fn load_unsigned(engine: &Engine, path: &Path, product_group: &str) -> Result<LoadedPlugin> {
        // Safe: every caller sets the same value, so concurrent sets are benign.
        unsafe { std::env::set_var("ALLOW_UNSIGNED_PLUGINS", "true") };
        LoadedPlugin::from_file(engine, path, product_group, None)
    }

    fn load(fake: &Fake) -> Result<LoadedPlugin> {
        let dir = TempDir::new().unwrap();
        let path = write_plugin_file(&dir, &fake.component());
        load_unsigned(&build_engine().unwrap(), &path, "battery")
    }

    fn refused(fake: &Fake) -> String {
        match load(fake) {
            Ok(_) => panic!("this plugin must be refused"),
            Err(e) => e.to_string(),
        }
    }

    fn assess(does: Does) -> Result<ComplianceResult> {
        load(&Fake::that(does))
            .expect("the plugin itself is fine")
            .invoke_calculate(&json!({}), &PluginContext::default())
    }

    fn failure(does: Does) -> String {
        assess(does)
            .expect_err("this answer must not be taken")
            .to_string()
    }

    #[test]
    fn unsigned_allowed_only_when_explicitly_opted_in() {
        // The refusal decision is a pure function of the env value, so it can be
        // asserted deterministically without racing the process-global env.
        assert!(unsigned_allowed(Some("true")));
        assert!(unsigned_allowed(Some("TRUE")));
        assert!(!unsigned_allowed(Some("false")));
        assert!(!unsigned_allowed(Some("1")));
        assert!(!unsigned_allowed(Some("")));
        assert!(!super::unsigned_allowed(None));
    }

    #[test]
    fn from_file_refuses_when_signature_verification_fails() {
        let engine = build_engine().unwrap();
        let dir = TempDir::new().unwrap();
        // Any bytes work — verification happens before the file is read as wasm,
        // and there's no `.sig` file at all.
        let path = write_plugin_file(&dir, b"not real wasm bytes");
        let trusted_key = SigningKey::from_bytes(&[9; 32]).verifying_key();

        let err = match LoadedPlugin::from_file(&engine, &path, "battery", Some(&trusted_key)) {
            Ok(_) => panic!("missing signature must refuse to load"),
            Err(e) => e,
        };
        assert!(err.to_string().contains("signature file not found"));
    }

    /// `signature_verified` reports the branch that admitted the artifact: the
    /// same plugin is `false` under the unsigned opt-in and `true` once a pinned
    /// key has checked its signature.
    #[test]
    fn signature_verified_reports_which_load_path_admitted_the_plugin() {
        use ed25519_dalek::Signer;
        use sha2::{Digest, Sha256};

        let engine = build_engine().unwrap();
        let dir = TempDir::new().unwrap();
        let wasm = Fake::battery(1.5).component();
        let path = write_plugin_file(&dir, &wasm);

        let unsigned = load_unsigned(&engine, &path, "battery").unwrap();
        assert!(!unsigned.signature_verified());

        let signer = SigningKey::from_bytes(&[21; 32]);
        std::fs::write(
            dir.path().join("plugin.wasm.sig"),
            signer.sign(&Sha256::digest(&wasm)).to_bytes(),
        )
        .unwrap();
        let signed =
            LoadedPlugin::from_file(&engine, &path, "battery", Some(&signer.verifying_key()))
                .unwrap();
        assert!(signed.signature_verified());
    }

    #[test]
    fn a_loaded_plugin_keeps_what_it_said_about_itself() {
        let plugin = load(&Fake::battery(1.5)).unwrap();
        assert_eq!(plugin.contract, ContractVersion::CURRENT);
        assert_eq!(plugin.descriptor.product_group, "battery");
        assert_eq!(plugin.descriptor.version, "1.2.3");
        assert_eq!(plugin.descriptor.schemas[0].max_version, "99.0.0");
    }

    #[test]
    fn a_plugin_this_host_cannot_run_is_refused_with_the_reason() {
        let fine = || Fake::battery(1.5);
        let another_contract = Fake {
            contract: "3.0.0",
            ..fine()
        };
        let another_product_group = Fake {
            product_group: "toy",
            ..fine()
        };
        let asks_for_something = Fake {
            imports: true,
            ..fine()
        };
        for (fake, why) in [
            (another_contract, "built for contract 3.0"),
            (another_product_group, "serves `toy`, not `battery`"),
            (asks_for_something, "a plugin may import nothing"),
        ] {
            let message = refused(&fake);
            assert!(message.contains(why), "{why}: {message}");
        }
    }

    /// A plugin built for the contract before components is a plain module.
    #[test]
    fn a_plain_module_is_refused() {
        let dir = TempDir::new().unwrap();
        let path = write_plugin_file(&dir, &wat::parse_str("(module)").unwrap());
        let Err(e) = load_unsigned(&build_engine().unwrap(), &path, "battery") else {
            panic!("a plain module must be refused");
        };
        assert!(e.to_string().contains("Build it again"), "{e}");
    }

    #[test]
    fn an_assessment_becomes_a_determination_that_names_the_plugin() {
        let result = assess(Does::Assess(NON_COMPLIANT, vec![("co2e_score", 1.5)], 2)).unwrap();
        assert_eq!(result.compliance_status, ComplianceStatus::NonCompliant);
        assert_eq!(result.co2e_score, Some(1.5));
        assert_eq!(result.violations.len(), 2);
        assert_eq!(result.violations[1].code, "fake.found");
        assert_eq!(result.violations[1].field, "/field");
        assert_eq!(
            result.ruleset_version.as_deref(),
            Some("product-group-battery@1.2.3")
        );
    }

    #[test]
    fn what_the_plugin_reports_as_its_own_error_is_marked_as_that() {
        // Text a metric is taken from. The plugin must not be able to write it.
        let message = failure(Does::Fail("fuel exhausted"));
        assert!(message.starts_with("plugin reported an error"), "{message}");
        // Nor a second line, which a log would show as one of the node's own.
        let message = failure(Does::Fail("a\r\nb"));
        assert!(message.ends_with("a  b"), "{message:?}");
    }

    /// The SDK sends none of these.
    #[test]
    fn an_answer_that_contradicts_itself_is_refused() {
        for does in [
            Does::Assess(NOT_ASSESSED, vec![("a", 1.0), ("a", 2.0)], 0),
            Does::Assess(NOT_ASSESSED, vec![("a", f64::NAN)], 0),
            Does::Assess(NOT_ASSESSED, vec![("a", f64::INFINITY)], 0),
            Does::Assess(NON_COMPLIANT, vec![], 0),
            Does::Assess(NOT_ASSESSED, vec![], 1),
            Does::Assess(COMPLIANT, vec![], 1),
        ] {
            let message = failure(does);
            assert!(message.starts_with("plugin answer refused"), "{message}");
        }
    }

    /// The text is in the plugin's memory once, and would be copied into the node's three
    /// hundred times.
    #[test]
    fn an_answer_that_is_too_large_is_refused() {
        let message = failure(Does::Repeat);
        assert!(message.starts_with("plugin did not answer"), "{message}");
    }

    #[test]
    fn a_limit_that_was_hit_is_named() {
        assert!(failure(Does::Loop).starts_with("fuel exhausted"));
        assert!(failure(Does::GrowMemory).starts_with("memory cap exceeded"));
    }
}
