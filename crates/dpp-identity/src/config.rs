//! Runtime configuration for the identity service, loaded from environment variables.

use anyhow::{Context, Result};

/// Runtime configuration for the dpp-identity service.
///
/// All values are required unless the field carries a documented default.
///
/// `Debug` is implemented by hand: the derived one printed
/// `key_store_passphrase`, which decrypts this service's Ed25519 signing keys.
#[derive(Clone)]
pub struct Config {
    /// Path to the AES-256-GCM encrypted key store file.
    pub key_store_path: String,

    /// Passphrase used to derive the AES key for the key store.
    pub key_store_passphrase: String,

    /// The `did:web` base URL for this identity service, e.g. `https://identity.odal-node.io`
    pub did_web_base_url: String,

    /// Port to listen on (default: 8002)
    pub port: u16,
    pub log_level: String,
}

impl std::fmt::Debug for Config {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Config")
            .field("key_store_path", &self.key_store_path)
            .field("key_store_passphrase", &dpp_common::config::REDACTED)
            .field("did_web_base_url", &self.did_web_base_url)
            .field("port", &self.port)
            .field("log_level", &self.log_level)
            .finish()
    }
}

impl Config {
    /// Load configuration from environment variables.
    ///
    /// **Required**: `KEY_STORE_PATH`, `KEY_STORE_PASSPHRASE`, `DID_WEB_BASE_URL`.
    /// **Optional**: `PORT` (default 8002), `LOG_LEVEL` (default `"info"`).
    ///
    /// # Errors
    ///
    /// Returns an error if any required variable is absent, if `DID_WEB_BASE_URL` is
    /// not an origin, or if `PORT` cannot be parsed as a valid port number.
    pub fn from_env() -> Result<Self> {
        Ok(Self {
            key_store_path: var("KEY_STORE_PATH")?,
            key_store_passphrase: var("KEY_STORE_PASSPHRASE")?,
            did_web_base_url: dpp_common::config::did_web_base_url()?,
            port: std::env::var("PORT")
                .unwrap_or_else(|_| "8002".into())
                .parse()
                .context("PORT must be a valid u16")?,
            log_level: std::env::var("LOG_LEVEL").unwrap_or_else(|_| "info".into()),
        })
    }
}

fn var(name: &str) -> Result<String> {
    std::env::var(name).with_context(|| format!("missing required env var: {name}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_does_not_print_the_key_store_passphrase() {
        let cfg = Config {
            key_store_path: "/var/lib/odal/keystore.json".into(),
            key_store_passphrase: "passphrase-must-not-leak".into(),
            did_web_base_url: "https://identity.example.com".into(),
            port: 8002,
            log_level: "info".into(),
        };
        let rendered = format!("{cfg:?}");
        assert!(
            !rendered.contains("passphrase-must-not-leak"),
            "Debug leaked the key store passphrase: {rendered}"
        );
        // The path is not a secret and is the field you actually need in a log.
        assert!(
            rendered.contains("/var/lib/odal/keystore.json"),
            "{rendered}"
        );
    }

    #[test]
    fn a_missing_required_variable_reports_its_name() {
        use std::time::{SystemTime, UNIX_EPOCH};

        let name = format!(
            "DPP_IDENTITY_TEST_MISSING_{}_{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("the system clock is after the Unix epoch")
                .as_nanos()
        );
        assert!(std::env::var_os(&name).is_none(), "{name} must be unset");

        let error = var(&name).expect_err("a required variable must not default");

        assert_eq!(
            error.to_string(),
            format!("missing required env var: {name}")
        );
    }

    #[test]
    #[serial_test::serial]
    fn a_did_web_base_url_with_a_path_stops_the_service() {
        let (_dir, passphrase) = crate::test_support::temp_keystore_passphrase();
        let set = |base: &str| {
            // Sound: the only test of this crate that changes the environment, and serial.
            unsafe {
                std::env::set_var("KEY_STORE_PATH", "/var/lib/odal/keystore.json");
                std::env::set_var("KEY_STORE_PASSPHRASE", &passphrase);
                std::env::set_var("DID_WEB_BASE_URL", base);
                std::env::set_var("PORT", "8002");
            }
        };
        set("https://example.com/operators/acme");
        let refused = Config::from_env();
        set("https://example.com/");
        let read = Config::from_env();
        for name in [
            "KEY_STORE_PATH",
            "KEY_STORE_PASSPHRASE",
            "DID_WEB_BASE_URL",
            "PORT",
        ] {
            unsafe { std::env::remove_var(name) };
        }
        let refused = refused.unwrap_err().to_string();
        assert!(refused.contains("DID_WEB_BASE_URL"), "{refused}");
        assert_eq!(read.unwrap().did_web_base_url, "https://example.com");
    }
}
