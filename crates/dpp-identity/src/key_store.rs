//! Opening the key store, and which algorithms an operator may choose a key under.
//!
//! Both binaries that hold a key store (the fused node and the standalone identity
//! service) open it and provision the `root` key the same way, so the two steps
//! live here once.

use std::path::Path;

use anyhow::Context;
use dpp_common::event_codes;
use dpp_crypto::jws::KeyAlgorithm;
use dpp_crypto::keystore::{KeyStore, KeyStoreLocked, KeyStoreMissing};

/// The environment variable naming the algorithm a key is **generated** under when
/// the node provisions its signing key: `EdDSA` (the default), `ES256`, `ES384` or
/// `ES512`.
///
/// It decides the key a store gets the first time it has none. It does not change
/// a key that exists: moving a node to another algorithm is a rotation.
pub const SIGNING_KEY_ALGORITHM: &str = "SIGNING_KEY_ALGORITHM";

/// The explicit set of signing-key algorithms this node offers.
///
/// `KeyAlgorithm` is non-exhaustive: a new algorithm from core stays unavailable
/// until it is deliberately added here.
pub const OFFERED: [KeyAlgorithm; 4] = [
    KeyAlgorithm::Ed25519,
    KeyAlgorithm::EcdsaP256,
    KeyAlgorithm::EcdsaP384,
    KeyAlgorithm::EcdsaP521,
];

/// A key algorithm this node does not offer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NotOffered {
    /// What was asked for, as written.
    pub requested: String,
}

impl std::fmt::Display for NotOffered {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{:?} is not a signing algorithm this node offers: use ",
            self.requested
        )?;
        for (index, algorithm) in OFFERED.iter().enumerate() {
            if index > 0 {
                f.write_str(if index + 1 == OFFERED.len() {
                    " or "
                } else {
                    ", "
                })?;
            }
            write!(f, "\"{}\"", algorithm.jose_alg())?;
            if *algorithm == KeyAlgorithm::Ed25519 {
                f.write_str(" (the default)")?;
            }
        }
        Ok(())
    }
}

impl std::error::Error for NotOffered {}

/// The algorithms an operator may choose, and the one that is chosen when none is.
///
/// Ed25519 is the default. The explicit list in [`OFFERED`] controls which
/// algorithms operators may choose; core algorithms not listed there are refused.
///
/// # Errors
///
/// [`NotOffered`] for any other algorithm.
pub fn offered(algorithm: KeyAlgorithm) -> Result<KeyAlgorithm, NotOffered> {
    if OFFERED.contains(&algorithm) {
        Ok(algorithm)
    } else {
        Err(NotOffered {
            requested: algorithm.jose_alg().to_owned(),
        })
    }
}

/// [`offered`], read from a JOSE `alg` name as an operator writes it.
///
/// # Errors
///
/// [`NotOffered`] for a name core does not know and for one it knows and this node
/// does not offer.
pub fn offered_by_name(name: &str) -> Result<KeyAlgorithm, NotOffered> {
    KeyAlgorithm::from_jose_alg(name.trim())
        .ok_or_else(|| NotOffered {
            requested: name.to_owned(),
        })
        .and_then(offered)
}

/// The algorithm [`SIGNING_KEY_ALGORITHM`] names, or Ed25519 when it is unset or blank.
///
/// # Errors
///
/// [`NotOffered`] when it names an algorithm this node does not offer, or is set to
/// a value that is not Unicode, so a typo stops the boot and does not quietly
/// generate an Ed25519 key.
pub fn signing_key_algorithm_from_env() -> Result<KeyAlgorithm, NotOffered> {
    signing_key_algorithm(std::env::var_os(SIGNING_KEY_ALGORITHM).as_deref())
}

/// [`signing_key_algorithm_from_env`] over the variable's raw value, `None` when it
/// is unset. Only an unset or blank value means the default: a value that is set
/// and cannot be read is refused like a name that is not offered.
fn signing_key_algorithm(value: Option<&std::ffi::OsStr>) -> Result<KeyAlgorithm, NotOffered> {
    let Some(value) = value else {
        return Ok(KeyAlgorithm::Ed25519);
    };
    match value.to_str() {
        Some(name) if name.trim().is_empty() => Ok(KeyAlgorithm::Ed25519),
        Some(name) => offered_by_name(name),
        None => Err(NotOffered {
            requested: value.to_string_lossy().into_owned(),
        }),
    }
}

/// Open the key store at `path`, making an empty one only where there is none.
///
/// Core refuses to open a path with no file, because a store that came up empty
/// was filled with a new identity by the first key generated into it. The first
/// start of a node is the one place that is wanted, so this makes the store there
/// and says so loudly; every other failure to open is returned as it is.
///
/// # Errors
///
/// The store could not be opened (a wrong passphrase, a lock held by another
/// handle, a failed integrity check) or, where there was none, could not be made.
pub fn open_or_create(path: impl AsRef<Path>, passphrase: &str) -> anyhow::Result<KeyStore> {
    let path = path.as_ref();
    match open_existing(path, passphrase)? {
        Some(store) => Ok(store),
        None => create(path, passphrase),
    }
}

/// Open the key store at `path`, or answer `None` where there is none.
///
/// The first half of [`open_or_create`], for a caller that has something to check
/// before a store is made.
///
/// # Errors
///
/// There is a store and it could not be opened.
pub fn open_existing(path: impl AsRef<Path>, passphrase: &str) -> anyhow::Result<Option<KeyStore>> {
    match KeyStore::open_and_migrate(path, passphrase) {
        Ok(store) => Ok(Some(store)),
        Err(e) if e.downcast_ref::<KeyStoreMissing>().is_some() => Ok(None),
        Err(e) => Err(e),
    }
}

/// Make a new, empty key store at `path`, and say so loudly: the second half of
/// [`open_or_create`].
///
/// # Errors
///
/// The store could not be made.
pub fn create(path: impl AsRef<Path>, passphrase: &str) -> anyhow::Result<KeyStore> {
    let path = path.as_ref();
    tracing::warn!(
        path = %path.display(),
        "no key store at the configured path: making a new, empty one. On a first start \
         that is right; on a node that has signed before it is a new signing identity, \
         and a volume that did not mount looks exactly like this"
    );
    KeyStore::create(path, passphrase)
        .with_context(|| format!("make a key store at {}", path.display()))
}

/// The event code for a failure to open the key store.
///
/// A store another handle holds is `KEYSTORE_LOCKED`, which does not page: nothing is
/// wrong with the store, and the other process only has to let go. Every other failure
/// may be an integrity failure (tampering, or a wrong passphrase, which the store cannot
/// tell apart from tampering), so it is `KEYSTORE_INTEGRITY_FAIL`. The two are told
/// apart by the typed `KeyStoreLocked` that core returns, not by the message text.
pub fn open_failure_code(error: &anyhow::Error) -> &'static str {
    if error.downcast_ref::<KeyStoreLocked>().is_some() {
        event_codes::KEYSTORE_LOCKED
    } else {
        event_codes::KEYSTORE_INTEGRITY_FAIL
    }
}

/// Log a failure to open the key store under the code [`open_failure_code`] gives it.
/// Built for `Result::inspect_err`, so the caller keeps the error it returns.
pub fn report_open_failure(error: &anyhow::Error) {
    let code = open_failure_code(error);
    if code == event_codes::KEYSTORE_LOCKED {
        let lock_path = error
            .downcast_ref::<KeyStoreLocked>()
            .map(|locked| locked.lock_path.display().to_string());
        tracing::error!(
            code,
            lock_path = lock_path.as_deref().unwrap_or_default(),
            "key store is held by another process: another handle on the same store has its lock, \
             typically an overlapping restart or a second node on the same volume"
        );
    } else {
        tracing::error!(
            code,
            error = %format!("{error:#}"),
            "key store failed to open: its integrity check failed (tampering, or a wrong \
             passphrase), or its file could not be read"
        );
    }
}

/// Generate `key_id` under `algorithm` only where the store holds no such key.
///
/// `KeyStore::generate_key_with` replaces a key that is there without archiving
/// it, and every signature the replaced key made stops verifying, so this is the
/// one way to provision a key at start.
///
/// Returns whether a key was generated.
///
/// # Errors
///
/// The key could not be generated or the store could not be written.
pub fn provision(store: &KeyStore, key_id: &str, algorithm: KeyAlgorithm) -> anyhow::Result<bool> {
    if store.has_key(key_id) {
        return Ok(false);
    }
    store
        .generate_key_with(key_id, algorithm)
        .with_context(|| format!("generate the {key_id} signing key"))?;
    Ok(true)
}

#[cfg(test)]
mod tests {
    use std::io;
    use std::sync::{Arc, Mutex};

    use super::*;
    use tracing_subscriber::fmt::MakeWriter;

    #[derive(Clone, Default)]
    struct Captured(Arc<Mutex<Vec<u8>>>);

    impl io::Write for Captured {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    impl MakeWriter<'_> for Captured {
        type Writer = Self;

        fn make_writer(&self) -> Self {
            self.clone()
        }
    }

    fn capture_open_failure(error: &anyhow::Error) -> String {
        let logs = Captured::default();
        let subscriber = tracing_subscriber::fmt()
            .without_time()
            .with_ansi(false)
            .with_writer(logs.clone())
            .finish();
        let _default = tracing::subscriber::set_default(subscriber);

        report_open_failure(error);

        String::from_utf8(logs.0.lock().unwrap().clone()).expect("log is utf-8")
    }

    /// A directory for a throwaway store, and its passphrase: the directory's
    /// own random name, fresh per test and not a literal in the source.
    fn store_dir() -> (tempfile::TempDir, String) {
        let dir = tempfile::Builder::new()
            .prefix("odal-keystore-")
            .rand_bytes(24)
            .tempdir()
            .expect("temp dir");
        let passphrase = dir
            .path()
            .file_name()
            .expect("a named directory")
            .to_string_lossy()
            .into_owned();
        (dir, passphrase)
    }

    #[test]
    fn not_offered_lists_the_exact_accepted_algorithms() {
        let error = NotOffered {
            requested: "RS256".into(),
        };

        assert_eq!(
            error.to_string(),
            "\"RS256\" is not a signing algorithm this node offers: use \"EdDSA\" (the default), \"ES256\", \"ES384\" or \"ES512\""
        );
    }

    #[test]
    fn the_offer_is_exactly_the_four_listed_algorithms() {
        assert_eq!(
            OFFERED,
            [
                KeyAlgorithm::Ed25519,
                KeyAlgorithm::EcdsaP256,
                KeyAlgorithm::EcdsaP384,
                KeyAlgorithm::EcdsaP521,
            ]
        );
        for algorithm in OFFERED {
            assert_eq!(offered(algorithm), Ok(algorithm));
        }
    }

    #[test]
    fn offered_names_are_case_sensitive_and_trim_surrounding_spaces() {
        for (name, expected) in [
            ("EdDSA", KeyAlgorithm::Ed25519),
            ("Ed25519", KeyAlgorithm::Ed25519),
            ("ES256", KeyAlgorithm::EcdsaP256),
            ("ES384", KeyAlgorithm::EcdsaP384),
            ("ES512", KeyAlgorithm::EcdsaP521),
        ] {
            assert_eq!(offered_by_name(name), Ok(expected));
            assert_eq!(offered_by_name(&format!(" {name} ")), Ok(expected));
        }
        for refused in ["RS256", "ES256K", "none", "", "es384"] {
            assert!(
                offered_by_name(refused).is_err(),
                "{refused:?} must not be offered"
            );
        }
    }

    /// Only an unset or blank setting means Ed25519. A setting that is there and is
    /// not Unicode is refused: read as unset, it would let a first start generate
    /// and keep an Ed25519 key that the operator asked not to have.
    #[cfg(unix)]
    #[test]
    fn a_setting_that_is_not_unicode_is_refused_not_read_as_unset() {
        use std::ffi::OsStr;
        use std::os::unix::ffi::OsStrExt;

        assert_eq!(signing_key_algorithm(None), Ok(KeyAlgorithm::Ed25519));
        assert_eq!(
            signing_key_algorithm(Some(OsStr::new("  "))),
            Ok(KeyAlgorithm::Ed25519)
        );
        assert_eq!(
            signing_key_algorithm(Some(OsStr::new("ES256"))),
            Ok(KeyAlgorithm::EcdsaP256)
        );
        assert_eq!(
            signing_key_algorithm(Some(OsStr::new("ES384"))),
            Ok(KeyAlgorithm::EcdsaP384)
        );
        assert_eq!(
            signing_key_algorithm(Some(OsStr::new("ES512"))),
            Ok(KeyAlgorithm::EcdsaP521)
        );
        assert!(signing_key_algorithm(Some(OsStr::from_bytes(b"ES\xff256"))).is_err());
    }

    #[test]
    fn a_store_is_made_only_where_there_is_none() {
        let (dir, passphrase) = store_dir();
        let path = dir.path().join("keystore.enc");

        let first = open_or_create(&path, &passphrase).expect("a first start makes the store");
        assert!(provision(&first, "root", KeyAlgorithm::Ed25519).expect("provision"));
        let thumbprint = first
            .public_key("root")
            .expect("key")
            .thumbprint_uri()
            .expect("thumbprint");
        drop(first);

        // A second start opens what is there: the same key, not a new identity.
        let second = open_or_create(&path, &passphrase).expect("a restart opens the store");
        assert!(
            !provision(&second, "root", KeyAlgorithm::EcdsaP256).expect("provision"),
            "a key that exists is never generated over"
        );
        assert_eq!(
            second
                .public_key("root")
                .expect("key")
                .thumbprint_uri()
                .expect("thumbprint"),
            thumbprint
        );
    }

    #[test]
    fn a_store_held_open_elsewhere_is_reported_as_locked_not_as_tampered() {
        let (dir, passphrase) = store_dir();
        let path = dir.path().join("keystore.enc");
        let _held = open_or_create(&path, &passphrase).expect("make the store");

        let Err(err) = open_or_create(&path, &passphrase) else {
            panic!("a store another handle holds is refused");
        };
        assert_eq!(open_failure_code(&err), event_codes::KEYSTORE_LOCKED);
    }

    #[test]
    fn a_wrong_passphrase_is_reported_as_an_integrity_failure() {
        let (dir, passphrase) = store_dir();
        let path = dir.path().join("keystore.enc");
        drop(open_or_create(&path, &passphrase).expect("make the store"));

        let Err(err) = open_or_create(&path, &format!("{passphrase}-wrong")) else {
            panic!("a wrong passphrase is refused");
        };
        assert_eq!(
            open_failure_code(&err),
            event_codes::KEYSTORE_INTEGRITY_FAIL
        );
    }

    #[test]
    fn a_wrong_passphrase_is_not_mistaken_for_a_missing_store() {
        let (dir, passphrase) = store_dir();
        let path = dir.path().join("keystore.enc");
        drop(open_or_create(&path, &passphrase).expect("make the store"));

        assert!(
            open_or_create(&path, &format!("{passphrase}-wrong")).is_err(),
            "a store that exists is never replaced by a new one"
        );
        assert!(path.exists());
    }

    #[test]
    fn an_open_failure_is_not_replaced_with_a_create_failure() {
        let (dir, passphrase) = store_dir();
        let path = dir.path().join("keystore.enc");
        drop(open_or_create(&path, &passphrase).expect("make the store"));

        let Err(error) = open_or_create(&path, &format!("{passphrase}-wrong")) else {
            panic!("a wrong passphrase is refused");
        };

        assert!(
            !format!("{error:#}").contains("make a key store at"),
            "the original open failure should be returned, not a create failure: {error:#}"
        );
    }

    #[test]
    fn open_failures_are_logged_with_their_operational_classification() {
        let (dir, passphrase) = store_dir();
        let path = dir.path().join("keystore.enc");
        let held = open_or_create(&path, &passphrase).expect("make the store");
        let Err(locked) = open_or_create(&path, &passphrase) else {
            panic!("a store another handle holds is refused");
        };

        let locked_log = capture_open_failure(&locked);
        assert!(
            locked_log.contains(event_codes::KEYSTORE_LOCKED),
            "{locked_log}"
        );
        assert!(locked_log.contains("lock_path="), "{locked_log}");
        assert!(
            locked_log.contains("key store is held by another process"),
            "{locked_log}"
        );

        drop(held);
        let Err(integrity) = open_or_create(&path, &format!("{passphrase}-wrong")) else {
            panic!("a wrong passphrase is refused");
        };
        let integrity_log = capture_open_failure(&integrity);
        assert!(
            integrity_log.contains(event_codes::KEYSTORE_INTEGRITY_FAIL),
            "{integrity_log}"
        );
        assert!(
            integrity_log.contains("integrity check failed"),
            "{integrity_log}"
        );
    }

    #[test]
    fn each_ec_algorithm_is_generated_when_it_is_asked_for() {
        for algorithm in [
            KeyAlgorithm::EcdsaP256,
            KeyAlgorithm::EcdsaP384,
            KeyAlgorithm::EcdsaP521,
        ] {
            let (dir, passphrase) = store_dir();
            let store =
                open_or_create(dir.path().join("keystore.enc"), &passphrase).expect("store");
            assert!(provision(&store, "root", algorithm).expect("provision"));
            let info = store.public_key("root").expect("key");
            assert_eq!(info.public_key().expect("a key").algorithm(), algorithm);
        }
    }
}
