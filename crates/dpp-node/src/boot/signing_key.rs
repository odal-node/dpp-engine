//! The key a node must hold before it starts: the one that signed what it has
//! already published.

use dpp_common::event_codes;
use dpp_crypto::jws::{extract_kid_from_jws, verify_jws};
use dpp_crypto::keystore::KeyStore;

/// Refuse to start where the key that signed `newest`, the newest published
/// passport's public signature, is not in `store`.
///
/// Without that key the node would come up healthy with another signing identity:
/// every passport published before stops verifying, and every one published after
/// stops verifying once the right store is put back. A volume that is not mounted, a
/// database restored without its key store, another node's store, and a copy from
/// before a rotation all look like this, and none of them shows in a health check.
///
/// The newest passport is enough to tell all four, and an index finds it at once. It
/// says nothing about a key that was lost earlier and has been replaced since, nor
/// about a rotation that no passport was published after.
///
/// A rotated key is in the store as an archived one, and a compromised key as a
/// revoked one, so neither rotation is refused here.
///
/// `lost` is the operator's word that a key is gone for good. It names the key, so it
/// accepts that one loss and no later one.
///
/// Called before a key store is made, so a refused start leaves none behind.
pub fn require_signer_of(
    newest: Option<&str>,
    store: Option<&KeyStore>,
    key_id: &str,
    lost: Option<&str>,
) -> anyhow::Result<()> {
    let Some(jws) = newest else {
        return Ok(());
    };
    let Some(name) = key_name(jws) else {
        tracing::warn!(
            "the newest published passport's signature names no key, so whether the key store \
             holds the key that made it was not checked"
        );
        return Ok(());
    };
    if store.is_some_and(|store| holds_signer_of(store, key_id, &name, jws)) {
        return Ok(());
    }
    if lost == Some(name.as_str()) {
        tracing::warn!(
            key = %name,
            "LOST_SIGNING_KEY names the key that signed the newest published passport: \
             starting without it. Nothing it signed can be verified any more"
        );
        return Ok(());
    }
    tracing::error!(
        code = event_codes::SIGNING_KEY_MISSING,
        key = %name,
        "the key that signed the newest published passport is not in the key store"
    );
    anyhow::bail!(
        "the key that signed this node's newest published passport is not in its key store. Put \
         back the key store that belongs to this database: a volume that is not mounted, another \
         node's key store and a copy from before a key rotation all look like this. If the key is \
         lost for good, set LOST_SIGNING_KEY={name} and the node starts with another key, but \
         nothing the lost one signed can be verified any more"
    )
}

/// What a signature calls its key: the fragment of the verification method its `kid`
/// is the URL of, or the whole `kid` where it is no URL, as before v0.15.0.
fn key_name(jws: &str) -> Option<String> {
    let kid = extract_kid_from_jws(jws)?;
    let name = kid.split_once('#').map_or(kid.as_str(), |(_, key)| key);
    (!name.is_empty()).then(|| name.to_owned())
}

/// Whether one of `key_id`'s keys, current, archived or revoked, is the one that made
/// `jws`: by its name, so that a damaged signature is not taken for a missing key, or
/// by verifying it, since a name from before v0.15.0 is not the key's thumbprint.
fn holds_signer_of(store: &KeyStore, key_id: &str, name: &str, jws: &str) -> bool {
    store
        .public_key(key_id)
        .into_iter()
        .chain(store.archived_public_keys(key_id))
        .filter_map(|held| held.public_key().ok())
        .any(|key| key.thumbprint_uri() == name || verify_jws(jws, &key).is_ok())
}

#[cfg(test)]
mod tests {
    use std::fs;

    use serde_json::json;

    use super::*;

    const KEY_ID: &str = "root";

    struct Store {
        keys: KeyStore,
        dir: tempfile::TempDir,
        passphrase: String,
    }

    impl Store {
        fn file(dir: &tempfile::TempDir) -> std::path::PathBuf {
            dir.path().join("keystore.enc")
        }

        /// A store with one key, under a passphrase made for this test.
        fn new() -> Store {
            let dir = tempfile::tempdir().expect("temp dir");
            let passphrase = uuid::Uuid::new_v4().to_string();
            let keys = KeyStore::create(Store::file(&dir), &passphrase).expect("create a store");
            keys.generate_key(KEY_ID).expect("generate a key");
            Store {
                keys,
                dir,
                passphrase,
            }
        }

        /// The store as its file is now, opened beside this one.
        fn copy(&self) -> Store {
            let dir = tempfile::tempdir().expect("temp dir");
            fs::copy(Store::file(&self.dir), Store::file(&dir)).expect("copy the store");
            let keys = KeyStore::open(Store::file(&dir), &self.passphrase).expect("open the copy");
            Store {
                keys,
                dir,
                passphrase: self.passphrase.clone(),
            }
        }

        fn current(&self) -> String {
            let key = self.keys.public_key(KEY_ID).expect("a current key");
            key.thumbprint_uri().expect("a valid key")
        }

        /// A signature made with the current key, under the name `kid` gives it.
        fn sign_as(&self, kid: &str) -> String {
            let payload = json!({ "productName": "Widget" });
            dpp_crypto::jws::sign(&self.keys, KEY_ID, &payload, kid).expect("sign")
        }

        fn sign(&self) -> String {
            self.sign_as(&format!("did:web:node.example#{}", self.current()))
        }
    }

    fn check(newest: &str, store: Option<&Store>, lost: Option<&str>) -> anyhow::Result<()> {
        require_signer_of(Some(newest), store.map(|s| &s.keys), KEY_ID, lost)
    }

    #[test]
    fn a_node_that_has_published_nothing_starts_without_a_key_store() {
        require_signer_of(None, None, KEY_ID, None).expect("a first start");
    }

    #[test]
    fn a_routine_and_a_compromise_rotation_are_not_a_missing_key() {
        let store = Store::new();
        let newest = store.sign();
        check(&newest, Some(&store), None).expect("the current key");

        store.keys.rotate_key(KEY_ID).expect("rotate");
        check(&newest, Some(&store), None).expect("the archived key");

        let newest = store.sign();
        store
            .keys
            .revoke_and_rotate(KEY_ID)
            .expect("revoke and rotate");
        check(&newest, Some(&store), None).expect("the revoked key");
    }

    #[test]
    fn a_missing_a_foreign_and_an_outdated_key_store_are_refused_by_the_keys_name() {
        let store = Store::new();
        let outdated = store.copy();
        store.keys.rotate_key(KEY_ID).expect("rotate");
        let newest = store.sign();
        let name = store.current();

        for (what, held) in [
            ("no store", None),
            ("another node's", Some(&Store::new())),
            ("a copy from before the rotation", Some(&outdated)),
        ] {
            let refusal = check(&newest, held, None).expect_err(what).to_string();
            assert!(
                refusal.contains(&format!("LOST_SIGNING_KEY={name} ")),
                "{what}: {refusal}"
            );
        }
    }

    #[test]
    fn a_lost_key_is_accepted_by_name_and_no_other_loss_with_it() {
        let first = Store::new();
        let accepted = first.current();
        check(&first.sign(), None, Some(&accepted)).expect("the key the operator gave up");

        let second = Store::new();
        check(&second.sign(), None, Some(&accepted)).expect_err("a later loss");
    }

    #[test]
    fn a_key_named_as_before_v0_15_0_is_found_by_its_signature() {
        let store = Store::new();
        let newest = store.sign_as("a-name-that-is-no-thumbprint");
        check(&newest, Some(&store), None).expect("the key that made it");
        check(&newest, Some(&Store::new()), None).expect_err("another key");
    }

    #[test]
    fn a_damaged_signature_is_not_a_missing_key() {
        let store = Store::new();
        let newest = store.sign();
        let (signed, _) = newest.rsplit_once('.').expect("a compact JWS");
        check(&format!("{signed}.AAAA"), Some(&store), None).expect("the key is there");
        check("no signature at all", None, None).expect("nothing to compare with");
    }
}
