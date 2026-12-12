//! Rotating the node's own signing key, in process.
//!
//! The fused node signs with `LocalIdentityService` over a key store it holds, and
//! deliberately mounts no signing or rotation endpoint of the identity service. This
//! is the one door to the key that the vault's admin route opens, behind the same
//! `admin` scope as every other operator action, so the node still has no
//! network-reachable signing surface.
//!
//! # Routine and compromise rotations
//!
//! Three facts hold it, and a test pins each:
//!
//! - a routine rotation archives the current key; a compromise rotation revokes it
//!   and installs a replacement in one write. The DID document omits revoked keys;
//! - the active key and document are read from the same store, so the new key is
//!   never published apart from the operation that made it current;
//! - every signer on this node (`LocalIdentityService` for passports,
//!   `sign_access_credential` for credentials) loads the key **once** and takes the
//!   `kid` and the signature from that one load, so the name on a token is always the
//!   key that signed it.
//!
//! Rotations are serialised here, so the "previous key" an answer names is the one
//! this call replaced and not one a concurrent call installed a moment before.

use std::sync::{Arc, Mutex, PoisonError};

use dpp_common::signing_key_admin::{RotatedSigningKey, SigningKeyAdmin, SigningKeyRotationError};
use dpp_crypto::jws::{KeyAlgorithm, PublicKey};
use dpp_crypto::keystore::KeyStore;
use dpp_identity_service::key_store::offered_by_name;

/// The node's signing key, rotated in its own key store.
pub struct KeyStoreSigningKeyAdmin {
    store: Arc<KeyStore>,
    key_id: String,
    base_url: String,
    /// Held from reading the key to be replaced until the rotation is written.
    rotating: Mutex<()>,
}

impl KeyStoreSigningKeyAdmin {
    /// Rotate `key_id` in `store`, naming keys under the DID `base_url` gives.
    #[must_use]
    pub fn new(store: Arc<KeyStore>, key_id: String, base_url: String) -> Self {
        Self {
            store,
            key_id,
            base_url,
            rotating: Mutex::new(()),
        }
    }

    /// The verification-method id the node's DID document gives `key`.
    fn method_id(&self, key: &PublicKey) -> String {
        format!(
            "{}#{}",
            dpp_vc::did_for(&self.base_url),
            key.thumbprint_uri()
        )
    }
}

impl SigningKeyAdmin for KeyStoreSigningKeyAdmin {
    fn rotate(
        &self,
        algorithm: Option<&str>,
    ) -> Result<RotatedSigningKey, SigningKeyRotationError> {
        self.rotate_with_mode(algorithm, false)
    }

    fn rotate_compromised(&self) -> Result<RotatedSigningKey, SigningKeyRotationError> {
        self.rotate_with_mode(None, true)
    }
}

impl KeyStoreSigningKeyAdmin {
    fn rotate_with_mode(
        &self,
        algorithm: Option<&str>,
        compromised: bool,
    ) -> Result<RotatedSigningKey, SigningKeyRotationError> {
        let requested = algorithm
            .map(offered_by_name)
            .transpose()
            .map_err(|e| SigningKeyRotationError::NotOffered(e.to_string()))?;
        let failed = |e: anyhow::Error| SigningKeyRotationError::Failed(format!("{e:#}"));

        let _one_at_a_time = self.rotating.lock().unwrap_or_else(PoisonError::into_inner);

        let previous = self
            .store
            .public_key(&self.key_id)
            .ok_or_else(|| {
                SigningKeyRotationError::Failed("the key store holds no signing key".to_owned())
            })?
            .public_key()
            .map_err(failed)?;

        let rotated = match (compromised, requested) {
            (true, _) => self.store.revoke_and_rotate(&self.key_id),
            (false, Some(algorithm)) => self.store.rotate_key_to(&self.key_id, algorithm),
            (false, None) => self.store.rotate_key(&self.key_id),
        };
        let current = match rotated {
            Ok(rotated) => rotated.public_key(),
            // Core takes the new key once the file holding it has replaced the old one,
            // and only then syncs the directory, so an error can come from a rotation
            // that is in effect. A store whose current key is no longer `previous` is
            // that one: it is answered as the rotation it is, so the event is logged and
            // a keyed retry replays the answer instead of rotating a second time.
            Err(e) => match self
                .store
                .public_key(&self.key_id)
                .and_then(|now| now.public_key().ok())
            {
                Some(now) if now != previous => {
                    tracing::warn!(
                        error = %format!("{e:#}"),
                        "the signing key was rotated, but the key store's directory could \
                         not be synced: a crash before its next sync may bring back the \
                         store as it was before this rotation"
                    );
                    now
                }
                _ => return Err(failed(e)),
            },
        };

        let key_store_holds_ec_key = std::iter::once(current.algorithm())
            .chain(
                self.store
                    .archived_public_keys(&self.key_id)
                    .iter()
                    .filter_map(|archived| archived.public_key().ok())
                    .map(|key| key.algorithm()),
            )
            .any(|algorithm| algorithm != KeyAlgorithm::Ed25519);

        Ok(RotatedSigningKey {
            key_id: self.method_id(&current),
            algorithm: current.algorithm().jose_alg().to_owned(),
            previous_key_id: self.method_id(&previous),
            previous_algorithm: previous.algorithm().jose_alg().to_owned(),
            key_store_holds_ec_key,
        })
    }
}

#[cfg(test)]
mod tests {
    use dpp_domain::PassportId;
    use dpp_domain::ports::identity::IdentityPort;
    use dpp_vc::LocalIdentityService;
    use serde_json::json;

    use super::*;

    const BASE_URL: &str = "node.example.com";

    fn node() -> (
        KeyStoreSigningKeyAdmin,
        LocalIdentityService,
        Arc<KeyStore>,
        tempfile::TempDir,
    ) {
        let dir = tempfile::Builder::new()
            .rand_bytes(24)
            .tempdir()
            .expect("temp dir");
        let store = Arc::new(
            KeyStore::create(dir.path().join("keystore.json"), &passphrase_of(&dir))
                .expect("create key store"),
        );
        store.generate_key("root").expect("provision the root key");
        (
            KeyStoreSigningKeyAdmin::new(store.clone(), "root".into(), BASE_URL.into()),
            LocalIdentityService::new(store.clone(), "root".into(), BASE_URL.into()),
            store,
            dir,
        )
    }

    fn published_method_ids(document: &serde_json::Value) -> Vec<String> {
        document["verificationMethod"]
            .as_array()
            .expect("a DID document lists its methods")
            .iter()
            .map(|m| m["id"].as_str().expect("a method has an id").to_owned())
            .collect()
    }

    /// A passphrase no test file spells: the store's directory takes a random name, and
    /// that name is the passphrase.
    fn passphrase_of(dir: &tempfile::TempDir) -> String {
        dir.path()
            .file_name()
            .expect("a named directory")
            .to_string_lossy()
            .into_owned()
    }

    /// 🚨 A rotation is in effect once the file holding it has replaced the old one, and
    /// the directory is synced after that, so a failed sync errors on a rotation that has
    /// happened. Answered as a failure, it would be retried, and the retry would rotate
    /// again; it is answered as the rotation it is.
    ///
    /// Staged with a directory this user may write and search but not read: the store is
    /// written and renamed into it, and the directory cannot then be opened to sync. Root
    /// opens it anyway, so the test refuses to run as root rather than pass unstaged.
    #[cfg(unix)]
    #[test]
    fn a_rotation_in_effect_whose_directory_sync_fails_is_answered_as_a_rotation() {
        use std::os::unix::fs::PermissionsExt;

        let (admin, identity, store, dir) = node();
        let previous = store
            .public_key("root")
            .expect("a root key")
            .public_key()
            .expect("its public key");
        let chmod = |mode| {
            std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(mode))
                .expect("chmod the store's directory");
        };
        chmod(0o300);
        let unreadable = std::fs::File::open(dir.path()).is_err();
        let rotated = unreadable.then(|| admin.rotate(Some("ES256")));
        chmod(0o700);
        let rotated = rotated.expect(
            "this user opens a directory it may not read (root?), so the sync cannot be made \
             to fail: run this test as another user",
        );

        let rotated = rotated.expect("a rotation in effect is answered as one");
        assert_eq!(rotated.algorithm, "ES256");
        assert_eq!(rotated.previous_key_id, admin.method_id(&previous));
        let current = store
            .public_key("root")
            .expect("a root key")
            .public_key()
            .expect("its public key");
        assert_eq!(rotated.key_id, admin.method_id(&current));

        // A store has one writer: let go of this one before reading the file.
        drop((admin, identity, store));
        let reopened =
            KeyStore::open(dir.path().join("keystore.json"), &passphrase_of(&dir)).expect("open");
        let on_disk = reopened
            .public_key("root")
            .expect("a root key")
            .public_key()
            .expect("its public key");
        assert_eq!(on_disk, current, "the file holds the key the answer names");
    }

    #[tokio::test]
    async fn a_rotation_to_es256_names_both_keys_and_the_document_publishes_them() {
        let (admin, identity, _store, _dir) = node();

        let rotated = admin.rotate(Some("ES256")).expect("rotate to ES256");

        assert_eq!(rotated.algorithm, "ES256");
        assert_eq!(rotated.previous_algorithm, "EdDSA");
        assert_ne!(rotated.key_id, rotated.previous_key_id);
        assert!(rotated.key_store_holds_ec_key);
        let document = identity.own_did_document().await.expect("did document");
        let listed = published_method_ids(&document);
        assert!(listed.contains(&rotated.key_id), "{listed:?}");
        assert!(listed.contains(&rotated.previous_key_id), "{listed:?}");
        assert_eq!(
            document["authentication"][0], rotated.key_id,
            "the new key is the one a signature made now names"
        );
    }

    #[test]
    fn a_rotation_naming_no_algorithm_keeps_the_keys_own_and_holds_no_ec_key() {
        let (admin, _identity, _store, _dir) = node();

        let kept = admin.rotate(None).expect("rotate");
        assert_eq!(kept.algorithm, "EdDSA");
        assert!(!kept.key_store_holds_ec_key);

        admin.rotate(Some("ES256")).expect("rotate to ES256");
        let kept = admin.rotate(None).expect("rotate again");
        assert_eq!(kept.algorithm, "ES256", "an ES256 key's successor is ES256");

        admin.rotate(Some("ES384")).expect("rotate to ES384");
        let kept = admin.rotate(None).expect("rotate again");
        assert_eq!(kept.algorithm, "ES384", "an ES384 key's successor is ES384");

        admin.rotate(Some("ES512")).expect("rotate to ES512");
        let kept = admin.rotate(None).expect("rotate again");
        assert_eq!(kept.algorithm, "ES512", "an ES512 key's successor is ES512");
    }

    #[tokio::test]
    async fn p384_and_p521_are_offered_and_stay_published_after_rotation() {
        let (admin, identity, _store, _dir) = node();

        let p384 = admin.rotate(Some("ES384")).expect("rotate to ES384");
        assert_eq!(p384.algorithm, "ES384");
        let p521 = admin.rotate(Some("ES512")).expect("rotate to ES512");
        assert_eq!(p521.algorithm, "ES512");

        let document = identity.own_did_document().await.expect("did document");
        let listed = published_method_ids(&document);
        assert_eq!(listed.len(), 3, "the current key and both replaced keys");
        assert!(listed.contains(&p384.key_id), "{listed:?}");
        assert!(listed.contains(&p521.key_id), "{listed:?}");
    }

    #[test]
    fn a_store_that_once_held_an_ec_key_still_says_so_after_a_return_to_ed25519() {
        let (admin, _identity, _store, _dir) = node();
        admin.rotate(Some("ES256")).expect("rotate to ES256");

        let back = admin.rotate(Some("EdDSA")).expect("rotate back");

        assert_eq!(back.algorithm, "EdDSA");
        assert!(
            back.key_store_holds_ec_key,
            "the ES256 key is archived in the store, so the store still cannot be opened by an older build"
        );
    }

    #[tokio::test]
    async fn algorithms_the_node_does_not_offer_are_refused_and_nothing_is_rotated() {
        let (admin, identity, _store, _dir) = node();
        let before = identity.own_did_document().await.expect("did document");

        for refused in ["RS256", "ES256K", "es256"] {
            let error = admin.rotate(Some(refused)).expect_err("not offered");
            assert!(
                matches!(&error, SigningKeyRotationError::NotOffered(m) if m.contains(refused)),
                "{refused}: {error}"
            );
        }

        let after = identity.own_did_document().await.expect("did document");
        assert_eq!(before, after, "a refused algorithm rotates nothing");
    }

    /// 🚨 Routine rotation while the node signs. Every passport signed in the window
    /// names a key the DID document lists once the dust settles, and verifies against it.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_passport_signed_while_the_key_rotates_names_a_key_the_did_document_lists() {
        let (admin, identity, _store, _dir) = node();
        let (admin, identity) = (Arc::new(admin), Arc::new(identity));

        let signers: Vec<_> = (0..4)
            .map(|signer| {
                let identity = identity.clone();
                tokio::spawn(async move {
                    let mut signed = Vec::new();
                    for n in 0..40 {
                        let payload = json!({ "signer": signer, "n": n });
                        let credential = identity
                            .sign_passport(PassportId::new(), &payload)
                            .await
                            .expect("sign a passport");
                        signed.push((credential.jws, payload));
                        tokio::task::yield_now().await;
                    }
                    signed
                })
            })
            .collect();
        let rotator = {
            let admin = admin.clone();
            tokio::task::spawn_blocking(move || {
                for n in 0..6 {
                    let algorithm = ["EdDSA", "ES256", "ES384", "ES512"][n % 4];
                    admin.rotate(Some(algorithm)).expect("rotate");
                }
            })
        };
        rotator.await.expect("the rotations finished");

        let document = identity.own_did_document().await.expect("did document");
        let listed = published_method_ids(&document);
        assert_eq!(
            listed.len(),
            7,
            "the current key and the six it replaced: {listed:?}"
        );
        for signer in signers {
            for (jws, payload) in signer.await.expect("the signer finished") {
                let kid = jws_kid(&jws);
                assert!(
                    listed.contains(&kid),
                    "a token names {kid}, which the document omits"
                );
                assert!(
                    identity
                        .verify_signature(&jws, &payload)
                        .await
                        .expect("verify"),
                    "a token signed during a rotation must verify against the document"
                );
            }
        }
    }

    fn jws_kid(jws: &str) -> String {
        use base64::Engine as _;
        let header = jws.split('.').next().expect("a JWS has a header");
        let header: serde_json::Value = serde_json::from_slice(
            &base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(header)
                .expect("the header is base64url"),
        )
        .expect("the header is JSON");
        header["kid"].as_str().expect("a kid").to_owned()
    }
}
