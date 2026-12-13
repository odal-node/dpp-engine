//! Port for rotating the node's own signing key at runtime, implemented over the
//! node's key store and consumed by the vault's admin endpoint.
//!
//! This lives in `dpp-common`, not `dpp-core`: *when* an operator replaces the key
//! the node signs with, and who may ask, is an operations concern (the Golden
//! Rule). What a key store is, and how it archives or revokes a key, is core's,
//! and stays there. The vault does not depend on the identity service, so the
//! trait sits at the floor `dpp-vault` and
//! `dpp-node` already share, the same placement argument as [`crate::plugin_admin`]
//! and [`crate::ruleset_admin`].
//!
//! The algorithm travels as the JOSE name an operator writes (`EdDSA`, `ES256`,
//! `ES384`, `ES512`) and is checked by the implementor, which is where the set of
//! algorithms this node offers is decided. The vault therefore never restates that
//! list.

use serde::Serialize;

/// The node's signing key after a successful [`SigningKeyAdmin::rotate`].
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RotatedSigningKey {
    /// The new key's verification-method id in the node's DID document: the DID,
    /// `#`, and the key's own thumbprint URI. It is the `kid` of every signature
    /// the node makes from now on.
    pub key_id: String,
    /// The new key's algorithm, as its JOSE name.
    pub algorithm: String,
    /// The verification-method id of the key this rotation replaced. A routine
    /// rotation keeps it published; a compromise rotation removes it.
    pub previous_key_id: String,
    /// The replaced key's algorithm, as its JOSE name.
    pub previous_algorithm: String,
    /// Whether the key store now holds a key that is not Ed25519 (the new key,
    /// the replaced one, or an earlier archived one). A store that holds one does
    /// not open in a build from before dpp-core 0.25.0, so this is the fact that
    /// ends the option of rolling the node back past that release.
    pub key_store_holds_ec_key: bool,
}

/// Failure rotating the signing key.
///
/// [`SigningKeyRotationError::NotOffered`] changes nothing. A
/// [`SigningKeyRotationError::Failed`] error can mean either the write did not
/// happen or the replacement landed but syncing its directory failed; inspect the
/// DID document before retrying.
#[derive(Debug, thiserror::Error)]
pub enum SigningKeyRotationError {
    /// The requested algorithm is not one this node offers. Names what was asked
    /// for and what may be.
    #[error("{0}")]
    NotOffered(String),
    /// The key store could not rotate the key.
    #[error("signing key rotation failed: {0}")]
    Failed(String),
}

/// Rotation of the node's own signing key.
pub trait SigningKeyAdmin: Send + Sync {
    /// Archive the current key and install a new one, in one write.
    ///
    /// `algorithm` names the new key's algorithm as its JOSE name. `None` keeps
    /// the algorithm of the key being replaced, so a node that never chose
    /// another one stays on Ed25519.
    ///
    /// This is a routine rotation: the replaced key is archived, not revoked, and
    /// the DID document keeps listing it. A signature being made while the
    /// rotation lands is made by the old key and names it, or by the new key and
    /// names that, and both are published afterwards.
    ///
    /// Blocking (it encrypts and writes the key store): call it off the async
    /// workers.
    ///
    /// # Errors
    ///
    /// [`SigningKeyRotationError::NotOffered`] for an algorithm this node does not
    /// offer; [`SigningKeyRotationError::Failed`] when the store could not be
    /// written.
    fn rotate(&self, algorithm: Option<&str>)
    -> Result<RotatedSigningKey, SigningKeyRotationError>;

    /// Revoke the current key and install a fresh key in one write, for a
    /// compromise response. The replacement keeps the current key's algorithm.
    ///
    /// # Errors
    ///
    /// [`SigningKeyRotationError::Failed`] when the store could not be written.
    fn rotate_compromised(&self) -> Result<RotatedSigningKey, SigningKeyRotationError>;
}
