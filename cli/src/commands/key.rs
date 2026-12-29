//! `odal key create | list | revoke | use` — manage API keys via the node API.

use anyhow::{Result, bail};
use dpp_crypto::jws::KeyAlgorithm;

use crate::{
    config::Config,
    core::{
        onboarding::{
            action_key_create, action_key_list, action_key_revoke, action_signing_key_rotate,
        },
        types::{KeyCreateParams, KeyRevokeParams, SigningKeyRotateParams},
    },
    http::{OdalClient, describe_error, require_secure_transport},
    stateless::render::{render_key_create, render_key_list, render_signing_key_rotated},
};

pub async fn run_key_create(name: &str, scope: &str, activate: bool) -> Result<()> {
    let (client, mut cfg) = crate::http::load_client()?;
    let result = action_key_create(
        &KeyCreateParams {
            name: name.to_owned(),
            scope: scope.to_owned(),
        },
        &client,
        &cfg,
    )
    .await?;
    // `--use`: adopt the freshly minted key as this profile's active credential.
    // Without it, `key create` only prints the secret — it does not switch the
    // CLI over, which is the footgun that makes self-lockout easy. The save comes
    // before the print: a closed pipe ends the process at the first `println!`,
    // and a minted key must not be left unsaved behind it. When the save fails,
    // the secret is still printed before the error is returned, because the node
    // keeps the key and this one-time output is the only copy the operator gets.
    if activate {
        cfg.api_key = result.secret.clone();
        if let Err(e) = cfg.save() {
            render_key_create(&result);
            return Err(e.context(
                "the key was created and its secret is shown above, but it could not be saved as this profile's active key",
            ));
        }
    }
    render_key_create(&result);
    if activate {
        println!("\nSaved as the active key for the '{}' profile.", cfg.name);
    }
    Ok(())
}

pub async fn run_key_list() -> Result<()> {
    let (client, cfg) = crate::http::load_client()?;
    let keys = action_key_list(&client, &cfg).await?;
    render_key_list(&keys);
    Ok(())
}

pub async fn run_key_revoke(id: &str) -> Result<()> {
    let (client, cfg) = crate::http::load_client()?;
    action_key_revoke(&KeyRevokeParams { id: id.to_owned() }, &client, &cfg).await?;
    println!("API key {id} revoked.");
    Ok(())
}

/// `odal key rotate` — rotate the key the node signs with. Not an API key.
///
/// No confirmation prompt, like `key revoke` and every other one-shot command: the
/// node refuses a caller that is not admin, and the output says what the rotation
/// cost.
pub async fn run_key_rotate(algorithm: Option<&str>, compromised: bool) -> Result<()> {
    let (client, cfg) = crate::http::load_client()?;
    let rotated = action_signing_key_rotate(
        &SigningKeyRotateParams {
            // The flag is spelled for a shell; the node reads core's JOSE names.
            // No flag names no algorithm, and the node keeps the current key's.
            algorithm: algorithm.map(|flag| {
                let algorithm = match flag {
                    "eddsa" => KeyAlgorithm::Ed25519,
                    "es256" => KeyAlgorithm::EcdsaP256,
                    "es384" => KeyAlgorithm::EcdsaP384,
                    "es512" => KeyAlgorithm::EcdsaP521,
                    _ => unreachable!("clap only accepts the signing-key algorithms"),
                };
                algorithm.jose_alg().to_owned()
            }),
            compromised,
        },
        &client,
        &cfg,
    )
    .await?;
    render_signing_key_rotated(&rotated);
    Ok(())
}

/// `odal key use <secret>` — adopt an existing API key as this profile's active
/// credential (written to the 0600 credentials store). The key is verified
/// against the node before it is persisted, so a revoked or mistyped secret is
/// never saved over a working one. This is the non-destructive recovery path
/// when you already hold a valid key and just need to point the CLI at it.
pub async fn run_key_use(secret: &str) -> Result<()> {
    let secret = secret.trim();
    if !secret.starts_with("odal_sk_") {
        bail!("that doesn't look like an Odal API key (expected an 'odal_sk_…' secret)");
    }
    let mut cfg = Config::load()?;
    require_secure_transport(&cfg.vault_url)?;
    // Verify against an authenticated route before persisting. Any valid key —
    // even least-privilege — can list passports; only a bad key gets a 401.
    let client = OdalClient::new(secret);
    let url = format!("{}/api/v1/dpps?limit=1", cfg.vault_url);
    let (status, body) = client.get(&url).await?;
    if status.as_u16() == 401 {
        bail!("the node rejected that key (401) — it may be revoked, expired, or mistyped");
    }
    // Anything else but a yes says nothing about the key, and the saved one may be good.
    if !status.is_success() {
        bail!(
            "the node did not confirm that key, so the saved one stays: {}",
            describe_error(status, &body)
        );
    }
    cfg.api_key = secret.to_owned();
    cfg.save()?;
    println!(
        "Saved API key to the '{}' profile. You're authenticated.",
        cfg.name
    );
    Ok(())
}
