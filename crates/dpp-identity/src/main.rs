//! Entrypoint for the dpp-identity service.

use std::sync::Arc;

use anyhow::Context;
use tokio::net::TcpListener;

use dpp_identity_service::{config::Config, key_store, router, state::AppState};

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    dotenvy::dotenv().ok();

    let cfg = Config::from_env().context("Failed to load configuration")?;

    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::new(&cfg.log_level))
        .init();

    tracing::info!(path = %cfg.key_store_path, "opening key store");

    let store = key_store::open_or_create(&cfg.key_store_path, &cfg.key_store_passphrase)
        .inspect_err(key_store::report_open_failure)
        .context("Failed to open key store")?;

    // The DID document this service serves names the `root` key, and building it no
    // longer makes one, so a store that has none gets it here, under the algorithm the
    // operator chose (Ed25519 unless `SIGNING_KEY_ALGORITHM` says ES256, ES384 or
    // ES512).
    let algorithm =
        key_store::signing_key_algorithm_from_env().context("Invalid SIGNING_KEY_ALGORITHM")?;
    key_store::provision(&store, "root", algorithm)?;

    let state = AppState {
        store: Arc::new(store),
        did_web_base_url: cfg.did_web_base_url.clone(),
    };

    let app = router::build(state);
    let addr = format!("0.0.0.0:{}", cfg.port);
    let listener = TcpListener::bind(&addr)
        .await
        .with_context(|| format!("Failed to bind to {addr}"))?;

    tracing::info!(addr, "dpp-identity listening");
    axum::serve(listener, app).await.context("Server error")?;

    Ok(())
}
