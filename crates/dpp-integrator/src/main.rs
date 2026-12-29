//! Entry point for the standalone `dpp-integrator` service.

use std::{process::ExitCode, sync::Arc};

use anyhow::Context;
use tokio::net::TcpListener;

use dpp_integrator::{
    config::Config,
    infra::{job_store::InMemoryJobStore, vault_client::VaultHttpClient},
    router,
    state::AppState,
};

#[tokio::main]
async fn main() -> ExitCode {
    // First: `.env` may hold `LOG_LEVEL` and `LOG_FORMAT`.
    dotenvy::dotenv().ok();
    dpp_common::telemetry::run(serve()).await
}

async fn serve() -> anyhow::Result<()> {
    let cfg = Config::from_env().context("Failed to load configuration")?;

    let vault_client = Arc::new(VaultHttpClient::new(&cfg.vault_service_url));
    let job_store = Arc::new(InMemoryJobStore::new());

    let state = AppState {
        vault_client,
        job_store,
        batch_concurrency: cfg.batch_concurrency,
        import_slots: Arc::new(tokio::sync::Semaphore::new(cfg.import_max_concurrent)),
        events: Arc::new(dpp_common::event::NoOpEventBus),
        // The standalone integrator binary has no database — its job store is
        // in-memory — so there is nowhere to record a claim. `None` leaves the
        // middleware unmounted rather than pretending: a key here would be
        // forgotten on restart, which is worse than not accepting one. Idempotent
        // imports are a property of the fused node.
        idempotency: None,
    };

    let app = router::build(state);
    let addr = format!("0.0.0.0:{}", cfg.port);
    let listener = TcpListener::bind(&addr)
        .await
        .with_context(|| format!("Failed to bind to {addr}"))?;
    tracing::info!(addr, "dpp-integrator listening");
    axum::serve(listener, app).await.context("Server error")?;
    Ok(())
}
