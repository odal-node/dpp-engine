use std::{process::ExitCode, sync::Arc};

use anyhow::Context;
use async_trait::async_trait;
use tokio::net::TcpListener;

use dpp_common::{event::NoOpEventBus, event_codes};
use dpp_dal::pg::{
    PgApiKeyRepo, PgAuditRepo, PgDal, PgEvidenceDossierRepo, PgOperatorConfigRepo, PgPassportRepo,
    PgRegistryIdentityRepo, PgScanTelemetryRepo, PgWebhookRepo,
};
use dpp_domain::{
    DppError, GhostBackup, GhostRegistrySync, PassthroughRegistry,
    ports::registry_sync::RegistrySyncPort,
};
use dpp_types::trust::{NodeProfile, NodeTrustReport, TrustMode, TrustPort};
use dpp_vault::{
    config::Config,
    domain::{
        self, api_key_service::ApiKeyService, operator_service::OperatorService,
        registry_identity_service::RegistryIdentityService, webhook_service::WebhookService,
    },
    infra::{
        auth::{
            api_key_provider::ApiKeyAuthProvider, composite_provider::CompositeAuthProvider,
            local_provider::LocalAuthProvider,
        },
        identity_client::IdentityHttpClient,
        request_stamped_audit::RequestStampedAudit,
    },
    router,
    state::{AppState, DbPing},
};

struct PgPing(PgDal);

#[async_trait]
impl DbPing for PgPing {
    async fn ping(&self) -> anyhow::Result<()> {
        self.0
            .ping()
            .await
            .map_err(|e: DppError| anyhow::anyhow!("{e}"))
    }
}

#[tokio::main]
async fn main() -> ExitCode {
    // First: `.env` may hold `LOG_LEVEL` and `LOG_FORMAT`.
    dotenvy::dotenv().ok();
    dpp_common::telemetry::run(serve()).await
}

async fn serve() -> anyhow::Result<()> {
    let cfg = Config::from_env().context("Failed to load configuration")?;
    // The internal routes are mounted here.
    dpp_common::mtls::load_proxy_secret().context("Failed to load configuration")?;

    tracing::info!(
        url = %dpp_common::config::redact_url_credentials(&cfg.database_url),
        "connecting to PostgreSQL"
    );

    let dal = PgDal::connect(&cfg.database_url)
        .await
        .context("Failed to connect to PostgreSQL")?;

    let passport_repo = Arc::new(PgPassportRepo::new(dal.clone()));
    // Wrapped, not bare: the decorator is what stamps `request_id` onto every
    // audit entry. See `infra::request_stamped_audit`.
    let audit_repo = Arc::new(RequestStampedAudit::new(Arc::new(PgAuditRepo::new(
        dal.clone(),
    ))));
    let operator_repo = Arc::new(PgOperatorConfigRepo::new(dal.clone()));
    let api_key_repo = Arc::new(PgApiKeyRepo::new(dal.clone()));
    let registry_repo = Arc::new(PgRegistryIdentityRepo::new(dal.clone()));
    let evidence_repo = Arc::new(PgEvidenceDossierRepo::new(dal.clone()));
    let webhook_repo = Arc::new(PgWebhookRepo::new(dal.clone()));
    let scan_repo = Arc::new(PgScanTelemetryRepo::new(dal.clone()));
    let discard_records = Arc::new(dpp_dal::pg::PgDiscardRecordRepo::new(dal.clone()));
    let evidence_store = Arc::new(dpp_dal::pg::PgEvidenceFileRepo::new(dal.clone()));
    let unsold_goods_disclosures =
        Arc::new(dpp_dal::pg::PgUnsoldGoodsDisclosureRepo::new(dal.clone()));
    let personal_data = Arc::new(dpp_dal::pg::PgPersonalDataRepo::new(dal.clone()));
    let obligation_notices = Arc::new(dpp_dal::pg::PgObligationNoticeRepo::new(dal.clone()));

    let identity = Arc::new(IdentityHttpClient::new(cfg.identity_service_url.clone()));
    let compliance = Arc::new(PassthroughRegistry::new());

    let event_bus: Arc<dyn dpp_common::event::EventBus> = Arc::new(NoOpEventBus);
    let registry_sync: Arc<dyn RegistrySyncPort> = Arc::new(GhostRegistrySync);

    // ── Ghost-honesty invariant ───────────────────────────────────────────────
    // Standalone dpp-vault always resolves registry_sync and backup to their
    // Ghost adapters (unlike the fused dpp-node binary, which picks a real
    // adapter when configured) — so a production profile must refuse to boot
    // here too, or this binary would silently run with placeholder trust.
    let trust = NodeTrustReport::new(
        NodeProfile::from_env().context("Invalid NODE_PROFILE")?,
        vec![
            TrustPort {
                port: "registry_sync",
                mode: TrustMode::Ghost,
                required: true,
            },
            TrustPort {
                port: "backup",
                mode: TrustMode::Ghost,
                required: false,
            },
        ],
    );
    for p in &trust.ports {
        tracing::info!(
            port = p.port,
            mode = p.mode.as_str(),
            required = p.required,
            "trust mode"
        );
        metrics::gauge!("trust_mode", "port" => p.port).set(p.mode.gauge_value());
    }
    if let Err(msg) = trust.enforce_profile() {
        tracing::error!(code = event_codes::TRUST_GHOST_BOOT_REFUSED, %msg, "production profile refuses placeholder trust");
        anyhow::bail!(msg);
    }

    // The registry reader stamps the default facility (Annex III) + primary
    // operator identifier (Art. 13) onto new passports, read live so changes made
    // via the API/CLI apply without a node restart.
    let service = Arc::new(
        domain::service::PassportService::new(
            passport_repo,
            identity,
            compliance,
            audit_repo,
            event_bus,
            registry_sync,
            Arc::new(GhostBackup),
            domain::service::OperatorIdentity::default(),
            cfg.resolver_base_url.clone(),
        )
        .with_registry_reader(operator_repo.clone())
        .with_evidence_store(evidence_repo)
        // No in-process identity here, so this node's own DID is read over the
        // network like any other.
        .with_issuer_directory(Arc::new(
            dpp_vault::infra::credential_directory::HttpCredentialDirectory::new(),
        ))
        .with_derivation_evidence(Arc::new(dpp_dal::pg::PgDerivationEvidenceRepo::new(
            dal.clone(),
        )))
        .with_webhooks(webhook_repo.clone())
        .with_state_changes(Arc::new(dpp_dal::pg::PgStateChangeLog::new(dal.clone()))),
    );
    let operator_service = Arc::new(OperatorService::new(operator_repo));
    let api_key_service = Arc::new(ApiKeyService::new(api_key_repo.clone()));
    let registry_identity_service = Arc::new(RegistryIdentityService::new(registry_repo));
    // Standalone vault has no dedicated SSRF opt-out setting; default to the safe
    // deny-private posture (self-hosters wanting internal receivers run the node).
    let webhook_service = Arc::new(WebhookService::new(
        webhook_repo.clone(),
        webhook_repo,
        false,
    ));

    // Auth: real API-key provider (+ optional local admin) — never a dev/unsigned
    // provider. Closes the standalone-vault auth-bypass (audit V0). Kept as two
    // separate chains, not one composite, so the scheme a request arrives
    // under decides which provider(s) may even be tried.
    let providers: Vec<Box<dyn dpp_types::auth::AuthProvider>> =
        vec![Box::new(ApiKeyAuthProvider::new(api_key_repo.clone()))];
    let auth_provider: Arc<dyn dpp_types::auth::AuthProvider> =
        Arc::new(CompositeAuthProvider::new(providers));
    let local_auth_provider: Option<Arc<dyn dpp_types::auth::AuthProvider>> =
        match (&cfg.admin_username, &cfg.admin_password) {
            (Some(user), Some(pass)) => {
                Some(Arc::new(LocalAuthProvider::new(user.clone(), pass.clone())))
            }
            _ => None,
        };

    let state = AppState {
        service,
        operator_service,
        api_key_service,
        registry_identity_service,
        webhook_service,
        db_ping: Arc::new(PgPing(dal)),
        auth_provider,
        local_auth_provider,
        credential_directory: None,
        trusted_issuers: None,
        // The standalone vault reaches no key store, so it cannot mint a
        // credential; the issuance route answers 501 rather than pretending.
        credential_issuer: None,
        cors_allowed_origins: cfg.cors_allowed_origins.clone(),
        scan_repo,
        discard_records,
        evidence_store,
        unsold_goods_disclosures,
        personal_data,
        // The standalone vault announces nothing, so its ledger reads empty; the
        // calendar it answers from is the built-in one, with no ruleset applied.
        obligation_notices,
        obligation_schedule: Arc::new(dpp_vault::state::BuiltInObligationSchedule),
        // The standalone vault binary hosts no Wasm plugin engine; runtime
        // plugin install is available only on the fused node.
        plugin_admin: None,
        // No composition root here resolves trust ports or a ruleset, so this
        // binary reports neither rather than inventing a posture for them.
        trust: None,
        // The standalone vault has no composition root, so it spawns no audit
        // and reports none — rather than reporting a clean one it never ran.
        seal_audit: None,
        // Signs through the identity service, which rotates its own key.
        signing_key_admin: None,
        ruleset_admin: None,
        // The standalone vault has a database, so it *could* carry keys — but
        // nothing here spawns the purge task the fused node runs, and a store
        // that only ever grows is worse than none. Idempotent writes are a
        // property of the node.
        idempotency: None,
    };

    let app = router::build(state);
    let addr = format!("0.0.0.0:{}", cfg.port);
    let listener = TcpListener::bind(&addr)
        .await
        .with_context(|| format!("Failed to bind to {addr}"))?;

    tracing::info!(addr, "dpp-vault listening");
    axum::serve(listener, app).await.context("Server error")?;

    Ok(())
}
