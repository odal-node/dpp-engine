//! Smoke tests for `dpp-node` — the assembled single-binary MVP.
//!
//! Run with:
//! ```sh
//! cargo nextest run -p dpp-node --features integration-tests --test smoke
//! ```
//!
//! With nextest, as `just test-integration` and CI do, because it gives each test
//! a process of its own. The metrics recorder belongs to the process, so under
//! `cargo test` a test that counts requests counts those of the others too.
//!
//! Tier 1 — No DB required: health endpoints + auth middleware (no DB access).
//! Tier 2 — Full DPP lifecycle through the assembled node (requires Docker).

#![cfg(feature = "integration-tests")]

use std::sync::{Arc, OnceLock};

use async_trait::async_trait;
use metrics_exporter_prometheus::{PrometheusBuilder, PrometheusHandle};

use base64::Engine as _;
use dpp_crypto::keystore::KeyStore;
use dpp_dal::pg::{
    PgApiKeyRepo, PgAuditRepo, PgDal, PgEvidenceDossierRepo, PgNodeSignalRepo,
    PgOperatorConfigRepo, PgPassportRepo, PgPassportVersionRepo, PgRegistryIdentityRepo,
    PgScanTelemetryRepo, PgTransferRepo, PgWebhookRepo,
};
use dpp_dal::test_harness::{TestPg, start_pg, temp_keystore_passphrase};
use dpp_domain::passport::PassportRef;
use dpp_domain::{DppError, GhostBackup, GhostRegistrySync, PassthroughRegistry};
use dpp_identity_service::state::AppState as IdentityState;
use dpp_integrator::{infra::vault_client::VaultHttpClient, state::AppState as IntegratorState};
use dpp_node::infra::credential_issuance::KeyStoreCredentialIssuer;
use dpp_node::infra::pg_job_store::PgJobStore;
use dpp_types::auth::{AuthContext, AuthError, AuthProvider};
use dpp_types::node_signal::{NodeSignals, Outcome, Signal};
use dpp_types::registry_sync::{RegistrySyncOutbox, STALL_THRESHOLD};
use dpp_vault::domain::verify::{RefUnverifiable, RefVerification, verify_ref};
use dpp_vault::{
    domain::{
        api_key_service::ApiKeyService,
        operator_service::OperatorService,
        registry_identity_service::RegistryIdentityService,
        service::{OperatorIdentity, PassportService},
        webhook_service::WebhookService,
    },
    infra::auth::{
        api_key_provider::ApiKeyAuthProvider, composite_provider::CompositeAuthProvider,
    },
    state::{AppState as VaultState, DbPing},
};
use dpp_vc::LocalIdentityService;
use sha2::{Digest, Sha256};

/// Test-only auth provider: accepts the unsigned dev JWTs minted by `make_jwt`
/// (structural + `exp` checks only). The shipped node uses real API-key /
/// local-admin auth; this lets the smoke tests drive authenticated routes
/// without seeding keys. Single-tenant: no operator scope.
struct TestAuthProvider;

#[async_trait]
impl AuthProvider for TestAuthProvider {
    async fn authenticate(&self, token: &str) -> Result<AuthContext, AuthError> {
        let parts: Vec<&str> = token.splitn(3, '.').collect();
        if parts.len() != 3 {
            return Err(AuthError::Invalid("not a three-part JWT".to_owned()));
        }
        let payload = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(parts[1])
            .map_err(|_| AuthError::Invalid("base64 decode failed".to_owned()))?;
        let claims: serde_json::Value = serde_json::from_slice(&payload)
            .map_err(|_| AuthError::Invalid("payload is not valid JSON".to_owned()))?;
        if let Some(exp) = claims.get("exp").and_then(|v| v.as_i64())
            && chrono::Utc::now().timestamp() > exp
        {
            return Err(AuthError::Invalid("token expired".to_owned()));
        }
        // An optional `scope` claim, as `make_jwt_scoped` carries it; a token
        // without one is an admin, so every other test keeps full access.
        let scope = claims
            .get("scope")
            .and_then(|v| v.as_str())
            .map(|s| dpp_types::api_key::ApiKeyScope::from_scopes(&[s.to_owned()]))
            .unwrap_or(dpp_types::api_key::ApiKeyScope::Admin);
        Ok(AuthContext {
            user_id: claims
                .get("sub")
                .and_then(|v| v.as_str())
                .unwrap_or("test-user")
                .to_owned(),
            scope,
            key_id: None,
        })
    }
}

// ---------------------------------------------------------------------------
// DB setup helpers
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// Node factory helpers
// ---------------------------------------------------------------------------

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

async fn start_node_with_dal(dal: PgDal) -> String {
    start_node_with_ruleset(
        dal,
        Arc::new(dpp_node::infra::ruleset::ActiveRuleset::baseline()),
    )
    .await
}

/// As [`start_node_with_dal`], but with the ruleset the node serves supplied by
/// the caller — so a test can wire a real signed channel and drive a hot swap
/// through the HTTP surface.
async fn start_node_with_ruleset(
    dal: PgDal,
    ruleset: Arc<dpp_node::infra::ruleset::ActiveRuleset>,
) -> String {
    start_node_with_root_key(dal, ruleset, dpp_crypto::jws::KeyAlgorithm::Ed25519).await
}

/// As [`start_node_with_ruleset`], with the node's `root` signing key generated
/// under `algorithm`, as a node started with `SIGNING_KEY_ALGORITHM` would hold it.
async fn start_node_with_root_key(
    dal: PgDal,
    ruleset: Arc<dpp_node::infra::ruleset::ActiveRuleset>,
    algorithm: dpp_crypto::jws::KeyAlgorithm,
) -> String {
    start_node_wired(dal, ruleset, algorithm, false).await
}

/// As [`start_node_with_dal`], with the idempotency middleware mounted over the
/// database's key store, as `main.rs` mounts it, so a test can retry a keyed route.
async fn start_node_with_idempotency(dal: PgDal) -> String {
    start_node_wired(
        dal,
        Arc::new(dpp_node::infra::ruleset::ActiveRuleset::baseline()),
        dpp_crypto::jws::KeyAlgorithm::Ed25519,
        true,
    )
    .await
}

/// The node every `start_node_*` above builds. `idempotent` mounts the middleware
/// (off by default: most suites exercise handlers, not retry semantics).
async fn start_node_wired(
    dal: PgDal,
    ruleset: Arc<dpp_node::infra::ruleset::ActiveRuleset>,
    algorithm: dpp_crypto::jws::KeyAlgorithm,
    idempotent: bool,
) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind failed");
    let port = listener.local_addr().unwrap().port();
    let base_url = format!("http://127.0.0.1:{port}");

    // As `boot::db` wires them. The repository archives every change it writes
    // (EN 18221 clause 4.2), and the versions route reads that archive through
    // the version store.
    let version_store: Arc<dyn dpp_types::audit::PassportVersionStore> =
        Arc::new(PgPassportVersionRepo::new(dal.clone()));
    let passport_repo = Arc::new(PgPassportRepo::new(dal.clone()));
    let audit_repo = Arc::new(PgAuditRepo::new(dal.clone()));
    let operator_repo = Arc::new(PgOperatorConfigRepo::new(dal.clone()));
    // Seed a complete operator so the publish-completeness gate passes. The node
    // smoke tests drive the full lifecycle; none assert the empty default.
    seed_complete_operator(&operator_repo).await;
    let api_key_repo = Arc::new(PgApiKeyRepo::new(dal.clone()));
    let api_keys = api_key_repo.clone();
    let job_store = Arc::new(PgJobStore::new(dal.clone()));

    // In-process signing — the fused node signs via LocalIdentityService exactly
    // as main.rs does; the internal HTTP sign route is intentionally unmounted
    // (ATK-1). The same key store backs both signing and the did:web document.
    // `tempfile` creates the directory with restrictive permissions and removes
    // it on drop; `env::temp_dir()` did neither, leaving an Ed25519 private key
    // behind on every run.
    let (ks_dir, passphrase) = temp_keystore_passphrase();
    let key_store = Arc::new(
        KeyStore::create(ks_dir.path().join("keystore.json"), &passphrase).expect("open key store"),
    );
    key_store
        .generate_key_with("root", algorithm)
        .expect("provision root issuer key");
    let did_web_base_url = "test.example.com".to_owned();

    // The issuer identity, derived the same way the issuing adapter derives it
    // rather than spelled as a constant here — a constant would keep agreeing
    // after the derivation changed.
    let node_did = dpp_vc::build_did_document(&key_store, &did_web_base_url, "root")
        .expect("build the node's DID document")["id"]
        .as_str()
        .expect("a DID document carries an id")
        .to_owned();

    let identity = Arc::new(LocalIdentityService::new(
        key_store.clone(),
        "root".to_owned(),
        did_web_base_url.clone(),
    ));
    let compliance = Arc::new(PassthroughRegistry::new());
    let event_bus: Arc<dyn dpp_common::event::EventBus> = Arc::new(dpp_common::event::NoOpEventBus);
    let registry_sync: Arc<dyn dpp_domain::ports::registry_sync::RegistrySyncPort> =
        Arc::new(GhostRegistrySync);
    let service = Arc::new(
        PassportService::new(
            passport_repo,
            identity,
            compliance,
            audit_repo,
            event_bus,
            registry_sync,
            Arc::new(GhostBackup),
            OperatorIdentity {
                legal_name: "Test Operator GmbH".to_owned(),
                country: "DE".to_owned(),
            },
            "https://resolver.example.com".to_owned(),
        )
        .with_transfer_store(Arc::new(PgTransferRepo::new(dal.clone())))
        .with_evidence_store(Arc::new(PgEvidenceDossierRepo::new(dal.clone())))
        .with_registry_reader(operator_repo.clone())
        // Wired as `boot::db` wires it, so the node-health route reads a real outbox.
        .with_registry_outbox(Arc::new(dpp_dal::pg::PgRegistrySyncRepo::new(dal.clone())))
        .with_signals(Arc::new(PgNodeSignalRepo::new(dal.clone())))
        .with_versions(version_store)
        // Wired as `boot::db` wires it, so the public-read branch that resolves
        // a superseded carrier on to its successor is actually exercised here.
        .with_successors(Arc::new(dpp_dal::pg::PgSuccessorRepo::new(dal.clone())))
        .with_state_changes(Arc::new(dpp_dal::pg::PgStateChangeLog::new(dal.clone()))),
    );
    let operator_service = Arc::new(OperatorService::new(operator_repo));
    let api_key_service = Arc::new(ApiKeyService::new(api_key_repo));
    let registry_identity_service = Arc::new(RegistryIdentityService::new(Arc::new(
        PgRegistryIdentityRepo::new(dal.clone()),
    )));
    let webhook_repo = Arc::new(PgWebhookRepo::new(dal.clone()));
    let webhook_service = Arc::new(WebhookService::new(
        webhook_repo.clone(),
        webhook_repo,
        false,
    ));
    // As `main` wires it, with the test's own provider behind it for unsigned tokens.
    let auth_provider: Arc<dyn dpp_types::auth::AuthProvider> =
        Arc::new(CompositeAuthProvider::new(vec![
            Box::new(ApiKeyAuthProvider::new(api_keys)),
            Box::new(TestAuthProvider),
        ]));
    let scan_repo = Arc::new(PgScanTelemetryRepo::new(dal.clone()));
    let discard_records = Arc::new(dpp_dal::pg::PgDiscardRecordRepo::new(dal.clone()));
    let evidence_store = Arc::new(dpp_dal::pg::PgEvidenceFileRepo::new(dal.clone()));
    let unsold_goods_disclosures =
        Arc::new(dpp_dal::pg::PgUnsoldGoodsDisclosureRepo::new(dal.clone()));
    let personal_data = Arc::new(dpp_dal::pg::PgPersonalDataRepo::new(dal.clone()));
    let obligation_notices = Arc::new(dpp_dal::pg::PgObligationNoticeRepo::new(dal.clone()));
    // Declared before the vault state, which now carries the trust posture so
    // the authenticated node-state route can report it.
    let trust = std::sync::Arc::new(dpp_types::trust::NodeTrustReport::new(
        dpp_types::trust::NodeProfile::Development,
        vec![dpp_types::trust::TrustPort {
            port: "registry_sync",
            mode: dpp_types::trust::TrustMode::Ghost,
            required: true,
        }],
    ));
    let idempotency: Option<Arc<dyn dpp_common::idempotency::IdempotencyStore>> =
        idempotent.then(|| {
            Arc::new(dpp_dal::pg::PgIdempotencyRepo::new(dal.clone()))
                as Arc<dyn dpp_common::idempotency::IdempotencyStore>
        });
    let vault_state = VaultState {
        service,
        operator_service,
        api_key_service,
        registry_identity_service,
        webhook_service,
        db_ping: Arc::new(PgPing(dal)),
        auth_provider,
        local_auth_provider: None,
        // Self-trust, wired the way `CREDENTIAL_ISSUERS_SELF=true` wires it —
        // and only as far as it now reaches. The node's own DID goes in the
        // legitimate-interest bucket and *not* the authority one, so
        // `a_self_issued_credential_never_reaches_the_authority_audience` is
        // testing the product's rule rather than this harness's.
        credential_directory: Some(Arc::new(ServedDidDirectory {
            node_did: node_did.clone(),
            did_json_url: format!("{base_url}/identity/.well-known/did.json"),
        })),
        trusted_issuers: Some(Arc::new(dpp_vc::StaticTrustedIssuers::new(
            vec![node_did.clone()],
            Vec::<String>::new(),
        ))),
        // The real adapter over the real key store, not a stub, and wired
        // unconditionally exactly as `main.rs` wires it. A stub here would have
        // exercised the handler and left `KeyStoreCredentialIssuer` — the piece
        // that has to agree with the node's published DID document — untested.
        credential_issuer: Some(Arc::new(KeyStoreCredentialIssuer::new(
            key_store.clone(),
            "root".to_owned(),
            did_web_base_url.clone(),
        ))),
        cors_allowed_origins: Vec::new(),
        scan_repo,
        discard_records,
        evidence_store,
        unsold_goods_disclosures,
        personal_data,
        obligation_notices,
        obligation_schedule: Arc::new(dpp_vault::state::BuiltInObligationSchedule),
        plugin_admin: None,
        // The trust posture is asserted through the authenticated node-state
        // route, not the public probe.
        trust: Some(trust.clone()),
        // No audit task in this harness, so no completed pass to report.
        seal_audit: None,
        ruleset_admin: Some(ruleset.clone()),
        // The real adapter over the real key store, wired as `main.rs` wires it:
        // the signer, the DID document and the rotation are one store.
        signing_key_admin: Some(Arc::new(
            dpp_node::infra::signing_key_admin::KeyStoreSigningKeyAdmin::new(
                key_store.clone(),
                "root".to_owned(),
                did_web_base_url.clone(),
            ),
        )),
        idempotency,
    };

    let identity_state = IdentityState {
        store: key_store,
        did_web_base_url,
    };

    let vault_client = Arc::new(VaultHttpClient::new(&format!("{base_url}/vault")));
    let integrator_state = IntegratorState {
        vault_client,
        job_store,
        batch_concurrency: 4,
        import_slots: Arc::new(tokio::sync::Semaphore::new(2)),
        events: Arc::new(dpp_common::event::NoOpEventBus),
        idempotency: None,
    };

    let app = dpp_node::router::build(vault_state, identity_state, integrator_state);

    tokio::spawn(async move {
        // The key store's directory lives as long as the node: a rotation writes
        // the store, and the directory would otherwise be gone once this returns.
        let _ks_dir = ks_dir;
        axum::serve(listener, app).await.expect("node server error");
    });

    base_url
}

fn make_jwt(operator_id: &str) -> String {
    let header =
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(r#"{"alg":"HS256","typ":"JWT"}"#);
    let exp = chrono::Utc::now().timestamp() + 3600;
    let payload = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(
        serde_json::json!({
            "operator_id": operator_id,
            "sub": format!("user-{operator_id}"),
            "plan": "pro",
            "exp": exp
        })
        .to_string(),
    );
    format!("{header}.{payload}.test-sig-not-verified")
}

/// As [`make_jwt`], with a `scope` claim (`read`, `write` or `admin`).
fn make_jwt_scoped(operator_id: &str, scope: &str) -> String {
    let header =
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(r#"{"alg":"HS256","typ":"JWT"}"#);
    let exp = chrono::Utc::now().timestamp() + 3600;
    let payload = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(
        serde_json::json!({
            "operator_id": operator_id,
            "sub": format!("user-{operator_id}"),
            "plan": "pro",
            "scope": scope,
            "exp": exp
        })
        .to_string(),
    );
    format!("{header}.{payload}.test-sig-not-verified")
}

/// Seed a *complete* operator so the publish-completeness gate passes. None of
/// the node smoke tests assert the empty default, so this is seeded once in the
/// node factory rather than per test.
async fn seed_complete_operator(repo: &PgOperatorConfigRepo) {
    use dpp_types::operator::{OperatorConfig, OperatorConfigRepository, STANDALONE_OPERATOR_ID};

    let mut cfg = OperatorConfig::empty(STANDALONE_OPERATOR_ID);
    cfg.legal_name = "Smoke Test Operator GmbH".into();
    cfg.address = "Unter den Linden 1, Berlin".into();
    cfg.country = "DE".into();
    cfg.contact_email = "ops@smoke.example".into();
    cfg.did_web_url = Some("https://test.example.com/.well-known/did.json".into());
    // A battery's passport obligation is live, and publish is refused for it
    // without a role and legal basis, which the node never defaults.
    cfg.responsibility = Some(dpp_types::operator::OperatorResponsibility {
        role: dpp_domain::OperatorRole::Manufacturer,
        basis: dpp_domain::ResponsibilityBasis::MarketSurveillanceArt4,
    });

    repo.upsert(cfg).await.expect("seed complete operator");
}

// ---------------------------------------------------------------------------
// Tier 1 — health + auth (uses a shared DB container; auth fires before DB)
// ---------------------------------------------------------------------------

// Returns the whole `TestPg` rather than just the container: it owns the
// container privately, and the caller only needs to keep it alive.
async fn start_db_and_node() -> (String, TestPg) {
    let pg = start_pg().await;
    let node_url = start_node_with_dal(pg.dal.clone()).await;
    (node_url, pg)
}

/// The ghost-honesty invariant, on the endpoint that now carries it.
///
/// This assertion used to live against `/health`. Moving it here is the point
/// of the change: the node still refuses to hide that a trust port is a
/// placeholder, but a caller has to be entitled to ask. The dev node under test
/// has no registry credentials, so `registry_sync` is a ghost.
#[tokio::test(flavor = "multi_thread")]
async fn authenticated_node_state_reports_trust_modes() {
    let (base, _c) = start_db_and_node().await;
    let token = make_jwt("00000000-0000-0000-0000-000000000091");
    let resp = reqwest::Client::new()
        .get(format!("{base}/vault/api/v1/node/state"))
        .bearer_auth(&token)
        .send()
        .await
        .expect("GET /vault/api/v1/node/state failed");
    assert_eq!(resp.status(), 200);

    let body: serde_json::Value = resp.json().await.expect("node state is JSON");
    assert_eq!(body["profile"], "development");
    assert_eq!(body["trustMode"]["registry_sync"], "ghost");
    assert_eq!(body["rulesetVersion"], "baseline");
}

/// The node-health route follows what the node did. A passport's registration
/// row is stalled from the stall threshold and not one attempt before it, a
/// publish that signed is a success on the `signing` signal, and a failure
/// recorded after it leaves the signal failing.
#[tokio::test(flavor = "multi_thread")]
async fn node_health_follows_the_outbox_and_the_signals() {
    let (base, pg) = start_db_and_node().await;
    let token = make_jwt("00000000-0000-0000-0000-000000000092");
    let client = reqwest::Client::new();

    // Battery is in force, so publish also needs a default facility and a primary
    // operator identifier (Annex III / Art. 13), as the route-inventory test seeds.
    let facility = client
        .post(format!("{base}/vault/api/v1/facilities"))
        .bearer_auth(&token)
        .json(&serde_json::json!({
            "name": "Default Plant", "identifierScheme": "gln",
            "identifierValue": "4012345000009", "country": "DE", "isDefault": true
        }))
        .send()
        .await
        .expect("facility seed request failed");
    assert!(
        facility.status().is_success(),
        "facility seed failed: {}",
        facility.status()
    );
    let operator_id = client
        .post(format!("{base}/vault/api/v1/operator-identifiers"))
        .bearer_auth(&token)
        .json(&serde_json::json!({
            "scheme": "lei", "value": "529900T8BM49AURSDO55", "isPrimary": true
        }))
        .send()
        .await
        .expect("operator-identifier seed request failed");
    assert!(
        operator_id.status().is_success(),
        "operator-identifier seed failed: {}",
        operator_id.status()
    );

    let created: serde_json::Value = client
        .post(format!("{base}/vault/api/v1/dpp"))
        .bearer_auth(&token)
        .json(&serde_json::json!({
            "productName": "Node Health Battery",
            "manufacturer": {"name": "SmokeTestCorp", "address": "Berlin, DE"},
            "materials": [],
            "productGroupData": {
                "productGroup": "battery",
                "productIdentifier": { "scheme": "gs1", "gtin": "09506000134352" },
                "batteryChemistry": "LFP",
                "batteryType": "portable",
                "nominalVoltageV": 48.0,
                "nominalCapacityAh": 100.0,
                "expectedLifetimeCycles": 3000,
                "co2ePerUnitKg": 45.2
            }
        }))
        .send()
        .await
        .expect("create request failed")
        .json()
        .await
        .expect("create response must be JSON");
    let id = created["id"]
        .as_str()
        .expect("id in create response")
        .to_owned();
    let published = client
        .post(format!("{base}/vault/api/v1/dpp/{id}/publish"))
        .bearer_auth(&token)
        .json(&serde_json::json!({}))
        .send()
        .await
        .expect("publish request failed");
    let (publish_status, publish_body) = (
        published.status(),
        published.text().await.unwrap_or_default(),
    );
    assert!(
        publish_status.is_success(),
        "publish: {publish_status} {publish_body}"
    );

    // Publishing queued the registration. The drain is not running in this
    // harness, so its attempts are driven here, one at a time.
    let outbox = dpp_dal::pg::PgRegistrySyncRepo::new(pg.dal.clone());
    let passport = dpp_domain::passport::PassportId(id.parse().expect("a uuid"));
    for _ in 1..STALL_THRESHOLD {
        outbox
            .mark_submitted_noting(passport, "waiting for a person".into())
            .await
            .expect("attempt recorded");
    }
    let short = node_health(&base, &token).await;
    assert_eq!(
        short["registryOutbox"]["stalled"], 0,
        "one attempt short of the threshold: {short}"
    );

    outbox
        .mark_submitted_noting(passport, "waiting for a person".into())
        .await
        .expect("attempt recorded");
    let at_threshold = node_health(&base, &token).await;
    assert_eq!(
        at_threshold["registryOutbox"]["stalled"], 1,
        "at the threshold: {at_threshold}"
    );

    // The publish above signed, and the route says so.
    let signed = &at_threshold["signals"]["signing"];
    assert_eq!(signed["failing"], false, "{at_threshold}");
    assert_eq!(signed["failures"], 0, "{at_threshold}");
    assert!(signed["lastSucceededAt"].is_string(), "{at_threshold}");
    assert!(signed.get("lastFailedAt").is_none(), "{at_threshold}");

    // A later refusal is the latest outcome, so the signal is failing now.
    PgNodeSignalRepo::new(pg.dal.clone())
        .record(Signal::Signing, Outcome::Failed)
        .await
        .expect("failure recorded");
    let after = node_health(&base, &token).await;
    let refused = &after["signals"]["signing"];
    assert_eq!(refused["failing"], true, "{after}");
    assert_eq!(refused["failures"], 1, "{after}");
    assert!(refused["lastFailedAt"].is_string(), "{after}");
}

async fn node_health(base: &str, token: &str) -> serde_json::Value {
    let resp = reqwest::Client::new()
        .get(format!("{base}/vault/api/v1/node/health"))
        .bearer_auth(token)
        .send()
        .await
        .expect("GET /vault/api/v1/node/health failed");
    assert_eq!(resp.status(), 200);
    resp.json().await.expect("node health is JSON")
}

/// The issue this route exists to close, end to end: a node that is up and
/// serving adopts a newly published ruleset, and the version it reports moves.
///
/// It is worth paying for a container to assert this because the two halves
/// were separately wrong and each looked fine on its own. The swap had no
/// trigger — the only caller was a boot-time load, so "no restart needed" was
/// false. And the version `/node/state` reported was a `String` cloned at boot,
/// so even once a swap existed the node would have gone on reporting the ruleset
/// it started with. Unit tests cover each half; only this covers the claim.
#[tokio::test(flavor = "multi_thread")]
async fn a_running_node_adopts_a_newly_published_ruleset_without_a_restart() {
    use dpp_node::infra::ruleset::{ActiveRuleset, FileRulesetSource, SignedBundle, sign_bundle};

    // A throwaway publisher, exactly as `ruleset.rs`'s own tests build one: the
    // node pins the public half and never sees the private key.
    let (key_dir, passphrase) = temp_keystore_passphrase();
    let publisher = KeyStore::create(key_dir.path().join("publisher.enc"), &passphrase)
        .expect("open publisher keystore");
    let entry = publisher.generate_key("publisher").expect("generate key");
    let pubkey =
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(entry.public_key().as_bytes());

    let drop_dir = tempfile::tempdir().expect("temp dir");
    let bundle_path = drop_dir.path().join("ruleset.json");
    let publish = |version: &str, threshold: i64, days_ago: i64| {
        let bundle: SignedBundle = sign_bundle(
            &publisher,
            "publisher",
            version,
            chrono::Utc::now() - chrono::Duration::days(days_ago),
            vec!["ESPR Art. 25".into()],
            std::collections::BTreeMap::from([("textile".to_owned(), "2.0.0".to_owned())]),
            serde_json::json!({ "textileFibreThreshold": threshold }),
        )
        .expect("sign bundle");
        std::fs::write(
            &bundle_path,
            serde_json::to_vec(&bundle).expect("serialise bundle"),
        )
        .expect("write bundle");
    };

    // The node boots with a channel already carrying a bundle.
    publish("2026-Q3.1", 5, 7);
    let ruleset = Arc::new(
        ActiveRuleset::baseline()
            .with_channel(Box::new(FileRulesetSource::new(&bundle_path)), &pubkey),
    );
    dpp_node::infra::ruleset::reload_and_report(&ruleset, true, None).await;

    let pg = start_pg().await;
    let base = start_node_with_ruleset(pg.dal.clone(), ruleset).await;
    let token = make_jwt("00000000-0000-0000-0000-000000000092");
    let client = reqwest::Client::new();

    let state_version = async || -> String {
        let body: serde_json::Value = client
            .get(format!("{base}/vault/api/v1/node/state"))
            .bearer_auth(&token)
            .send()
            .await
            .expect("GET node/state failed")
            .json()
            .await
            .expect("node state is JSON");
        body["rulesetVersion"].as_str().unwrap_or("").to_owned()
    };
    assert_eq!(state_version().await, "2026-Q3.1", "the booted bundle");

    // A correction is published while the node keeps serving.
    publish("2026-Q3.2", 7, 1);

    let resp = client
        .post(format!("{base}/vault/api/v1/ruleset/reload"))
        .bearer_auth(&token)
        .send()
        .await
        .expect("POST ruleset/reload failed");
    assert_eq!(resp.status(), 200);
    let body: serde_json::Value = resp.json().await.expect("reload report is JSON");
    assert_eq!(body["rulesetVersion"], "2026-Q3.2");
    assert_eq!(body["changed"], true);

    assert_eq!(
        state_version().await,
        "2026-Q3.2",
        "the node must report the ruleset in force, not the one it booted with"
    );

    // Re-reading an unchanged channel is a success that reports no change —
    // what the poller sees on every quiet tick.
    let body: serde_json::Value = client
        .post(format!("{base}/vault/api/v1/ruleset/reload"))
        .bearer_auth(&token)
        .send()
        .await
        .expect("second reload failed")
        .json()
        .await
        .expect("reload report is JSON");
    assert_eq!(body["changed"], false);
    assert_eq!(body["rulesetVersion"], "2026-Q3.2");

    // The operator's reloads, the quiet one included, are successes.
    let quiet = node_health(&base, &token).await;
    let loaded = &quiet["signals"]["rulesetLoad"];
    assert_eq!(loaded["failing"], false, "{quiet}");
    assert_eq!(loaded["failures"], 0, "{quiet}");
    assert!(loaded["lastSucceededAt"].is_string(), "{quiet}");

    // An authentic but older bundle served on the channel is refused as a
    // rollback, and the node keeps the ruleset it had.
    publish("2026-Q3.0", 3, 30);
    let resp = client
        .post(format!("{base}/vault/api/v1/ruleset/reload"))
        .bearer_auth(&token)
        .send()
        .await
        .expect("rollback reload failed");
    assert_eq!(
        resp.status(),
        422,
        "a rollback must be refused, not adopted"
    );
    assert_eq!(state_version().await, "2026-Q3.2");

    // The refusal the operator's reload met is recorded where a restart cannot
    // clear it, and is the latest outcome, so the signal is failing now.
    let after = node_health(&base, &token).await;
    let refused = &after["signals"]["rulesetLoad"];
    assert_eq!(refused["failing"], true, "{after}");
    assert_eq!(refused["failures"], 1, "{after}");
    assert!(refused["lastFailedAt"].is_string(), "{after}");
}

/// A node with no channel says so, rather than reporting a verification failure
/// for bytes that never existed. `501` and `422` are different instructions: the
/// first says this node has no channel, the second says distrust what arrived.
#[tokio::test(flavor = "multi_thread")]
async fn a_baseline_node_reports_no_channel_rather_than_a_failed_reload() {
    let (base, _c) = start_db_and_node().await;
    let token = make_jwt("00000000-0000-0000-0000-000000000093");
    let resp = reqwest::Client::new()
        .post(format!("{base}/vault/api/v1/ruleset/reload"))
        .bearer_auth(&token)
        .send()
        .await
        .expect("POST ruleset/reload failed");
    assert_eq!(resp.status(), 501);
}

/// A path nothing serves, and a method a path does not serve, are refused with a
/// problem document whichever mount they fall under.
#[tokio::test(flavor = "multi_thread")]
async fn an_unserved_path_or_method_is_a_problem_document_under_every_mount() {
    let (base, _container) = start_db_and_node().await;
    let client = reqwest::Client::new();

    let refusals = [
        "",
        "/vault",
        "/vault/api/v1",
        "/vault/public",
        "/vault/internal",
        "/identity",
        "/integrator",
        "/integrator/api/v1",
    ]
    .map(|mount| (reqwest::Method::GET, format!("{mount}/no-such-path"), 404))
    .into_iter()
    .chain(
        [
            "/health",
            "/.well-known/did.json",
            "/vault/health",
            "/vault/public/dpp/00000000-0000-4000-8000-000000000001",
            "/identity/health",
            "/integrator/health",
        ]
        .map(|path| (reqwest::Method::DELETE, path.to_owned(), 405)),
    );
    for (method, path, status) in refusals {
        let resp = client
            .request(method.clone(), format!("{base}{path}"))
            .send()
            .await
            .expect("request failed");
        assert_eq!(resp.status(), status, "{method} {path}");
        assert_eq!(
            resp.headers()
                .get(reqwest::header::CONTENT_TYPE)
                .and_then(|value| value.to_str().ok()),
            Some("application/problem+json"),
            "{method} {path}"
        );
        assert_eq!(
            resp.headers().contains_key(reqwest::header::ALLOW),
            status == 405,
            "{method} {path}"
        );
        let problem: serde_json::Value = resp.json().await.expect("a problem document");
        assert_eq!(problem["status"], status, "{method} {path}: {problem}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn public_health_reports_liveness_without_trust_detail() {
    let (base, _c) = start_db_and_node().await;
    let resp = reqwest::get(format!("{base}/health"))
        .await
        .expect("GET /health failed");
    assert_eq!(resp.status(), 200);

    // This endpoint is reachable by anyone who can reach the node, so the
    // deployment profile, per-port trust modes and ruleset version are not on
    // it — they moved to the authenticated `/vault/api/v1/node/state`. The
    // ghost-honesty invariant is asserted there instead.
    let body: serde_json::Value = resp.json().await.expect("health is JSON");
    assert_eq!(body["status"], "ok");
    for leaked in ["profile", "trustMode", "ruleset"] {
        assert!(
            body.get(leaked).is_none(),
            "`{leaked}` must not be readable without authentication"
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn vault_health_is_mounted_at_vault_prefix() {
    let (base, _c) = start_db_and_node().await;
    let resp = reqwest::get(format!("{base}/vault/health"))
        .await
        .expect("GET /vault/health failed");
    assert_eq!(resp.status(), 200);
}

#[tokio::test(flavor = "multi_thread")]
async fn identity_health_is_mounted_at_identity_prefix() {
    let (base, _c) = start_db_and_node().await;
    let resp = reqwest::get(format!("{base}/identity/health"))
        .await
        .expect("GET /identity/health failed");
    assert_eq!(resp.status(), 200);
}

/// The node's own DID resolves by the did:web method, with no proxy rewrite.
///
/// The DID is read from the document the node serves, turned into a URL by the
/// vault's did:web resolver, and that URL's path is requested from the node.
/// A pathless `did:web:<host>` resolves to `/.well-known/did.json`, which the
/// node used to serve only under `/identity`: the DID it signed as led to a
/// `404` unless a proxy rewrote the path.
#[tokio::test(flavor = "multi_thread")]
async fn the_nodes_own_did_resolves_by_the_did_web_method() {
    let (base, _c) = start_db_and_node().await;
    let client = reqwest::Client::new();

    let served: serde_json::Value = client
        .get(format!("{base}/identity/.well-known/did.json"))
        .send()
        .await
        .expect("GET /identity/.well-known/did.json failed")
        .json()
        .await
        .expect("the DID document must be JSON");
    let did = served["id"]
        .as_str()
        .expect("the DID document must carry id");

    let resolved = dpp_vault::domain::verify::did_web_url(did)
        .unwrap_or_else(|e| panic!("the node's DID must be a did:web: {e}"));
    let path = resolved
        .split_once("://")
        .and_then(|(_, rest)| rest.find('/').map(|at| &rest[at..]))
        .expect("a did:web URL has a path");

    let resp = client
        .get(format!("{base}{path}"))
        .send()
        .await
        .unwrap_or_else(|e| panic!("GET {path} failed: {e}"));
    assert_eq!(
        resp.status(),
        200,
        "the node's DID {did} resolves to {resolved}, and the node must serve {path}"
    );
    let document: serde_json::Value = resp.json().await.expect("the DID document must be JSON");
    assert_eq!(document, served, "both paths must serve the one document");
}

/// A web page on another origin may read the node's DID document on both of its
/// paths, while the vault API still answers no origin: this harness configures
/// no `CORS_ALLOWED_ORIGINS`, so the API sends no `Access-Control-Allow-Origin`.
#[tokio::test(flavor = "multi_thread")]
async fn the_did_document_answers_any_origin_and_the_vault_api_none() {
    let (base, _c) = start_db_and_node().await;
    let client = reqwest::Client::new();
    const ORIGIN: &str = "https://verify.example";

    for path in ["/identity/.well-known/did.json", "/.well-known/did.json"] {
        let resp = client
            .get(format!("{base}{path}"))
            .header("origin", ORIGIN)
            .send()
            .await
            .unwrap_or_else(|e| panic!("GET {path} failed: {e}"));
        assert_eq!(resp.status(), 200, "{path} must serve the document");
        assert_eq!(
            resp.headers()
                .get("access-control-allow-origin")
                .map(|v| v.to_str().unwrap()),
            Some("*"),
            "{path} must answer any origin"
        );
    }

    let resp = client
        .get(format!("{base}/vault/api/v1/info"))
        .header("origin", ORIGIN)
        .send()
        .await
        .expect("GET /vault/api/v1/info failed");
    assert!(
        resp.headers().get("access-control-allow-origin").is_none(),
        "the vault API must not answer any origin when none is configured"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn integrator_health_is_mounted_at_integrator_prefix() {
    let (base, _c) = start_db_and_node().await;
    let resp = reqwest::get(format!("{base}/integrator/health"))
        .await
        .expect("GET /integrator/health failed");
    assert_eq!(resp.status(), 200);
}

#[tokio::test(flavor = "multi_thread")]
async fn unauthenticated_vault_request_returns_401() {
    let (base, _c) = start_db_and_node().await;
    let resp = reqwest::get(format!("{base}/vault/api/v1/dpps"))
        .await
        .expect("GET request failed");
    assert_eq!(resp.status(), 401);
}

/// Route-inventory snapshot (`00-INDEX.md`'s "no-regret first step" ahead of
/// an OpenAPI surface): a checked-in list of every (method, path) the
/// assembled node mounts, asserted to resolve — never `404` — through the
/// real router. Catches accidental route loss during future refactors. This
/// list is the reviewed artifact: update it deliberately when a route is
/// added, removed, or renamed; do not regenerate it mechanically.
#[tokio::test(flavor = "multi_thread")]
async fn route_inventory_matches_assembled_router() {
    let (base, _c) = start_db_and_node().await;
    let client = reqwest::Client::new();

    const FAKE_ID: &str = "00000000-0000-4000-8000-000000000000";

    // The two public (unauthenticated) lookup routes run real handler logic —
    // unlike every `/vault/api/v1/*` route below, which 401s on a fake id
    // before ever reaching the handler. A nonexistent id/gtin here would 404
    // for "not found", indistinguishable from "route missing"; publish a real
    // battery passport first so those two checks are unambiguous (the
    // by-gtin lookup only ever matches battery — its QR URL is the only one
    // that embeds the GTIN, see `PgPassportRepo::find_published_by_gtin`).
    // Battery is in-force, so publish also requires a default facility +
    // primary operator identifier (Annex III / Art. 13) — seed both first.
    let token = make_jwt("00000000-0000-0000-0000-000000000088");
    let facility_resp = client
        .post(format!("{base}/vault/api/v1/facilities"))
        .bearer_auth(&token)
        .json(&serde_json::json!({
            "name": "Default Plant", "identifierScheme": "gln",
            "identifierValue": "4012345000009", "country": "DE", "isDefault": true
        }))
        .send()
        .await
        .expect("facility seed request failed");
    assert!(
        facility_resp.status().is_success(),
        "facility seed failed: {}",
        facility_resp.status()
    );
    let operator_id_resp = client
        .post(format!("{base}/vault/api/v1/operator-identifiers"))
        .bearer_auth(&token)
        .json(&serde_json::json!({ "scheme": "lei", "value": "529900T8BM49AURSDO55", "isPrimary": true }))
        .send()
        .await
        .expect("operator-identifier seed request failed");
    assert!(
        operator_id_resp.status().is_success(),
        "operator-identifier seed failed: {}",
        operator_id_resp.status()
    );

    let created: serde_json::Value = client
        .post(format!("{base}/vault/api/v1/dpp"))
        .bearer_auth(&token)
        .json(&serde_json::json!({
            "productName": "Route Inventory Battery",
            "manufacturer": {"name": "SmokeTestCorp", "address": "Berlin, DE"},
            "materials": [],
            "productGroupData": {
                "productGroup": "battery",
                "productIdentifier": { "scheme": "gs1", "gtin": "09506000134352" },
                "batteryChemistry": "LFP",
                "batteryType": "portable",
                "nominalVoltageV": 48.0,
                "nominalCapacityAh": 100.0,
                "expectedLifetimeCycles": 3000,
                "co2ePerUnitKg": 45.2
            }
        }))
        .send()
        .await
        .expect("create request failed")
        .json()
        .await
        .expect("create response must be JSON");
    let real_id = created["id"]
        .as_str()
        .unwrap_or_else(|| panic!("id missing from create response: {created}"))
        .to_owned();
    let publish_resp = client
        .post(format!("{base}/vault/api/v1/dpp/{real_id}/publish"))
        .bearer_auth(&token)
        .json(&serde_json::json!({}))
        .send()
        .await
        .expect("publish request failed");
    let publish_status = publish_resp.status();
    let publish_body = publish_resp.text().await.unwrap_or_default();
    assert!(
        publish_status.is_success(),
        "publish failed setting up the route-inventory test fixture: {publish_status} {publish_body}"
    );
    const REAL_GTIN: &str = "09506000134352";

    let routes: Vec<(reqwest::Method, String)> = vec![
        (reqwest::Method::GET, "/health".into()),
        (reqwest::Method::GET, "/vault/health".into()),
        (reqwest::Method::GET, "/vault/ready".into()),
        (reqwest::Method::GET, "/vault/api/v1/info".into()),
        (reqwest::Method::GET, format!("/vault/public/dpp/{real_id}")),
        (
            reqwest::Method::GET,
            format!("/vault/public/dpp/by-gtin/{REAL_GTIN}"),
        ),
        (reqwest::Method::POST, "/vault/api/v1/dpp".into()),
        (reqwest::Method::GET, "/vault/api/v1/dpps".into()),
        (reqwest::Method::GET, format!("/vault/api/v1/dpp/{FAKE_ID}")),
        (reqwest::Method::PUT, format!("/vault/api/v1/dpp/{FAKE_ID}")),
        (
            reqwest::Method::POST,
            format!("/vault/api/v1/dpp/{FAKE_ID}/publish"),
        ),
        (
            reqwest::Method::POST,
            format!("/vault/api/v1/dpp/{FAKE_ID}/suspend"),
        ),
        (
            reqwest::Method::POST,
            format!("/vault/api/v1/dpp/{FAKE_ID}/retire"),
        ),
        (
            reqwest::Method::POST,
            format!("/vault/api/v1/dpp/{FAKE_ID}/eol"),
        ),
        (
            reqwest::Method::POST,
            format!("/vault/api/v1/dpp/{FAKE_ID}/transfer/initiate"),
        ),
        (
            reqwest::Method::POST,
            format!("/vault/api/v1/dpp/{FAKE_ID}/transfer/accept"),
        ),
        (
            reqwest::Method::GET,
            format!("/vault/api/v1/dpp/{FAKE_ID}/history"),
        ),
        (
            reqwest::Method::GET,
            format!("/vault/api/v1/dpp/{FAKE_ID}/verify-tree"),
        ),
        (reqwest::Method::GET, "/vault/api/v1/node/state".into()),
        (reqwest::Method::GET, "/vault/api/v1/node/health".into()),
        (reqwest::Method::GET, "/vault/api/v1/operator".into()),
        (reqwest::Method::PATCH, "/vault/api/v1/operator".into()),
        (reqwest::Method::GET, "/vault/api/v1/api-keys".into()),
        (reqwest::Method::POST, "/vault/api/v1/api-keys".into()),
        (
            reqwest::Method::POST,
            "/vault/api/v1/signing-key/rotate".into(),
        ),
        (
            reqwest::Method::DELETE,
            format!("/vault/api/v1/api-keys/{FAKE_ID}"),
        ),
        (reqwest::Method::GET, "/vault/api/v1/facilities".into()),
        (reqwest::Method::POST, "/vault/api/v1/facilities".into()),
        (
            reqwest::Method::DELETE,
            format!("/vault/api/v1/facilities/{FAKE_ID}"),
        ),
        (
            reqwest::Method::GET,
            format!("/vault/api/v1/facilities/{FAKE_ID}/audit"),
        ),
        (
            reqwest::Method::POST,
            format!("/vault/api/v1/facilities/{FAKE_ID}/default"),
        ),
        (
            reqwest::Method::GET,
            "/vault/api/v1/operator-identifiers".into(),
        ),
        (
            reqwest::Method::POST,
            "/vault/api/v1/operator-identifiers".into(),
        ),
        (
            reqwest::Method::DELETE,
            format!("/vault/api/v1/operator-identifiers/{FAKE_ID}"),
        ),
        (
            reqwest::Method::GET,
            format!("/vault/api/v1/operator-identifiers/{FAKE_ID}/audit"),
        ),
        (
            reqwest::Method::POST,
            format!("/vault/api/v1/operator-identifiers/{FAKE_ID}/primary"),
        ),
        (reqwest::Method::GET, "/identity/health".into()),
        (reqwest::Method::GET, "/identity/ready".into()),
        (
            reqwest::Method::GET,
            "/identity/.well-known/did.json".into(),
        ),
        (reqwest::Method::GET, "/.well-known/did.json".into()),
        (reqwest::Method::GET, "/integrator/health".into()),
        // `battery-ev` rather than `battery`: the bare product group is no
        // longer a template key — what a battery owes is decided per category,
        // so it 404s and names the three that replace it. This list is about
        // whether the route is mounted, and a key the handler refuses on
        // content grounds cannot answer that question. The generated keys are
        // also the better probe: they exercise the renderer through the
        // assembled node, which the embedded ones do not.
        (
            reqwest::Method::GET,
            "/integrator/api/v1/templates/battery-ev".into(),
        ),
        (
            reqwest::Method::POST,
            "/integrator/api/v1/import/battery".into(),
        ),
        (
            reqwest::Method::GET,
            format!("/integrator/api/v1/imports/{FAKE_ID}"),
        ),
    ];

    for (method, path) in &routes {
        let resp = client
            .request(method.clone(), format!("{base}{path}"))
            .send()
            .await
            .unwrap_or_else(|e| panic!("{method} {path} request failed: {e}"));
        assert_ne!(
            resp.status(),
            reqwest::StatusCode::NOT_FOUND,
            "{method} {path} returned 404 — route missing from the assembled router"
        );
    }
}

// ---------------------------------------------------------------------------
// Tier 2 — Full DPP lifecycle (requires Docker)
// ---------------------------------------------------------------------------

/// Create + publish a battery passport, optionally citing a parent, returning
/// its id. Battery is in-force, so the caller must have seeded a default
/// facility + primary operator identifier first.
async fn publish_battery(
    client: &reqwest::Client,
    base: &str,
    token: &str,
    gtin: &str,
    product_name: &str,
    parent: Option<&PassportRef>,
) -> String {
    let mut body = serde_json::json!({
        "productName": product_name,
        "manufacturer": {"name": "SmokeTestCorp", "address": "Berlin, DE"},
        "materials": [],
        "productGroupData": {
            "productGroup": "battery",
            "productIdentifier": { "scheme": "gs1", "gtin": gtin },
            "batteryChemistry": "LFP",
            "batteryType": "portable",
            "nominalVoltageV": 48.0,
            "nominalCapacityAh": 100.0,
            "expectedLifetimeCycles": 3000,
            "co2ePerUnitKg": 45.2
        }
    });
    if let Some(p) = parent {
        // `derivedFrom` replaced the single `parentPassportRef`, and `operation`
        // is required per edge: Art. 77(7) attaches different consequences to
        // each of the four, so an edge that does not name one records less than
        // the article asks for. There is deliberately no default to fall back on.
        body["derivedFrom"] = serde_json::json!([{
            "reference": { "uri": p.uri, "publicJwsHash": p.public_jws_hash },
            "operation": "repurposing"
        }]);
    }
    let created: serde_json::Value = client
        .post(format!("{base}/vault/api/v1/dpp"))
        .bearer_auth(token)
        .json(&body)
        .send()
        .await
        .expect("create request failed")
        .json()
        .await
        .expect("create response is JSON");
    let id = created["id"]
        .as_str()
        .unwrap_or_else(|| panic!("id missing from create response: {created}"))
        .to_owned();
    let publish_resp = client
        .post(format!("{base}/vault/api/v1/dpp/{id}/publish"))
        .bearer_auth(token)
        .json(&serde_json::json!({}))
        .send()
        .await
        .expect("publish request failed");
    let status = publish_resp.status();
    assert!(
        status.is_success(),
        "publish failed: {status} {}",
        publish_resp.text().await.unwrap_or_default()
    );
    id
}

/// Second-life successor: a published passport can cite a cross-operator parent
/// via `parentPassportRef`, the pin verifies against the parent's live public
/// JWS, and the parent ref survives redaction into the public view (so the
/// resolver can advertise the `predecessor` lineage link).
///
/// The SSRF guard forbids citing a private/`http` host, so the successor cites a
/// shape-valid `https://…` URL and `verify_ref` is driven with a fetch closure
/// that bridges that URL to this local node's public view (production wires the
/// SSRF-guarded `fetch_public_json` instead).
#[tokio::test(flavor = "multi_thread")]
async fn second_life_successor_verifies_against_pinned_parent() {
    let (base, _container) = start_db_and_node().await;
    let client = reqwest::Client::new();
    let token = make_jwt("00000000-0000-0000-0000-000000000077");

    // Battery is in-force: publish needs a default facility + primary operator id.
    let facility_resp = client
        .post(format!("{base}/vault/api/v1/facilities"))
        .bearer_auth(&token)
        .json(&serde_json::json!({
            "name": "Default Plant", "identifierScheme": "gln",
            "identifierValue": "4012345000009", "country": "DE", "isDefault": true
        }))
        .send()
        .await
        .expect("facility seed request failed");
    assert!(facility_resp.status().is_success(), "facility seed failed");
    let op_id_resp = client
        .post(format!("{base}/vault/api/v1/operator-identifiers"))
        .bearer_auth(&token)
        .json(&serde_json::json!({ "scheme": "lei", "value": "529900T8BM49AURSDO55", "isPrimary": true }))
        .send()
        .await
        .expect("operator-identifier seed request failed");
    assert!(op_id_resp.status().is_success(), "operator-id seed failed");

    // Publish the PARENT, then read the public JWS the successor will pin.
    let parent_id = publish_battery(&client, &base, &token, "09506000134352", "Parent", None).await;
    let parent_public: serde_json::Value = client
        .get(format!("{base}/vault/public/dpp/{parent_id}"))
        .send()
        .await
        .expect("parent public read failed")
        .json()
        .await
        .expect("parent public view is JSON");
    let parent_jws = parent_public["publicJwsSignature"]
        .as_str()
        .expect("a published passport carries a public JWS");
    let pin = hex::encode(Sha256::digest(parent_jws.as_bytes()));

    // Cite a shape-valid https URL (the SSRF guard forbids localhost); verify_ref
    // is bridged to the local node below.
    let cited_uri = format!("https://id.odal-node.io/dpp/{parent_id}");
    let parent_ref = PassportRef {
        uri: cited_uri.clone(),
        public_jws_hash: pin.clone(),
    };

    // Publish the SUCCESSOR citing the parent.
    let successor_id = publish_battery(
        &client,
        &base,
        &token,
        "09506000134369",
        "Successor",
        Some(&parent_ref),
    )
    .await;
    let successor_public: serde_json::Value = client
        .get(format!("{base}/vault/public/dpp/{successor_id}"))
        .send()
        .await
        .expect("successor public read failed")
        .json()
        .await
        .expect("successor public view is JSON");
    assert_eq!(
        successor_public["derivedFrom"][0]["reference"]["uri"].as_str(),
        Some(cited_uri.as_str()),
        "derivedFrom must survive into the public view"
    );
    assert_eq!(
        successor_public["derivedFrom"][0]["operation"].as_str(),
        Some("repurposing"),
        "the operation is the half that carries the legal consequence, so it has \
         to survive with the reference rather than beside it"
    );

    // A fetch closure bridging the cited https URL to the local node's parent JSON.
    let bridged = {
        let cited = cited_uri.clone();
        let parent_json = parent_public.clone();
        move |url: String| {
            std::future::ready(if url == cited {
                Ok(parent_json.clone())
            } else {
                Err(())
            })
        }
    };

    // Happy path: the pin matches the parent's live public JWS.
    assert_eq!(
        verify_ref(&parent_ref, &bridged).await,
        RefVerification::Verified
    );

    // Tamper: a wrong pin over the same fetched signature fails closed.
    let wrong = PassportRef {
        uri: cited_uri.clone(),
        public_jws_hash: "0".repeat(64),
    };
    assert_eq!(
        verify_ref(&wrong, &bridged).await,
        RefVerification::Unverifiable(RefUnverifiable::HashMismatch)
    );

    // Unreachable: an unmapped URL fails closed, never false-green.
    let gone = PassportRef {
        uri: "https://gone.example/dpp/x".into(),
        public_jws_hash: pin,
    };
    assert_eq!(
        verify_ref(&gone, &bridged).await,
        RefVerification::Unverifiable(RefUnverifiable::Unreachable)
    );
}

/// Local BOM cycles are refused at the API: if B lists A as a component, A
/// cannot then be updated to list B — that would close an A → B → A cycle.
/// Exercises the service's `guard_component_graph` over real drafts, and
/// confirms `componentRefs` round-trips through create + read.
#[tokio::test(flavor = "multi_thread")]
async fn local_component_cycle_is_rejected() {
    async fn create_draft(
        client: &reqwest::Client,
        base: &str,
        token: &str,
        name: &str,
        component_uris: &[String],
    ) -> String {
        let refs: Vec<serde_json::Value> = component_uris
            .iter()
            .map(|u| serde_json::json!({ "uri": u, "publicJwsHash": "a".repeat(64) }))
            .collect();
        let created: serde_json::Value = client
            .post(format!("{base}/vault/api/v1/dpp"))
            .bearer_auth(token)
            .json(&serde_json::json!({
                "productName": name,
                "manufacturer": {"name": "AssemblyCo", "address": "Berlin, DE"},
                "materials": [],
                "componentRefs": refs
            }))
            .send()
            .await
            .expect("create request failed")
            .json()
            .await
            .expect("create response is JSON");
        created["id"]
            .as_str()
            .unwrap_or_else(|| panic!("id missing: {created}"))
            .to_owned()
    }

    let (base, _container) = start_db_and_node().await;
    let client = reqwest::Client::new();
    let token = make_jwt("00000000-0000-0000-0000-000000000066");

    // A has no components; B lists A (B → A).
    let a_id = create_draft(&client, &base, &token, "Assembly A", &[]).await;
    let ref_to_a = format!("https://id.odal-node.io/dpp/{a_id}");
    let b_id = create_draft(
        &client,
        &base,
        &token,
        "Assembly B",
        std::slice::from_ref(&ref_to_a),
    )
    .await;

    // componentRefs round-trips through create + read.
    let b: serde_json::Value = client
        .get(format!("{base}/vault/api/v1/dpp/{b_id}"))
        .bearer_auth(&token)
        .send()
        .await
        .expect("read B failed")
        .json()
        .await
        .expect("B is JSON");
    // The create above sent the **bare** ref shape — `uri` and `publicJwsHash`
    // at the top level, no `reference` key — which is what a caller written
    // against the shape this replaced sends. It is accepted, and read back in
    // the current qualified shape. Both halves are worth pinning: the tolerance
    // is why a peer that has not upgraded is not refused, and the response shape
    // is what a client now has to parse.
    assert_eq!(
        b["componentRefs"][0]["reference"]["uri"].as_str(),
        Some(ref_to_a.as_str()),
        "componentRefs must round-trip through create + read"
    );
    assert!(
        b["componentRefs"][0]["uri"].is_null(),
        "the reference belongs under `reference`, not at the top level"
    );

    // A valid, acyclic componentRefs update succeeds.
    //
    // Without this the test proves only that *something* refuses the request
    // below. The cycle guard runs before the repository's protected-field check,
    // so a `componentRefs` key the repository refused outright would fail in
    // exactly the same way and the cycle assertion would still pass — which is
    // how the two lists came to disagree about this field unnoticed.
    //
    // A cross-operator URI resolves to no local passport, so it is a leaf here
    // and cannot close a cycle; its reachability is a verify-time question.
    let cross_operator = "https://id.other-op.example/dpp/019723f4-1a2b-7c3d-8e4f-5a6b7c8d9e0f";
    let resp = client
        .put(format!("{base}/vault/api/v1/dpp/{a_id}"))
        .bearer_auth(&token)
        .json(&serde_json::json!({
            "componentRefs": [{ "uri": cross_operator, "publicJwsHash": "a".repeat(64) }]
        }))
        .send()
        .await
        .expect("acyclic update request failed");
    let status = resp.status();
    let body = resp.text().await.unwrap_or_default();
    assert_eq!(
        status,
        reqwest::StatusCode::OK,
        "a componentRefs update that closes no local cycle must succeed: {body}"
    );

    // Updating A to list B closes the A → B → A cycle → refused with 422.
    let ref_to_b = format!("https://id.odal-node.io/dpp/{b_id}");
    let resp = client
        .put(format!("{base}/vault/api/v1/dpp/{a_id}"))
        .bearer_auth(&token)
        .json(&serde_json::json!({
            "componentRefs": [{ "uri": ref_to_b, "publicJwsHash": "a".repeat(64) }]
        }))
        .send()
        .await
        .expect("update A request failed");
    assert_eq!(
        resp.status(),
        reqwest::StatusCode::UNPROCESSABLE_ENTITY,
        "adding a component that cites back must be refused"
    );
    let body = resp.text().await.unwrap_or_default();
    assert!(
        body.contains("cycle"),
        "the rejection should name the cycle, got: {body}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn full_dpp_lifecycle_through_assembled_node() {
    let (base, _container) = start_db_and_node().await;

    let operator_id = "00000000-0000-0000-0000-000000000099";
    let token = make_jwt(operator_id);
    let client = reqwest::Client::new();

    let resp = client
        .post(format!("{base}/vault/api/v1/dpp"))
        .bearer_auth(&token)
        .json(&serde_json::json!({
            "productName": "Node Smoke Test Battery",
            "manufacturer": {"name": "SmokeTestCorp", "address": "Berlin, DE"},
            "materials": [],
        }))
        .send()
        .await
        .expect("create request failed");

    assert_eq!(resp.status(), 201);
    let created: serde_json::Value = resp.json().await.unwrap();
    let id = created["id"].as_str().expect("response must contain id");
    assert_eq!(created["status"], "draft");
    assert_eq!(created["retentionLocked"], false);

    let resp = client
        .post(format!("{base}/vault/api/v1/dpp/{id}/publish"))
        .bearer_auth(&token)
        .json(&serde_json::json!({}))
        .send()
        .await
        .expect("publish request failed");

    assert_eq!(resp.status(), 200);
    let published: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(published["status"], "active");
    assert_eq!(published["retentionLocked"], true);
    assert!(published["qrCodeUrl"].is_string());

    let resp = client
        .get(format!("{base}/vault/api/v1/dpp/{id}"))
        .bearer_auth(&token)
        .send()
        .await
        .expect("read request failed");

    assert_eq!(resp.status(), 200);
    let fetched: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(fetched["id"], id);
    assert_eq!(fetched["retentionLocked"], true);

    let resp = client
        .get(format!("{base}/vault/public/dpp/{id}"))
        .send()
        .await
        .expect("public resolver request failed");

    assert!(
        resp.status().is_success() || resp.status().is_redirection(),
        "public resolver must return 2xx or 3xx, got {}",
        resp.status()
    );
}

/// The README's quick start registers a facility and an operator identifier,
/// then creates and publishes `ops/demo/samples/battery-full.json`. This runs
/// those steps against the assembled node, so the documented example cannot
/// drift into a body the node refuses.
#[tokio::test(flavor = "multi_thread")]
async fn the_quick_start_battery_sample_creates_and_publishes() {
    let (base, _container) = start_db_and_node().await;
    let token = make_jwt("00000000-0000-0000-0000-000000000066");
    let client = reqwest::Client::new();

    // What `odal facility add` and `odal operator-id add` send, with the
    // README's values.
    let facility = client
        .post(format!("{base}/vault/api/v1/facilities"))
        .bearer_auth(&token)
        .json(&serde_json::json!({
            "name": "Berlin plant", "identifierScheme": "gln",
            "identifierValue": "4012345000009", "country": "DE", "isDefault": true
        }))
        .send()
        .await
        .expect("facility request failed");
    assert!(facility.status().is_success(), "facility add failed");
    let operator_id = client
        .post(format!("{base}/vault/api/v1/operator-identifiers"))
        .bearer_auth(&token)
        .json(&serde_json::json!({ "scheme": "lei", "value": "984500ODALEXAMPLE069", "isPrimary": true }))
        .send()
        .await
        .expect("operator-identifier request failed");
    assert!(operator_id.status().is_success(), "operator-id add failed");

    let sample: serde_json::Value =
        serde_json::from_str(include_str!("../../../ops/demo/samples/battery-full.json"))
            .expect("the sample is JSON");
    let resp = client
        .post(format!("{base}/vault/api/v1/dpp"))
        .bearer_auth(&token)
        .json(&sample)
        .send()
        .await
        .expect("create request failed");
    let status = resp.status();
    let created: serde_json::Value = resp.json().await.expect("create response is JSON");
    assert_eq!(status, 201, "create refused the sample: {created}");
    assert_eq!(created["status"], "draft");
    let schemas = dpp_domain::schemas::VersionedSchemaRegistry::new();
    let (latest, _) = schemas
        .latest("battery")
        .expect("battery schema is embedded");
    assert_eq!(
        created["schemaVersion"].as_str(),
        Some(latest.to_string().as_str()),
        "stamped with the newest battery schema"
    );
    let id = created["id"].as_str().expect("response must contain id");

    let resp = client
        .post(format!("{base}/vault/api/v1/dpp/{id}/publish"))
        .bearer_auth(&token)
        .json(&serde_json::json!({}))
        .send()
        .await
        .expect("publish request failed");
    let status = resp.status();
    let published: serde_json::Value = resp.json().await.expect("publish response is JSON");
    assert_eq!(status, 200, "publish refused the sample: {published}");
    assert_eq!(published["status"], "active");
    let carrier = published["qrCodeUrl"]
        .as_str()
        .expect("a published passport has a carrier");
    assert!(
        carrier.contains("/01/09506000134352/"),
        "a GTIN-identified battery gets a GS1 Digital Link carrier, got {carrier}"
    );
    eprintln!("quick start sample: schema {latest}, carrier {carrier}");
}

#[tokio::test(flavor = "multi_thread")]
async fn creating_a_passport_with_an_unknown_predecessor_is_a_validation_error() {
    let (base, _container) = start_db_and_node().await;
    let token = make_jwt("00000000-0000-0000-0000-000000000094");
    let client = reqwest::Client::new();
    let body = serde_json::json!({
        "productName": "Orphan successor",
        "manufacturer": { "name": "Test", "address": "Test address" },
        "supersedesId": uuid::Uuid::now_v7()
    });

    // The create and its dry run, which must refuse the same body the same way:
    // a preview that passed it would send the caller to a `422` it was promised
    // it would not meet.
    let mut refusals = Vec::new();
    for route in ["dpp", "dpp/validate"] {
        let response = client
            .post(format!("{base}/vault/api/v1/{route}"))
            .bearer_auth(&token)
            .json(&body)
            .send()
            .await
            .unwrap_or_else(|e| panic!("{route} request failed: {e}"));
        let status = response.status();
        let text = response.text().await.unwrap_or_default();
        assert_eq!(
            status,
            reqwest::StatusCode::UNPROCESSABLE_ENTITY,
            "an unknown predecessor is invalid input, not a database failure, on {route}: {text}"
        );
        // Everything but the per-request id, which differs by design.
        let mut problem: serde_json::Value =
            serde_json::from_str(&text).unwrap_or_else(|e| panic!("{route}: {e}: {text}"));
        problem
            .as_object_mut()
            .expect("a problem document is an object")
            .remove("requestId");
        refusals.push(problem);
    }
    assert_eq!(
        refusals[0], refusals[1],
        "the dry run returns the identical rejection"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn nul_bytes_in_database_lookup_filters_are_rejected_as_bad_requests() {
    let (base, _container) = start_db_and_node().await;
    let token = make_jwt("00000000-0000-0000-0000-000000000095");
    let client = reqwest::Client::new();

    let response = client
        .get(format!("{base}/vault/api/v1/dpps"))
        .bearer_auth(&token)
        .query(&[("q", "nul\0query")])
        .send()
        .await
        .expect("list request failed");
    let status = response.status();
    let body = response.text().await.unwrap_or_default();
    assert_eq!(
        status,
        reqwest::StatusCode::BAD_REQUEST,
        "the list filter must be rejected before reaching Postgres: {body}"
    );

    let response = client
        .get(format!("{base}/vault/api/v1/dpp/by-identity"))
        .bearer_auth(&token)
        .query(&[("productGroup", "battery"), ("identifier", "nul\0value")])
        .send()
        .await
        .expect("identity lookup request failed");
    let status = response.status();
    let body = response.text().await.unwrap_or_default();
    assert_eq!(
        status,
        reqwest::StatusCode::BAD_REQUEST,
        "the identity filter must be rejected before reaching Postgres: {body}"
    );

    let response = client
        .get(format!("{base}/vault/api/v1/dpp/by-identity"))
        .bearer_auth(&token)
        .query(&[
            ("productGroup", "battery\0group"),
            ("identifier", "09506000134352"),
        ])
        .send()
        .await
        .expect("identity product-group request failed");
    let status = response.status();
    let body = response.text().await.unwrap_or_default();
    assert_eq!(
        status,
        reqwest::StatusCode::BAD_REQUEST,
        "the product-group filter must be rejected before reaching Postgres: {body}"
    );

    let response = client
        .get(format!("{base}/vault/public/dpp/by-gtin/09506000134352"))
        .query(&[("batch", "nul\0batch")])
        .send()
        .await
        .expect("GTIN lookup request failed");
    let status = response.status();
    let body = response.text().await.unwrap_or_default();
    assert_eq!(
        status,
        reqwest::StatusCode::BAD_REQUEST,
        "the GTIN qualifier must be rejected before reaching Postgres: {body}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn duplicate_as_of_query_values_are_problem_documents() {
    let (base, _container) = start_db_and_node().await;
    let token = make_jwt("00000000-0000-0000-0000-000000000096");
    let response = reqwest::Client::new()
        .get(format!(
            "{base}/vault/api/v1/dpp/019723f4-1a2b-7c3d-8e4f-5a6b7c8d9e0f/versions?asOf=null&asOf=null"
        ))
        .bearer_auth(token)
        .send()
        .await
        .expect("versions request failed");

    assert_eq!(response.status(), reqwest::StatusCode::BAD_REQUEST);
    assert_eq!(
        response
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .map(|value| value.split(';').next().unwrap_or_default()),
        Some("application/problem+json")
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn oversized_transfer_did_returns_a_bounded_problem_document() {
    let (base, _container) = start_db_and_node().await;
    let token = make_jwt("00000000-0000-0000-0000-000000000098");
    let long_did = format!(
        "did:web:{}",
        "a".repeat(dpp_vault::domain::verify::MAX_DID_WEB_IDENTIFIER_LENGTH)
    );
    let response = reqwest::Client::new()
        .post(format!(
            "{base}/vault/api/v1/dpp/019723f4-1a2b-7c3d-8e4f-5a6b7c8d9e0f/transfer/initiate"
        ))
        .bearer_auth(token)
        .json(&serde_json::json!({
            "fromOperator": {
                "did": long_did,
                "name": "Sender",
                "role": "manufacturer",
                "country": "DE"
            },
            "toOperator": {
                "did": "did:web:acme.example.com",
                "name": "Receiver",
                "role": "manufacturer",
                "country": "DE"
            },
            "reason": "sale",
            "notes": ""
        }))
        .send()
        .await
        .expect("transfer request failed");

    assert_eq!(response.status(), reqwest::StatusCode::UNPROCESSABLE_ENTITY);
    let content_type = response
        .headers()
        .get(reqwest::header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .unwrap_or_default()
        .to_owned();
    let body = response.text().await.unwrap_or_default();
    assert!(
        content_type.starts_with("application/problem+json"),
        "got {content_type}"
    );
    assert!(!body.is_empty(), "the validation refusal must have a body");
    assert!(
        body.len() < 1024,
        "the error must not echo the oversized DID"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn unsupported_method_with_idempotency_key_returns_method_not_allowed() {
    let (base, _container) = start_db_and_node().await;
    let token = make_jwt("00000000-0000-0000-0000-000000000097");
    for method in [reqwest::Method::PUT, reqwest::Method::TRACE] {
        let response = reqwest::Client::new()
            .request(method.clone(), format!("{base}/vault/api/v1/credentials"))
            .bearer_auth(&token)
            .header("Idempotency-Key", "schemathesis-method-probe")
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .body("{}")
            .send()
            .await
            .expect("unsupported-method request failed");

        assert_eq!(
            response.status(),
            reqwest::StatusCode::METHOD_NOT_ALLOWED,
            "{method} must be rejected by the router"
        );
    }
}

/// A second key under a name already in use is the caller's to change: the
/// database's unique constraint on the name is a validation error, as a duplicate
/// facility is, and not an opaque `500`.
#[tokio::test(flavor = "multi_thread")]
async fn a_second_api_key_with_the_same_name_is_a_validation_error() {
    let (base, _container) = start_db_and_node().await;
    let token = make_jwt("00000000-0000-0000-0000-000000000099");
    let client = reqwest::Client::new();
    let create = |name: &'static str| {
        client
            .post(format!("{base}/vault/api/v1/api-keys"))
            .bearer_auth(&token)
            .json(&serde_json::json!({ "name": name, "scope": "read" }))
            .send()
    };

    let first = create("ci pipeline").await.expect("first create failed");
    assert_eq!(first.status(), reqwest::StatusCode::CREATED);

    let second = create("ci pipeline").await.expect("second create failed");
    let status = second.status();
    let body = second.text().await.unwrap_or_default();
    assert_eq!(
        status,
        reqwest::StatusCode::UNPROCESSABLE_ENTITY,
        "a name already in use is a validation error, not a database failure: {body}"
    );
    assert!(
        body.contains("already exists"),
        "the refusal says what is wrong: {body}"
    );

    // Another name is unaffected.
    let other = create("another pipeline")
        .await
        .expect("third create failed");
    assert_eq!(other.status(), reqwest::StatusCode::CREATED);
}

/// The operator config refuses what its published schema forbids, and what
/// PostgreSQL would refuse as an opaque `500`: a country that does not fit its
/// column, a retention the column cannot hold, a NUL byte, and an email, a URL or
/// a country that is not one — which were stored and then served back against
/// the response schema.
#[tokio::test(flavor = "multi_thread")]
async fn the_operator_config_refuses_values_it_would_500_on_or_serve_malformed() {
    let (base, _container) = start_db_and_node().await;
    let token = make_jwt("00000000-0000-0000-0000-000000000101");
    let client = reqwest::Client::new();
    let patch = |body: serde_json::Value| {
        client
            .patch(format!("{base}/vault/api/v1/operator"))
            .bearer_auth(&token)
            .json(&body)
            .send()
    };

    for body in [
        serde_json::json!({ "country": "DEU" }),
        serde_json::json!({ "country": "d!" }),
        serde_json::json!({ "retentionPolicyDays": 5_502_218_502_133_i64 }),
        serde_json::json!({ "legalName": "Acme\0 GmbH" }),
        serde_json::json!({ "featureFlags": { "beta": ["nul\0"] } }),
        serde_json::json!({ "contactEmail": "not-an-email" }),
        serde_json::json!({ "didWebUrl": "%%%" }),
        serde_json::json!({ "brandLogoUrl": "no scheme" }),
        serde_json::json!({ "brandLogoUrl": "https://}8.example" }),
        serde_json::json!({ "didWebUrl": "hTTp://q)%0fYZ[" }),
        serde_json::json!({ "dataResidency": "" }),
        serde_json::json!({ "dataResidency": "MARS" }),
    ] {
        let response = patch(body.clone()).await.expect("patch request failed");
        let status = response.status();
        let text = response.text().await.unwrap_or_default();
        assert_eq!(
            status,
            reqwest::StatusCode::BAD_REQUEST,
            "{body} must be refused as a bad request: {text}"
        );
    }

    // None of those was applied, and a valid patch still is.
    let response = patch(serde_json::json!({
        "country": "DE",
        "contactEmail": "ops@acme.example",
        "didWebUrl": "https://acme.example",
        "legalName": "Acme GmbH"
    }))
    .await
    .expect("valid patch failed");
    assert_eq!(response.status(), reqwest::StatusCode::OK);
    let config: serde_json::Value = response.json().await.expect("config is JSON");
    assert_eq!(config["country"], "DE");
    assert_eq!(config["contactEmail"], "ops@acme.example");
    assert_eq!(config["legalName"], "Acme GmbH");
}

/// The answers the API description lists for every route that reads a JSON body,
/// from the extractor and before the handler: `415` for another media type, `422`
/// for JSON of the wrong shape, and `400` for JSON that does not parse. The
/// registry handle, the operator patch and API-key creation stand for the
/// operations that lacked the `415`, and the operator patch for the ones that
/// lacked the `422`. The dossier upload reads its body as bytes, whatever the
/// media type, so it lists no `415`.
#[tokio::test(flavor = "multi_thread")]
async fn a_json_route_answers_415_for_another_media_type_and_422_for_a_bad_body() {
    let (base, _container) = start_db_and_node().await;
    let token = make_jwt("00000000-0000-0000-0000-000000000102");
    let client = reqwest::Client::new();
    let passport = "019723f4-1a2b-7c3d-8e4f-5a6b7c8d9e0f";
    let routes = [
        (
            reqwest::Method::POST,
            format!("{base}/vault/api/v1/dpp/{passport}/registry/handle"),
        ),
        (
            reqwest::Method::PATCH,
            format!("{base}/vault/api/v1/operator"),
        ),
        (
            reqwest::Method::POST,
            format!("{base}/vault/api/v1/api-keys"),
        ),
    ];

    for (method, url) in &routes {
        let response = client
            .request(method.clone(), url)
            .bearer_auth(&token)
            .header(reqwest::header::CONTENT_TYPE, "text/plain")
            .body("{}")
            .send()
            .await
            .expect("request failed");
        assert_eq!(
            response.status(),
            reqwest::StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "{method} {url} with another media type"
        );
    }

    let response = client
        .patch(format!("{base}/vault/api/v1/operator"))
        .bearer_auth(&token)
        .json(&serde_json::json!({ "retentionPolicyDays": "ten years" }))
        .send()
        .await
        .expect("patch request failed");
    assert_eq!(
        response.status(),
        reqwest::StatusCode::UNPROCESSABLE_ENTITY,
        "JSON of the wrong shape"
    );

    let response = client
        .patch(format!("{base}/vault/api/v1/operator"))
        .bearer_auth(&token)
        .header(reqwest::header::CONTENT_TYPE, "application/json")
        .body("{")
        .send()
        .await
        .expect("patch request failed");
    assert_eq!(
        response.status(),
        reqwest::StatusCode::BAD_REQUEST,
        "JSON that does not parse"
    );

    let response = client
        .post(format!("{base}/vault/api/v1/evidence/verify"))
        .bearer_auth(&token)
        .header(reqwest::header::CONTENT_TYPE, "text/plain")
        .body("not a dossier")
        .send()
        .await
        .expect("verify request failed");
    assert_eq!(
        response.status(),
        reqwest::StatusCode::UNPROCESSABLE_ENTITY,
        "the dossier upload reads bytes whatever the media type"
    );
}

/// Registers the facility and primary operator identifier a battery publish
/// needs: a battery is in force, so publish refuses without them.
async fn seed_battery_registry_identity(client: &reqwest::Client, base: &str, token: &str) {
    let facility = client
        .post(format!("{base}/vault/api/v1/facilities"))
        .bearer_auth(token)
        .json(&serde_json::json!({
            "name": "Berlin plant", "identifierScheme": "gln",
            "identifierValue": "4012345000009", "country": "DE", "isDefault": true
        }))
        .send()
        .await
        .expect("facility request failed");
    assert!(facility.status().is_success(), "facility add failed");
    let operator_id = client
        .post(format!("{base}/vault/api/v1/operator-identifiers"))
        .bearer_auth(token)
        .json(&serde_json::json!({ "scheme": "lei", "value": "984500ODALEXAMPLE069", "isPrimary": true }))
        .send()
        .await
        .expect("operator-identifier request failed");
    assert!(operator_id.status().is_success(), "operator-id add failed");
}

/// Imports `csv` under `key` through the integrator, as an operator's upload
/// does, and returns the response body.
async fn import_battery_csv(
    client: &reqwest::Client,
    base: &str,
    token: &str,
    key: &str,
    csv: String,
) -> serde_json::Value {
    let form = reqwest::multipart::Form::new().part(
        "file",
        reqwest::multipart::Part::text(csv).file_name("battery.csv"),
    );
    let resp = client
        .post(format!("{base}/integrator/api/v1/import/{key}"))
        .bearer_auth(token)
        .multipart(form)
        .send()
        .await
        .expect("import request failed");
    let status = resp.status();
    let body: serde_json::Value = resp.json().await.expect("import response is JSON");
    assert_eq!(status, 200, "import refused: {body}");
    body
}

/// Splits one CSV line into its raw cells, keeping any quotes in place, so the
/// line can be rebuilt from the cells unchanged. A comma inside quotes does not
/// end a cell: the example's `manufacturingPlace` is `"Erfurt, DE"`.
fn split_csv_line(line: &str) -> Vec<&str> {
    let mut cells = Vec::new();
    let mut start = 0;
    let mut quoted = false;
    for (i, c) in line.char_indices() {
        match c {
            '"' => quoted = !quoted,
            ',' if !quoted => {
                cells.push(&line[start..i]);
                start = i + 1;
            }
            _ => {}
        }
    }
    cells.push(&line[start..]);
    cells
}

/// The battery template's example with one cell of its example row emptied.
///
/// The width check holds the split to the header's own count, so a row that
/// splits differently fails here rather than blanking the wrong cell.
fn template_with_blank_cell(csv: &str, column: &str) -> String {
    let mut lines = csv.lines();
    let header = lines.next().expect("template has a header");
    let example = lines.next().expect("template has an example row");
    let names = split_csv_line(header);
    let mut cells = split_csv_line(example);
    assert_eq!(
        names.len(),
        cells.len(),
        "the example row and header disagree on width"
    );
    let index = names
        .iter()
        .position(|n| n.starts_with(column))
        .unwrap_or_else(|| panic!("the template has no {column} column"));
    assert!(!cells[index].is_empty(), "{column} is blank in the example");
    cells[index] = "";
    format!("{header}\n{}\n", cells.join(","))
}

/// A battery placed from 18 August 2027 goes through the whole due diligence
/// path an operator takes: the served template, the importer, the vault's create,
/// and core's publish gate. The template's example is that battery, so it
/// publishes with its placing date and its declaration.
#[tokio::test(flavor = "multi_thread")]
async fn a_battery_placed_from_the_due_diligence_date_imports_and_publishes_with_its_declaration() {
    let (base, _container) = start_db_and_node().await;
    let token = make_jwt("00000000-0000-0000-0000-000000000093");
    let client = reqwest::Client::new();
    seed_battery_registry_identity(&client, &base, &token).await;

    let template = client
        .get(format!("{base}/integrator/api/v1/templates/battery-ev"))
        .send()
        .await
        .expect("template request failed")
        .text()
        .await
        .expect("template is text");
    let imported = import_battery_csv(&client, &base, &token, "battery-ev", template).await;
    assert_eq!(imported["errorCount"], 0, "{imported}");
    let id = imported["created"][0]["passportId"]
        .as_str()
        .expect("the row was created")
        .to_owned();

    let published = client
        .post(format!("{base}/vault/api/v1/dpp/{id}/publish"))
        .bearer_auth(&token)
        .json(&serde_json::json!({}))
        .send()
        .await
        .expect("publish request failed");
    let status = published.status();
    let body: serde_json::Value = published.json().await.expect("publish response is JSON");
    assert_eq!(status, 200, "publish refused the imported battery: {body}");
    assert_eq!(body["status"], "active");

    let stored: serde_json::Value = client
        .get(format!("{base}/vault/api/v1/dpp/{id}"))
        .bearer_auth(&token)
        .send()
        .await
        .expect("read request failed")
        .json()
        .await
        .expect("read response is JSON");
    assert_eq!(stored["placedOnMarketDate"], "2027-09-01", "{stored}");
    assert_eq!(
        stored["productGroupData"]["dueDiligenceOperatorScope"], "subject",
        "{stored}"
    );
    assert!(
        stored["productGroupData"]["dueDiligenceUrl"].is_string(),
        "{stored}"
    );
}

/// The same battery, with the operator's Art. 47 declaration left out. Import
/// accepts it, because the importer does not decide what a battery owes. Publish
/// refuses it with core's refusal, which names the declaration.
#[tokio::test(flavor = "multi_thread")]
async fn a_battery_placed_from_the_due_diligence_date_without_its_declaration_is_refused_at_publish()
 {
    let (base, _container) = start_db_and_node().await;
    let token = make_jwt("00000000-0000-0000-0000-000000000094");
    let client = reqwest::Client::new();
    seed_battery_registry_identity(&client, &base, &token).await;

    let template = client
        .get(format!("{base}/integrator/api/v1/templates/battery-ev"))
        .send()
        .await
        .expect("template request failed")
        .text()
        .await
        .expect("template is text");
    let undeclared = template_with_blank_cell(&template, "dueDiligenceOperatorScope");
    let imported = import_battery_csv(&client, &base, &token, "battery-ev", undeclared).await;
    assert_eq!(imported["errorCount"], 0, "{imported}");
    let id = imported["created"][0]["passportId"]
        .as_str()
        .expect("the row was created")
        .to_owned();

    let published = client
        .post(format!("{base}/vault/api/v1/dpp/{id}/publish"))
        .bearer_auth(&token)
        .json(&serde_json::json!({}))
        .send()
        .await
        .expect("publish request failed");
    let status = published.status();
    let body = published.text().await.unwrap_or_default();
    assert_eq!(status, 422, "{body}");
    assert!(body.contains("dueDiligenceOperatorScope"), "{body}");
}

/// A second-life battery owes no placing date, so a row that states none goes
/// through the importer and core's publish gate.
#[tokio::test(flavor = "multi_thread")]
async fn a_second_life_battery_without_a_placing_date_imports_and_publishes() {
    let (base, _container) = start_db_and_node().await;
    let token = make_jwt("00000000-0000-0000-0000-000000000095");
    let client = reqwest::Client::new();
    seed_battery_registry_identity(&client, &base, &token).await;

    let template = client
        .get(format!("{base}/integrator/api/v1/templates/battery-ev"))
        .send()
        .await
        .expect("template request failed")
        .text()
        .await
        .expect("template is text");
    let dateless = template_with_blank_cell(&template, "placedOnMarketDate");
    assert!(dateless.contains(",original,"), "{dateless}");
    let second_life = dateless.replacen(",original,", ",re-used,", 1);
    let imported = import_battery_csv(&client, &base, &token, "battery-ev", second_life).await;
    assert_eq!(imported["errorCount"], 0, "{imported}");
    let id = imported["created"][0]["passportId"]
        .as_str()
        .expect("the row was created")
        .to_owned();

    let published = client
        .post(format!("{base}/vault/api/v1/dpp/{id}/publish"))
        .bearer_auth(&token)
        .json(&serde_json::json!({}))
        .send()
        .await
        .expect("publish request failed");
    let status = published.status();
    let body: serde_json::Value = published.json().await.expect("publish response is JSON");
    assert_eq!(status, 200, "publish refused the imported battery: {body}");
    assert_eq!(body["status"], "active");
    assert!(body["placedOnMarketDate"].is_null(), "{body}");
    assert_eq!(
        body["productGroupData"]["batteryStatus"], "re-used",
        "{body}"
    );
}

// End-of-life deactivates the passport (retained, not deleted) and records
// the typed EOL reason in the hash-chained audit trail.
#[tokio::test(flavor = "multi_thread")]
async fn eol_declaration_deactivates_and_records_reason() {
    let (base, _container) = start_db_and_node().await;
    let token = make_jwt("00000000-0000-0000-0000-000000000077");
    let client = reqwest::Client::new();

    let created: serde_json::Value = client
        .post(format!("{base}/vault/api/v1/dpp"))
        .bearer_auth(&token)
        .json(&serde_json::json!({
            "productName": "EOL Test Battery",
            "manufacturer": {"name": "SmokeTestCorp", "address": "Berlin, DE"},
            "materials": [],
        }))
        .send()
        .await
        .expect("create request failed")
        .json()
        .await
        .unwrap();
    let id = created["id"].as_str().expect("id").to_owned();

    let resp = client
        .post(format!("{base}/vault/api/v1/dpp/{id}/publish"))
        .bearer_auth(&token)
        .json(&serde_json::json!({}))
        .send()
        .await
        .expect("publish request failed");
    assert_eq!(resp.status(), 200);

    // Declare EOL: recycled, with a recovered-material summary (Annex XIII).
    let resp = client
        .post(format!("{base}/vault/api/v1/dpp/{id}/eol"))
        .bearer_auth(&token)
        .json(&serde_json::json!({
            "reason": {"kind": "recycled"},
            "materialRecovery": {"lithiumKg": 0.4}
        }))
        .send()
        .await
        .expect("eol request failed");
    assert_eq!(resp.status(), 200);
    let deactivated: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(deactivated["status"], "deactivated");

    // The record is retained (readable), just terminal.
    let fetched: serde_json::Value = client
        .get(format!("{base}/vault/api/v1/dpp/{id}"))
        .bearer_auth(&token)
        .send()
        .await
        .expect("read request failed")
        .json()
        .await
        .unwrap();
    assert_eq!(fetched["status"], "deactivated");

    // The typed EOL reason is in the (hash-chained) audit trail.
    let history: serde_json::Value = client
        .get(format!("{base}/vault/api/v1/dpp/{id}/history"))
        .bearer_auth(&token)
        .send()
        .await
        .expect("history request failed")
        .json()
        .await
        .unwrap();
    let eol_entry = history
        .as_array()
        .expect("history is an array")
        .iter()
        .find(|e| e["action"] == "deactivated")
        .expect("history must record a deactivated entry");
    assert_eq!(eol_entry["newStatus"], "deactivated");
    assert_eq!(eol_entry["metadata"]["reason"]["kind"], "recycled");
    assert_eq!(eol_entry["metadata"]["materialRecovery"]["lithiumKg"], 0.4);
}

// `materialRecovery` is free JSON and becomes audit metadata, hashed into the
// chain. A number dpp-core cannot hash used to panic inside the audit write, so
// the caller got a `500` and the declaration rolled back. It is refused at the
// input now: `422` naming the field, the passport untouched, nothing audited.
#[tokio::test(flavor = "multi_thread")]
async fn an_unhashable_material_recovery_is_refused_before_anything_is_written() {
    let (base, _container) = start_db_and_node().await;
    let token = make_jwt("00000000-0000-0000-0000-000000000078");
    let client = reqwest::Client::new();

    let created: serde_json::Value = client
        .post(format!("{base}/vault/api/v1/dpp"))
        .bearer_auth(&token)
        .json(&serde_json::json!({
            "productName": "Unhashable Recovery Battery",
            "manufacturer": {"name": "SmokeTestCorp", "address": "Berlin, DE"},
            "materials": [],
        }))
        .send()
        .await
        .expect("create request failed")
        .json()
        .await
        .unwrap();
    let id = created["id"].as_str().expect("id").to_owned();
    let resp = client
        .post(format!("{base}/vault/api/v1/dpp/{id}/publish"))
        .bearer_auth(&token)
        .json(&serde_json::json!({}))
        .send()
        .await
        .expect("publish request failed");
    assert_eq!(resp.status(), 200);

    let history = || async {
        let history: serde_json::Value = client
            .get(format!("{base}/vault/api/v1/dpp/{id}/history"))
            .bearer_auth(&token)
            .send()
            .await
            .expect("history request failed")
            .json()
            .await
            .unwrap();
        history.as_array().expect("history is an array").clone()
    };
    let audited_before = history().await.len();

    let resp = client
        .post(format!("{base}/vault/api/v1/dpp/{id}/eol"))
        .bearer_auth(&token)
        .json(&serde_json::json!({
            "reason": {"kind": "recycled"},
            "materialRecovery": {"recovered": 9_007_199_254_740_993_u64}
        }))
        .send()
        .await
        .expect("eol request failed");
    assert_eq!(resp.status(), 422);
    let problem: serde_json::Value = resp.json().await.unwrap();
    assert!(
        problem["errors"]
            .as_array()
            .is_some_and(|errors| errors.iter().any(|e| e["field"] == "/materialRecovery")),
        "{problem}"
    );

    // The passport is as it was, and the refused declaration left no audit entry.
    let fetched: serde_json::Value = client
        .get(format!("{base}/vault/api/v1/dpp/{id}"))
        .bearer_auth(&token)
        .send()
        .await
        .expect("read request failed")
        .json()
        .await
        .unwrap();
    assert_eq!(fetched["status"], "active");
    let audited_after = history().await;
    assert_eq!(audited_after.len(), audited_before);
    assert!(
        audited_after.iter().all(|e| e["action"] != "deactivated"),
        "a refused declaration was audited"
    );
}

// A destruction states whether the product was unsold, cites a derogation as a
// point of the delegated act by its name, and must cite one only where the
// ESPR Art. 25(1) ban reaches the product. Each refusal comes before anything is
// written: `Deactivated` is terminal, so a passport declared destroyed on a
// basis nobody checked cannot be revived.
//
// The product carries an apparel code (CN 6203 42 31), which Annex VII lists, and
// the node's operator states no enterprise size, so it counts as not exempt.
#[tokio::test(flavor = "multi_thread")]
async fn a_destruction_cites_a_point_where_the_ban_reaches_it() {
    let (base, _container) = start_db_and_node().await;
    let token = make_jwt("00000000-0000-0000-0000-000000000055");
    let client = reqwest::Client::new();

    let publish_one = |name: &'static str| {
        let client = client.clone();
        let base = base.clone();
        let token = token.clone();
        async move {
            let created: serde_json::Value = client
                .post(format!("{base}/vault/api/v1/dpp"))
                .bearer_auth(&token)
                .json(&serde_json::json!({
                    "productName": name,
                    "manufacturer": {"name": "SmokeTestCorp", "address": "Berlin, DE"},
                    "materials": [],
                    "commodityCode": "62034231",
                }))
                .send()
                .await
                .expect("create request failed")
                .json()
                .await
                .unwrap();
            let id = created["id"].as_str().expect("id").to_owned();
            let resp = client
                .post(format!("{base}/vault/api/v1/dpp/{id}/publish"))
                .bearer_auth(&token)
                .json(&serde_json::json!({}))
                .send()
                .await
                .expect("publish request failed");
            assert_eq!(resp.status(), 200);
            id
        }
    };
    let declare = |id: String, body: serde_json::Value| {
        let client = client.clone();
        let base = base.clone();
        let token = token.clone();
        async move {
            client
                .post(format!("{base}/vault/api/v1/dpp/{id}/eol"))
                .bearer_auth(&token)
                .json(&body)
                .send()
                .await
                .expect("eol request failed")
        }
    };
    let refused_on = |problem: &serde_json::Value, field: &str| {
        problem["errors"]
            .as_array()
            .is_some_and(|errors| errors.iter().any(|e| e["field"] == field))
    };

    let id = publish_one("Destroyed Trousers").await;

    // Not saying whether the product was sold.
    let refused = declare(
        id.clone(),
        serde_json::json!({ "reason": {"kind": "destroyed", "derogation": "dangerousProduct"} }),
    )
    .await;
    assert_eq!(
        refused.status(),
        422,
        "a destruction must say whether it was unsold"
    );
    let problem: serde_json::Value = refused.json().await.unwrap();
    assert!(refused_on(&problem, "/unsold"), "{problem}");

    // The free-text form an earlier release took.
    let refused = declare(
        id.clone(),
        serde_json::json!({
            "reason": {"kind": "destroyed", "derogation": {"category": "dangerousProduct"}},
            "unsold": true,
        }),
    )
    .await;
    assert_eq!(
        refused.status(),
        422,
        "a free-text derogation must be refused"
    );
    let problem: serde_json::Value = refused.json().await.unwrap();
    assert!(refused_on(&problem, "/reason/derogation"), "{problem}");
    assert!(
        problem.to_string().contains("damagedOrContaminated"),
        "the refusal should say what is accepted: {problem}"
    );

    // Unsold, in Annex VII, an operator that is not exempt, and no point cited.
    let refused = declare(
        id.clone(),
        serde_json::json!({ "reason": {"kind": "destroyed"}, "unsold": true }),
    )
    .await;
    assert_eq!(refused.status(), 422, "the ban reaches this destruction");
    let problem: serde_json::Value = refused.json().await.unwrap();
    assert!(refused_on(&problem, "/reason/derogation"), "{problem}");
    assert!(problem.to_string().contains("Art. 25(1)"), "{problem}");

    // Nothing was written: the passport is as it was, and can still be declared.
    let fetched: serde_json::Value = client
        .get(format!("{base}/vault/api/v1/dpp/{id}"))
        .bearer_auth(&token)
        .send()
        .await
        .expect("read request failed")
        .json()
        .await
        .unwrap();
    assert_eq!(
        fetched["status"], "active",
        "a refused declaration changed it"
    );

    let accepted = declare(
        id.clone(),
        serde_json::json!({
            "reason": {"kind": "destroyed", "derogation": "dangerousProduct"},
            "unsold": true,
        }),
    )
    .await;
    assert_eq!(
        accepted.status(),
        200,
        "a point of the act must be accepted"
    );
    let deactivated: serde_json::Value = accepted.json().await.unwrap();
    assert_eq!(deactivated["status"], "deactivated");

    // A product that was sold is outside the ban, so it needs no derogation.
    let sold = publish_one("Destroyed After Use").await;
    let accepted = declare(
        sold,
        serde_json::json!({ "reason": {"kind": "destroyed"}, "unsold": false }),
    )
    .await;
    assert_eq!(
        accepted.status(),
        200,
        "a destruction the ban does not reach needs no derogation"
    );
}

// Full lifecycle close — publish → transfer initiate (outgoing signs) →
// accept (incoming countersigns, verified) → EOL. The dual-signed handover is
// persisted on the passport's transfer chain.
#[tokio::test(flavor = "multi_thread")]
async fn transfer_of_responsibility_dual_signed_then_eol() {
    let (base, _container) = start_db_and_node().await;
    let token = make_jwt("00000000-0000-0000-0000-000000000066");
    let client = reqwest::Client::new();

    let created: serde_json::Value = client
        .post(format!("{base}/vault/api/v1/dpp"))
        .bearer_auth(&token)
        .json(&serde_json::json!({
            "productName": "Transfer Test Battery",
            "manufacturer": {"name": "SmokeTestCorp", "address": "Berlin, DE"},
            "materials": [],
        }))
        .send()
        .await
        .expect("create request failed")
        .json()
        .await
        .unwrap();
    let id = created["id"].as_str().expect("id").to_owned();

    assert_eq!(
        client
            .post(format!("{base}/vault/api/v1/dpp/{id}/publish"))
            .bearer_auth(&token)
            .json(&serde_json::json!({}))
            .send()
            .await
            .expect("publish request failed")
            .status(),
        200
    );

    // An operator country that is not an assigned alpha-2 code is refused at the
    // edge, before anything reaches the signed transfer chain. The field has
    // been documented as ISO 3166-1 alpha-2 throughout and was bounded only by
    // length, so `de` and `XX` satisfied the published contract; both are
    // stored verbatim into a payload this node signs, which is why the check
    // belongs here and not at read time.
    for bad in ["de", "XX"] {
        let resp = client
            .post(format!("{base}/vault/api/v1/dpp/{id}/transfer/initiate"))
            .bearer_auth(&token)
            .json(&serde_json::json!({
                "fromOperator": {"did":"did:web:acme.example","name":"Acme GmbH","role":"manufacturer","euOperatorId":null,"country":bad},
                "toOperator": {"did":"did:web:recycler.example","name":"ReCo","role":"recycler","euOperatorId":null,"country":"DE"},
                "reason": "preparationForReuse"
            }))
            .send()
            .await
            .expect("initiate request failed");
        assert_eq!(
            resp.status(),
            422,
            "country {bad:?} must be refused before it reaches the chain"
        );
    }

    // Outgoing operator initiates and signs the handover.
    let init_resp = client
        .post(format!("{base}/vault/api/v1/dpp/{id}/transfer/initiate"))
        .bearer_auth(&token)
        .json(&serde_json::json!({
            "fromOperator": {"did":"did:web:acme.example","name":"Acme GmbH","role":"manufacturer","euOperatorId":null,"country":"DE"},
            "toOperator": {"did":"did:web:recycler.example","name":"ReCo","role":"recycler","euOperatorId":null,"country":"DE"},
            "reason": "preparationForReuse"
        }))
        .send()
        .await
        .expect("initiate request failed");
    let init_status = init_resp.status();
    let init: serde_json::Value = init_resp.json().await.unwrap();
    assert_eq!(init_status, 200, "initiate failed: {init}");
    assert!(
        init["fromSignature"].is_string(),
        "outgoing operator signed"
    );
    assert!(
        init["nodeAcceptanceAttestation"].is_null(),
        "not yet accepted"
    );

    // Incoming operator accepts — the node verifies the outgoing signature and
    // countersigns, completing the handover.
    let accepted: serde_json::Value = client
        .post(format!("{base}/vault/api/v1/dpp/{id}/transfer/accept"))
        .bearer_auth(&token)
        .send()
        .await
        .expect("accept request failed")
        .json()
        .await
        .unwrap();
    assert!(
        accepted["nodeAcceptanceAttestation"].is_string(),
        "incoming countersigned"
    );
    assert!(accepted["completedAt"].is_string(), "transfer completed");
    assert_eq!(accepted["toOperator"]["did"], "did:web:recycler.example");

    // Close the loop: the recycler declares end-of-life.
    let eol: serde_json::Value = client
        .post(format!("{base}/vault/api/v1/dpp/{id}/eol"))
        .bearer_auth(&token)
        .json(&serde_json::json!({"reason": {"kind": "recycled"}}))
        .send()
        .await
        .expect("eol request failed")
        .json()
        .await
        .unwrap();
    assert_eq!(eol["status"], "deactivated");
}

// A pending handover blocks every later transfer until it is ended — and
// before `reject`/`cancel` were routed, nothing could end one.
//
// `TransferChain::initiate_transfer` refuses a new handover while any record is
// `Initiated` or `Accepted`. `Accepted` is transient (accept completes in the
// same call), but `Initiated` is not: a counterparty that never acts leaves the
// record pending forever. `TransferRecord` has always carried `reject` and
// `cancel`; with no route reaching them, that passport could never be
// transferred again by any means the API offered.
//
// This walks the whole shape: block, clear by rejecting, block again, clear by
// cancelling.
#[tokio::test(flavor = "multi_thread")]
async fn a_pending_transfer_blocks_until_rejected_or_cancelled() {
    let (base, _container) = start_db_and_node().await;
    let token = make_jwt("00000000-0000-0000-0000-000000000067");
    let client = reqwest::Client::new();

    let created: serde_json::Value = client
        .post(format!("{base}/vault/api/v1/dpp"))
        .bearer_auth(&token)
        .json(&serde_json::json!({
            "productName": "Stuck Transfer Battery",
            "manufacturer": {"name": "SmokeTestCorp", "address": "Berlin, DE"},
            "materials": [],
        }))
        .send()
        .await
        .expect("create request failed")
        .json()
        .await
        .unwrap();
    let id = created["id"].as_str().expect("id").to_owned();

    assert_eq!(
        client
            .post(format!("{base}/vault/api/v1/dpp/{id}/publish"))
            .bearer_auth(&token)
            .json(&serde_json::json!({}))
            .send()
            .await
            .expect("publish request failed")
            .status(),
        200
    );

    let initiate = |to_did: &'static str, to_name: &'static str| {
        let client = client.clone();
        let base = base.clone();
        let id = id.clone();
        let token = token.clone();
        async move {
            client
                .post(format!("{base}/vault/api/v1/dpp/{id}/transfer/initiate"))
                .bearer_auth(&token)
                .json(&serde_json::json!({
                    "fromOperator": {"did":"did:web:acme.example","name":"Acme GmbH","role":"manufacturer","euOperatorId":null,"country":"DE"},
                    "toOperator": {"did":to_did,"name":to_name,"role":"recycler","euOperatorId":null,"country":"DE"},
                    "reason": "preparationForReuse"
                }))
                .send()
                .await
                .expect("initiate request failed")
        }
    };

    // A first handover goes pending, awaiting a counterparty that never acts.
    assert_eq!(initiate("did:web:reco.example", "ReCo").await.status(), 200);

    // The chain now refuses a second one. This is the trap: correct behaviour
    // on its own, fatal when nothing can clear the first.
    let blocked = initiate("did:web:other.example", "Other").await;
    assert_eq!(
        blocked.status(),
        422,
        "a pending handover must block a second one"
    );

    // Reject — the incoming operator refuses. Terminal.
    let rejected: serde_json::Value = client
        .post(format!("{base}/vault/api/v1/dpp/{id}/transfer/reject"))
        .bearer_auth(&token)
        .send()
        .await
        .expect("reject request failed")
        .json()
        .await
        .unwrap();
    assert!(
        rejected["rejectedAt"].is_string(),
        "reject must stamp rejectedAt: {rejected}"
    );
    assert!(
        rejected["completedAt"].is_null(),
        "a rejected handover never completes"
    );

    // The block is gone: a new handover is accepted onto the chain.
    assert_eq!(
        initiate("did:web:second.example", "Second").await.status(),
        200,
        "rejecting the pending handover must free the chain"
    );

    // That new one is pending in turn, so the chain blocks again.
    assert_eq!(
        initiate("did:web:third.example", "Third").await.status(),
        422
    );

    // Cancel — the outgoing operator withdraws. Also terminal, and it clears
    // the block by the same rule.
    let cancelled: serde_json::Value = client
        .post(format!("{base}/vault/api/v1/dpp/{id}/transfer/cancel"))
        .bearer_auth(&token)
        .send()
        .await
        .expect("cancel request failed")
        .json()
        .await
        .unwrap();
    assert!(
        cancelled["cancelledAt"].is_string(),
        "cancel must stamp cancelledAt: {cancelled}"
    );

    assert_eq!(
        initiate("did:web:fourth.example", "Fourth").await.status(),
        200,
        "cancelling the pending handover must free the chain"
    );

    let terminate = |verb: &'static str| {
        let client = client.clone();
        let base = base.clone();
        let id = id.clone();
        let token = token.clone();
        async move {
            client
                .post(format!("{base}/vault/api/v1/dpp/{id}/transfer/{verb}"))
                .bearer_auth(&token)
                .send()
                .await
                .expect("terminate request failed")
        }
    };

    // Clear the fourth handover so both verbs below start from the same state.
    assert_eq!(terminate("reject").await.status(), 200);

    // With nothing pending, there is nothing left to end — checked for **both**
    // verbs, each against its own handover.
    //
    // This loop previously guarded its assertion behind `if first.status() ==
    // 200`. Entering it, one handover was pending: `reject` ended it and
    // asserted, then `cancel` found the chain already clear, took the false
    // branch, and asserted nothing at all. Half the loop was dead while reading
    // as though it covered both — so the refusal is now asserted first,
    // unconditionally, and a fresh handover is initiated to prove the route
    // still works when there *is* something to end.
    for verb in ["reject", "cancel"] {
        assert_eq!(
            terminate(verb).await.status(),
            422,
            "{verb} with nothing pending must be refused"
        );

        assert_eq!(
            initiate("did:web:fifth.example", "Fifth").await.status(),
            200,
            "the chain must be free after the previous handover was ended"
        );
        assert_eq!(
            terminate(verb).await.status(),
            200,
            "{verb} must end a handover that is actually pending"
        );
    }
}

// `404` and `422` mean different things on the transfer routes, and the spec now
// says which is which. This is what makes that description true rather than
// merely plausible.
//
// The distinction shipped wrong: all four routes documented `404` as "no pending
// transfer for this DPP", which is the `422` case. `404` means the passport has
// no transfer chain at all — nothing was ever initiated. Both codes were
// documented, so nothing mechanical objected; the contract gate compares codes,
// and both were reachable. Only exercising the two conditions separates them.
//
// Written for `accept` because reject and cancel are covered above and `accept`
// is where the wording was copied from.
#[tokio::test(flavor = "multi_thread")]
async fn a_missing_transfer_chain_and_an_empty_one_are_told_apart() {
    let (base, _container) = start_db_and_node().await;
    let token = make_jwt("00000000-0000-0000-0000-000000000068");
    let client = reqwest::Client::new();

    let created: serde_json::Value = client
        .post(format!("{base}/vault/api/v1/dpp"))
        .bearer_auth(&token)
        .json(&serde_json::json!({
            "productName": "Chainless Battery",
            "manufacturer": {"name": "SmokeTestCorp", "address": "Berlin, DE"},
            "materials": [],
        }))
        .send()
        .await
        .expect("create request failed")
        .json()
        .await
        .unwrap();
    let id = created["id"].as_str().expect("id").to_owned();

    assert_eq!(
        client
            .post(format!("{base}/vault/api/v1/dpp/{id}/publish"))
            .bearer_auth(&token)
            .json(&serde_json::json!({}))
            .send()
            .await
            .expect("publish request failed")
            .status(),
        200
    );

    let post = |verb: &'static str| {
        let (client, base, id, token) = (client.clone(), base.clone(), id.clone(), token.clone());
        async move {
            client
                .post(format!("{base}/vault/api/v1/dpp/{id}/transfer/{verb}"))
                .bearer_auth(&token)
                .send()
                .await
                .expect("transfer request failed")
                .status()
                .as_u16()
        }
    };

    // Nothing has ever been initiated, so there is no chain — `404`.
    assert_eq!(
        post("accept").await,
        404,
        "a passport with no transfer chain must be 404, not 422"
    );

    // Give it a chain, then empty it. The chain now exists and carries nothing
    // pending, which is the other condition — `422`.
    assert_eq!(
        client
            .post(format!("{base}/vault/api/v1/dpp/{id}/transfer/initiate"))
            .bearer_auth(&token)
            .json(&serde_json::json!({
                "fromOperator": {"did":"did:web:acme.example","name":"Acme GmbH","role":"manufacturer","euOperatorId":null,"country":"DE"},
                "toOperator": {"did":"did:web:reco.example","name":"ReCo","role":"recycler","euOperatorId":null,"country":"DE"},
                "reason": "preparationForReuse"
            }))
            .send()
            .await
            .expect("initiate request failed")
            .status(),
        200
    );
    assert_eq!(post("reject").await, 200, "reject must clear the handover");

    assert_eq!(
        post("accept").await,
        422,
        "a chain that exists but carries nothing pending must be 422, not 404"
    );
}

// ---------------------------------------------------------------------------
// Metrics acceptance test — passport_publish_total counter increments
// ---------------------------------------------------------------------------

fn prometheus_handle() -> &'static PrometheusHandle {
    static HANDLE: OnceLock<PrometheusHandle> = OnceLock::new();
    HANDLE.get_or_init(|| {
        PrometheusBuilder::new()
            .install_recorder()
            .expect("failed to install Prometheus recorder")
    })
}

#[tokio::test(flavor = "multi_thread")]
async fn publish_increments_passport_publish_total() {
    let handle = prometheus_handle();
    let (base, _container) = start_db_and_node().await;

    let token = make_jwt("00000000-0000-0000-0000-000000000088");
    let client = reqwest::Client::new();

    let resp = client
        .post(format!("{base}/vault/api/v1/dpp"))
        .bearer_auth(&token)
        .json(&serde_json::json!({
            "productName": "Metrics Acceptance Test",
            "manufacturer": {"name": "MetricsCorp", "address": "Berlin, DE"},
            "materials": [],
        }))
        .send()
        .await
        .expect("create request failed");
    assert_eq!(resp.status(), 201);

    let id = resp.json::<serde_json::Value>().await.unwrap()["id"]
        .as_str()
        .expect("id missing from create response")
        .to_owned();

    let resp = client
        .post(format!("{base}/vault/api/v1/dpp/{id}/publish"))
        .bearer_auth(&token)
        .json(&serde_json::json!({}))
        .send()
        .await
        .expect("publish request failed");
    assert_eq!(resp.status(), 200);

    let output = handle.render();
    assert!(
        output.contains("passport_publish_total"),
        "passport_publish_total not found in Prometheus output:\n{output}"
    );
    assert!(
        output.contains(r#"outcome="success""#),
        "passport_publish_total success outcome not found:\n{output}"
    );
}

/// Phase-3 metric: an unauthenticated request must increment
/// `auth_failures_total{reason="missing"}` so credential attacks are observable.
#[tokio::test(flavor = "multi_thread")]
async fn unauthenticated_request_increments_auth_failures_total() {
    let handle = prometheus_handle();
    let (base, _container) = start_db_and_node().await;

    let resp = reqwest::get(format!("{base}/vault/api/v1/dpps"))
        .await
        .expect("GET request failed");
    assert_eq!(resp.status(), 401);

    let output = handle.render();
    assert!(
        output.contains("auth_failures_total"),
        "auth_failures_total not found in Prometheus output:\n{output}"
    );
    assert!(
        output.contains(r#"reason="missing""#),
        "auth_failures_total missing-reason not found:\n{output}"
    );
}

/// Phase-3 metric (RT2-1 surface): an import with an unknown product group must increment
/// `import_rejections_total{reason="unknown_product_group"}`. A valid multipart
/// content-type is sent so the `Multipart` extractor constructs. The caller
/// carries a token because the admission layer runs ahead of the handler and
/// answers `401` to one the vault does not accept, so only an authenticated
/// caller reaches the handler's product group check, which returns 404.
#[tokio::test(flavor = "multi_thread")]
async fn unknown_product_group_import_increments_import_rejections_total() {
    let handle = prometheus_handle();
    let (base, _container) = start_db_and_node().await;
    let token = make_jwt("00000000-0000-0000-0000-000000000092");

    let client = reqwest::Client::new();
    let resp = client
        .post(format!("{base}/integrator/api/v1/import/widgets"))
        .bearer_auth(&token)
        .header("content-type", "multipart/form-data; boundary=x")
        .body("--x--\r\n")
        .send()
        .await
        .expect("import request failed");
    assert_eq!(resp.status(), 404);

    let output = handle.render();
    assert!(
        output.contains("import_rejections_total"),
        "import_rejections_total not found in Prometheus output:\n{output}"
    );
    assert!(
        output.contains(r#"reason="unknown_product_group""#),
        "import_rejections_total unknown_product_group-reason not found:\n{output}"
    );
}

/// Each mounted router carries the metrics layer, under the node's own. A
/// request is still counted once and timed once, whichever of them serves it.
#[tokio::test(flavor = "multi_thread")]
async fn the_node_counts_and_times_each_request_once() {
    let handle = prometheus_handle();
    let (base, _container) = start_db_and_node().await;

    let served = [
        "/health",
        "/vault/health",
        "/identity/health",
        "/integrator/health",
    ];
    for route in served {
        let resp = reqwest::get(format!("{base}{route}"))
            .await
            .expect("GET request failed");
        assert_eq!(resp.status(), 200, "{route}");
    }
    let resp = reqwest::get(format!("{base}/vault/nothing-here"))
        .await
        .expect("GET request failed");
    assert_eq!(resp.status(), 404);

    let output = handle.render();
    for route in served {
        for line in [
            format!(r#"http_requests_total{{route="{route}",method="GET",status="200"}} 1"#),
            format!(r#"http_request_duration_seconds_count{{route="{route}",method="GET"}} 1"#),
        ] {
            assert!(
                output.lines().any(|found| found == line),
                "no line `{line}` in:\n{output}"
            );
        }
    }
    let unserved: Vec<&str> = output
        .lines()
        .filter(|line| line.starts_with("http_requests_total{") && line.contains(r#"status="404""#))
        .collect();
    assert!(
        matches!(unserved.as_slice(), [line] if line.ends_with(" 1")),
        "an unserved path under a mount is counted once: {unserved:?}"
    );
}

/// Resolves the node's own issuer DID by fetching the document the node
/// actually publishes.
///
/// Deliberately not a fixture document. The property under test is that the key
/// a verifier finds at `/.well-known/did.json` is the key that signed the
/// credential; a hand-built document would only prove that two copies of one
/// key agree, which is the thing that cannot fail. Going over HTTP means the
/// served bytes are what verification runs against.
struct ServedDidDirectory {
    node_did: String,
    did_json_url: String,
}

#[async_trait]
impl dpp_vault::middleware::credential::CredentialDirectory for ServedDidDirectory {
    async fn did_document(&self, issuer_did: &str) -> Option<serde_json::Value> {
        // Only this node's own DID resolves. Returning the document for any
        // issuer would let a credential signed by someone else borrow this
        // node's key material and appear valid.
        if issuer_did != self.node_did {
            return None;
        }
        reqwest::get(&self.did_json_url)
            .await
            .ok()?
            .json()
            .await
            .ok()
    }

    async fn status_list(
        &self,
        _credential: &dpp_vc::DppAccessCredential,
    ) -> Option<dpp_vc::StatusList> {
        // This node publishes none — which is exactly why issuance caps the
        // lifetime instead of relying on revocation.
        None
    }
}

// ── Access credential issuance ───────────────────────────────────────────────

/// A credential this node mints is signed by the key its own DID document
/// offers, and names that document as the issuer.
///
/// This is the property `infra::credential_issuance` claims in prose — that
/// routing both halves through `dpp-vc` means "the credential is signed by
/// exactly the key the node's published DID document offers a verifier, and the
/// `kid` in the JWS header resolves in that document" — and nothing checked it.
/// The two halves are sourced separately (`build_did_document` for the identity,
/// `sign_access_credential` for the signature), so they can drift apart in the
/// one way that stays invisible until an external verifier rejects a credential
/// this node considers valid. Asserting the issuer against the *served* DID
/// document rather than against a constant is what makes that reachable here.
#[tokio::test(flavor = "multi_thread")]
async fn an_issued_credential_names_the_did_document_this_node_serves() {
    let (base, _container) = start_db_and_node().await;
    let token = make_jwt("00000000-0000-0000-0000-000000000099");
    let client = reqwest::Client::new();

    let resp = client
        .post(format!("{base}/vault/api/v1/credentials"))
        .bearer_auth(&token)
        .json(&serde_json::json!({
            "holderDid": "did:web:repairs.example",
            "holderName": "Nord Repair GmbH",
            "role": "authorised_repairer",
            "country": "de",
            "productGroups": ["battery"],
        }))
        .send()
        .await
        .expect("issue request failed");
    assert_eq!(resp.status(), 201, "a legitimate-interest role must issue");
    let issued: serde_json::Value = resp.json().await.unwrap();

    // The document the node publishes for verifiers, fetched over the same
    // route an external one would use.
    let did_doc: serde_json::Value = client
        .get(format!("{base}/identity/.well-known/did.json"))
        .send()
        .await
        .expect("did document request failed")
        .json()
        .await
        .expect("did document must be JSON");
    let served_did = did_doc["id"].as_str().expect("did document must carry id");

    assert_eq!(
        issued["credential"]["issuer"], served_did,
        "the credential's issuer must be the DID this node actually serves, \
         got {issued}"
    );

    // The `kid` in the JWS header has to resolve *in that document*, which is
    // the half a matching `issuer` string would not catch: the same DID can be
    // named while a different key signs.
    let jws = issued["credentialJws"]
        .as_str()
        .expect("credentialJws must be a string");
    // Resolved with the verifier's own helper rather than by comparing strings.
    // `kid` is the absolute URL of a verification method, and resolving it also
    // requires the method to be controlled by the document and authorised for
    // `assertionMethod` — reimplementing either rule in the test would let the
    // test agree with itself while a verifier disagreed.
    let kid = dpp_crypto::jws::extract_kid_from_jws(jws).expect("JWS header must carry kid");
    assert!(
        dpp_crypto::jws::resolve_verification_key(&did_doc, jws).is_some(),
        "the signing kid {kid} must resolve to an assertion-authorised key in \
         the document this node serves, got {did_doc}"
    );
    // The access credential is typed as a VC-JWT, so another signature of the
    // same key cannot pass for one.
    let header: serde_json::Value = serde_json::from_slice(
        &base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(jws.split('.').next().expect("a header segment"))
            .expect("JWS header is base64url"),
    )
    .expect("JWS header is JSON");
    assert_eq!(header["typ"], "vc+jwt");
    assert_eq!(header["cty"], "vc");

    // Country is normalised on the way in, so a credential carries the form a
    // verifier compares against rather than whatever the caller typed.
    assert_eq!(issued["credential"]["credentialSubject"]["country"], "DE");
}

/// The node refuses to write itself an authority credential.
///
/// The whole argument for issuing here is that an operator attests something
/// only it knows — membership of its own authorised repair network. Authority
/// standing is conferred by a member state, so an operator asserting it attests
/// nothing, and the credential-verified read path would honour the widest
/// disclosure class there is. The gate reads core's `CredentialRole::audience`
/// rather than a list here, and this drives it through the real route.
#[tokio::test(flavor = "multi_thread")]
async fn the_node_refuses_to_issue_itself_an_authority_credential() {
    let (base, _container) = start_db_and_node().await;
    let token = make_jwt("00000000-0000-0000-0000-000000000099");
    let client = reqwest::Client::new();

    for role in [
        "market_surveillance_authority",
        "customs_authority",
        "notified_body",
    ] {
        let resp = client
            .post(format!("{base}/vault/api/v1/credentials"))
            .bearer_auth(&token)
            .json(&serde_json::json!({
                "holderDid": "did:web:authority.example",
                "holderName": "Bundesnetzagentur",
                "role": role,
                "country": "DE",
            }))
            .send()
            .await
            .expect("issue request failed");
        assert_eq!(resp.status(), 422, "{role} must be refused");
    }
}

/// An authority role is not issued under another spelling either.
///
/// `custom` is the open-ended role, and the gate above reads only the audience
/// of a typed one. `market-surveillance` with a hyphen went through as a custom
/// legitimate-interest role that reads like an authority credential to anyone
/// who looks at its name, while `market_surveillance_authority` was refused.
#[tokio::test(flavor = "multi_thread")]
async fn the_node_refuses_an_authority_role_under_another_spelling() {
    let (base, _container) = start_db_and_node().await;
    let token = make_jwt("00000000-0000-0000-0000-000000000099");
    let client = reqwest::Client::new();

    let issue = |role: serde_json::Value| {
        let client = client.clone();
        let base = base.clone();
        let token = token.clone();
        async move {
            client
                .post(format!("{base}/vault/api/v1/credentials"))
                .bearer_auth(&token)
                .json(&serde_json::json!({
                    "holderDid": "did:web:holder.example",
                    "holderName": "Holder AG",
                    "role": role,
                    "country": "DE",
                }))
                .send()
                .await
                .expect("issue request failed")
        }
    };

    for name in [
        "market-surveillance",
        "Market Surveillance",
        "MARKET_SURVEILLANCE_AUTHORITY",
        "customs",
        "notified body",
    ] {
        let resp = issue(serde_json::json!({ "custom": name })).await;
        assert_eq!(resp.status(), 422, "`{name}` must be refused");
    }

    // A custom role that names no authority is still issuable.
    let resp = issue(serde_json::json!({ "custom": "scrap-dealer" })).await;
    assert_eq!(
        resp.status(),
        201,
        "a custom role of no authority stays issuable"
    );
}

/// The lifetime cap is enforced, and it is the only control there is.
///
/// Nothing can withdraw a credential once issued — this node fetches W3C status
/// lists and publishes none — so a credential carries no `credentialStatus` and
/// the expiry is the whole of the revocation story. A request above the ceiling
/// is refused rather than clamped: clamping would hand back a credential that
/// silently expires long before the caller was told it would.
#[tokio::test(flavor = "multi_thread")]
async fn a_lifetime_past_the_ceiling_is_refused_and_none_is_ever_revocable() {
    let (base, _container) = start_db_and_node().await;
    let token = make_jwt("00000000-0000-0000-0000-000000000099");
    let client = reqwest::Client::new();

    let issue = |days: Option<i64>| {
        let client = client.clone();
        let base = base.clone();
        let token = token.clone();
        async move {
            let mut body = serde_json::json!({
                "holderDid": "did:web:recycler.example",
                "holderName": "Recycler AG",
                "role": "recycler",
                "country": "DE",
            });
            if let Some(d) = days {
                body["validForDays"] = serde_json::json!(d);
            }
            client
                .post(format!("{base}/vault/api/v1/credentials"))
                .bearer_auth(&token)
                .json(&body)
                .send()
                .await
                .expect("issue request failed")
        }
    };

    assert_eq!(
        issue(Some(91)).await.status(),
        422,
        "91 days is past the cap"
    );
    assert_eq!(
        issue(Some(0)).await.status(),
        422,
        "a zero lifetime is not a credential"
    );
    assert_eq!(
        issue(Some(-1)).await.status(),
        422,
        "a negative lifetime is not a credential"
    );
    assert_eq!(
        issue(Some(90)).await.status(),
        201,
        "the cap itself must issue"
    );

    // And no credential the node mints can be withdrawn before it lapses, which
    // is the reason the cap exists rather than a free-form date.
    let issued: serde_json::Value = issue(None).await.json().await.unwrap();
    assert!(
        issued["credential"].get("credentialStatus").is_none(),
        "a credential naming a status list would imply a revocation this node \
         cannot perform, got {issued}"
    );
}

// ── The loop: issue here, present here, read here ────────────────────────────

/// A credential this node issues unlocks data on this node's own
/// credential-verified read route.
///
/// Every existing test of that read route hand-rolls its JWS with a fixture key
/// and a fixture DID document, which is what let the feature ship with no
/// producer at all — `sign_access_credential` had zero callers in this repo, so
/// the two halves had never met. This drives the real one: issue over HTTP,
/// present the returned header value, read.
///
/// `stateOfHealthPct` is the assertion because it is `individual` class under
/// Annex XIII point 4 — absent from the public view, present only for a reader
/// with a legitimate interest. Asserting a `200` would prove nothing: the route
/// answers `200` with the *public* view when a credential grants nothing, so a
/// broken credential and a working one are indistinguishable by status code.
/// The unlocked field is the only honest signal.
#[tokio::test(flavor = "multi_thread")]
async fn a_credential_this_node_issued_unlocks_data_on_this_node() {
    let (base, _container) = start_db_and_node().await;
    let token = make_jwt("00000000-0000-0000-0000-000000000099");
    let client = reqwest::Client::new();

    let id = publish_layered_battery(&base, &token, &client).await;

    // The public view first, so the unlocked read below is a measured
    // difference rather than an assumption about what "public" contains.
    let public: serde_json::Value = client
        .get(format!("{base}/vault/public/dpp/{id}"))
        .send()
        .await
        .expect("public read failed")
        .json()
        .await
        .unwrap();
    assert!(
        public["productGroupData"].get("stateOfHealthPct").is_none(),
        "state of health is individual-class and must not be public, got {public}"
    );

    let jws = issue_repairer_credential(&base, &token, &client).await;

    let resp = client
        .get(format!("{base}/vault/credential/dpp/{id}"))
        .header("X-DPP-Credential", &jws)
        .send()
        .await
        .expect("credentialed read failed");
    assert_eq!(resp.status(), 200);
    let view: serde_json::Value = resp.json().await.unwrap();

    assert!(
        view["productGroupData"].get("stateOfHealthPct").is_some(),
        "a credential this node signed must unlock individual-class data on \
         this node, got {view}"
    );
}

/// A node whose root key is ECDSA is a whole node, not one that only boots: it
/// publishes, serves and verifies its proof, and reads a credential it signed.
async fn node_signing_under_ec_key(
    algorithm: dpp_crypto::jws::KeyAlgorithm,
    curve: &str,
    jose_algorithm: &str,
) {
    let pg = start_pg().await;
    let base = start_node_with_root_key(
        pg.dal.clone(),
        Arc::new(dpp_node::infra::ruleset::ActiveRuleset::baseline()),
        algorithm,
    )
    .await;
    let token = make_jwt("00000000-0000-0000-0000-000000000099");
    let client = reqwest::Client::new();

    // The DID document the node serves names an EC key, in its own shape.
    let did_document = node_did_document(&client, &base).await;
    let jwk = &did_document["verificationMethod"][0]["publicKeyJwk"];
    assert_eq!(jwk["kty"], "EC", "got {did_document}");
    assert_eq!(jwk["crv"], curve, "got {did_document}");

    // A passport published under it carries a proof with this key's algorithm.
    let id = publish_layered_battery(&base, &token, &client).await;
    let proof = public_proof(&client, &base, &id).await;
    let header = protected_header(&proof);
    assert_eq!(header["alg"], jose_algorithm, "got {header}");

    // The key the document publishes is the one that verifies it.
    let key = dpp_crypto::jws::PublicKey::from_jwk(jwk).expect("the published JWK is a key");
    dpp_crypto::jws::verify_jws(&proof, &key).expect("the proof verifies under the published key");

    // Cited as a component of another passport, it verifies: its pin, the SHA-256 of
    // the public proof the citing passport recorded, and its signature, under the DID
    // document the node serves. The route fetches only public HTTPS addresses, so the
    // walk the route runs is given this node's public view under the address a
    // supplier's citation would name.
    let cited = format!("https://supplier.example/dpp/{id}");
    let refs = [dpp_domain::passport::ComponentRef {
        reference: PassportRef {
            uri: cited.clone(),
            public_jws_hash: hex::encode(Sha256::digest(proof.as_bytes())),
        },
        quantity: None,
        role: None,
    }];
    let public_view = format!("{base}/vault/public/dpp/{id}");
    use dpp_vault::middleware::credential::CredentialDirectory as _;
    let node_did = did_document["id"].as_str().expect("a DID").to_owned();
    let issuers = ServedDidDirectory {
        node_did: node_did.clone(),
        did_json_url: format!("{base}/identity/.well-known/did.json"),
    };
    let tree = dpp_vault::domain::verify::verify_tree(
        &refs,
        |uri| {
            let (client, cited, public_view) = (client.clone(), cited.clone(), public_view.clone());
            async move {
                if uri != cited {
                    return Err(());
                }
                let view = client.get(public_view).send().await.map_err(|_| ())?;
                view.json().await.map_err(|_| ())
            }
        },
        |did: String, _now: bool| {
            let issuers = &issuers;
            async move { issuers.did_document(&did).await }
        },
        dpp_domain::graph::DEFAULT_DEPTH_CAP,
        dpp_vault::domain::verify::DEFAULT_NODE_CAP,
    )
    .await;
    assert!(tree.verified, "{tree:?}");
    assert_eq!(
        tree.nodes.len(),
        1,
        "one component, and the walk reached it: {tree:?}"
    );
    assert_eq!(tree.nodes[0].path, [cited], "{tree:?}");
    assert!(tree.nodes[0].verified, "{tree:?}");
    let valid = Some(dpp_vault::domain::verify::SignatureStatus::Valid);
    assert_eq!(tree.nodes[0].signature, valid, "{tree:?}");
    assert_eq!(tree.nodes[0].signed_by, Some(node_did), "{tree:?}");
    assert_eq!(tree.signatures, valid, "{tree:?}");

    // A stored evidence dossier verifies under the DID document the node serves.
    let evidence = client
        .post(format!("{base}/vault/api/v1/dpp/{id}/evidence"))
        .bearer_auth(&token)
        .send()
        .await
        .expect("evidence generation failed");
    assert_eq!(evidence.status(), 201);
    let evidence: serde_json::Value = evidence.json().await.expect("evidence is JSON");
    let dossier_id = evidence["id"].as_str().expect("stored dossier id");
    let verification = client
        .post(format!("{base}/vault/api/v1/evidence/{dossier_id}/verify"))
        .bearer_auth(&token)
        .send()
        .await
        .expect("evidence verification failed");
    assert_eq!(verification.status(), 200);
    let verification: serde_json::Value = verification
        .json()
        .await
        .expect("verification report is JSON");
    let checks = verification["checks"]
        .as_array()
        .expect("verification checks");
    assert!(
        checks.iter().all(|check| check["status"] != "fail"),
        "the node's signed dossier verifies: {verification}"
    );

    // And honours a credential it signed under that key.
    let jws = issue_repairer_credential(&base, &token, &client).await;
    let resp = client
        .get(format!("{base}/vault/credential/dpp/{id}"))
        .header("X-DPP-Credential", &jws)
        .send()
        .await
        .expect("credentialed read failed");
    assert_eq!(resp.status(), 200);
    let view: serde_json::Value = resp.json().await.unwrap();
    assert!(
        view["productGroupData"].get("stateOfHealthPct").is_some(),
        "a credential signed under {jose_algorithm} must unlock individual-class data, got {view}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_node_signing_under_es256_publishes_and_honours_its_own_credential() {
    node_signing_under_ec_key(dpp_crypto::jws::KeyAlgorithm::EcdsaP256, "P-256", "ES256").await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_node_signing_under_es384_publishes_and_honours_its_own_credential() {
    node_signing_under_ec_key(dpp_crypto::jws::KeyAlgorithm::EcdsaP384, "P-384", "ES384").await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_node_signing_under_es512_publishes_and_honours_its_own_credential() {
    node_signing_under_ec_key(dpp_crypto::jws::KeyAlgorithm::EcdsaP521, "P-521", "ES512").await;
}

/// The self-trust narrowing holds through the whole loop, not just at issuance.
///
/// `CREDENTIAL_ISSUERS_SELF` used to put the operator's own DID in the
/// authority bucket too, which let an operator write itself a
/// market-surveillance credential this read path would honour. Two independent
/// gates stop that now; this asserts the second. The first — issuance refusing
/// the role outright — is
/// `the_node_refuses_to_issue_itself_an_authority_credential`. Testing only
/// that one would leave the read path's trust check unexercised, and it is the
/// half that actually decides what a holder sees.
#[tokio::test(flavor = "multi_thread")]
async fn a_self_issued_credential_stops_at_its_own_audience() {
    let (base, _container) = start_db_and_node().await;
    let token = make_jwt("00000000-0000-0000-0000-000000000099");
    let client = reqwest::Client::new();

    let id = publish_layered_battery(&base, &token, &client).await;
    let jws = issue_repairer_credential(&base, &token, &client).await;

    let view: serde_json::Value = client
        .get(format!("{base}/vault/credential/dpp/{id}"))
        .header("X-DPP-Credential", &jws)
        .send()
        .await
        .expect("credentialed read failed")
        .json()
        .await
        .unwrap();

    // It reaches its own audience, which is `public+restricted+individual` —
    // the route says so in `disclosureSet`, and both classes above public are
    // asserted so a narrowing of the grant would fail here rather than pass
    // quietly.
    assert_eq!(
        view["disclosureSet"], "public+restricted+individual",
        "a legitimate interest is exactly these three classes, got {view}"
    );
    assert!(
        view["productGroupData"].get("stateOfHealthPct").is_some(),
        "individual-class data must be unlocked, got {view}"
    );
    assert!(
        view["productGroupData"].get("cathodeMaterial").is_some(),
        "restricted-class data must be unlocked, got {view}"
    );

    // ...and stops below `conformity`, the class an authority reaches and a
    // legitimate interest does not. `retentionLocked` is that class (Annex XIII
    // point 3), stamped at publish — so its absence is what proves the grant
    // has a ceiling rather than merely a floor.
    assert!(
        view.get("retentionLocked").is_none(),
        "a legitimate interest must not reach conformity-class data, got {view}"
    );
}

/// A category list is checked when the credential is issued and enforced when
/// it is read.
///
/// The layered battery states `batteryType: "portable"`. A credential scoped to
/// `portable` unlocks its individual-class data. One scoped to `ev` is valid,
/// so the read is a `200` downgraded to the public view, not an error, and
/// `X-DPP-Credential-Out-Of-Scope: product-category` says why. A value
/// no battery can state is refused at issuance with a `422` naming it: minted,
/// it could only ever come back public, and the holder would be the one to
/// find out.
#[tokio::test(flavor = "multi_thread")]
async fn a_category_scoped_credential_is_checked_at_issuance_and_enforced_on_read() {
    let (base, _container) = start_db_and_node().await;
    let token = make_jwt("00000000-0000-0000-0000-000000000099");
    let client = reqwest::Client::new();

    let id = publish_layered_battery(&base, &token, &client).await;

    let issue = |category: &'static str| {
        let client = client.clone();
        let base = base.clone();
        let token = token.clone();
        async move {
            client
                .post(format!("{base}/vault/api/v1/credentials"))
                .bearer_auth(&token)
                .json(&serde_json::json!({
                    "holderDid": "did:web:repairs.example",
                    "holderName": "Nord Repair GmbH",
                    "role": "authorised_repairer",
                    "country": "DE",
                    "productGroups": ["battery"],
                    "productCategories": [category],
                }))
                .send()
                .await
                .expect("issue request failed")
        }
    };

    let typo = issue("portabel").await;
    assert_eq!(typo.status(), 422, "no battery can state 'portabel'");
    let problem: serde_json::Value = typo.json().await.unwrap();
    assert!(
        problem["detail"]
            .as_str()
            .is_some_and(|d| d.contains("'portabel'")),
        "the refusal must name the value, got {problem}"
    );

    for (category, unlocks) in [("portable", true), ("ev", false)] {
        let resp = issue(category).await;
        assert_eq!(resp.status(), 201, "{category} is a battery category");
        let issued: serde_json::Value = resp.json().await.unwrap();
        assert_eq!(
            issued["credential"]["credentialSubject"]["productCategories"],
            serde_json::json!([category]),
            "the credential must carry the list it was issued with"
        );
        let jws = issued["credentialJws"]
            .as_str()
            .expect("credentialJws must be a string");

        let resp = client
            .get(format!("{base}/vault/credential/dpp/{id}"))
            .header("X-DPP-Credential", jws)
            .send()
            .await
            .expect("credentialed read failed");
        assert_eq!(
            resp.status(),
            200,
            "{category}: out of scope is a downgrade, not an error"
        );
        assert_eq!(
            resp.headers()
                .get("x-dpp-credential-out-of-scope")
                .and_then(|v| v.to_str().ok()),
            (!unlocks).then_some("product-category"),
            "{category}: a downgrade says which axis missed, and only a downgrade"
        );
        let view: serde_json::Value = resp.json().await.unwrap();
        assert_eq!(
            view["productGroupData"].get("stateOfHealthPct").is_some(),
            unlocks,
            "{category}: individual-class data, got {view}"
        );
        assert_eq!(
            view.get("disclosureSet").is_some(),
            unlocks,
            "{category}: only an elevated view names a disclosure set, got {view}"
        );
    }
}

/// A credential naming this node as issuer but signed by a key it does not
/// publish unlocks nothing.
///
/// The trust registry matches `credential.issuer` by exact string equality, so
/// naming the right DID is free. What is not free is signing with the key that
/// DID document offers — the check standing between "the operator vouches for
/// its repair network" and "anyone can mint a credential that says so". The
/// forgery keeps the genuine header and the genuine claims so the signature is
/// the only variable.
#[tokio::test(flavor = "multi_thread")]
async fn a_credential_signed_by_a_key_this_node_does_not_publish_unlocks_nothing() {
    let (base, _container) = start_db_and_node().await;
    let token = make_jwt("00000000-0000-0000-0000-000000000099");
    let client = reqwest::Client::new();

    let id = publish_layered_battery(&base, &token, &client).await;
    let genuine = issue_repairer_credential(&base, &token, &client).await;

    let mut parts = genuine.split('.');
    let header = parts.next().expect("header segment");
    let payload = parts.next().expect("payload segment");
    // 64 bytes of base64url — a well-formed Ed25519 signature that is not the
    // right one, so the failure is verification rather than parsing.
    let forged = format!("{header}.{payload}.{}", "A".repeat(86));

    let resp = client
        .get(format!("{base}/vault/credential/dpp/{id}"))
        .header("X-DPP-Credential", forged)
        .send()
        .await
        .expect("credentialed read failed");
    let status = resp.status();
    let view: serde_json::Value = resp.json().await.unwrap();

    // `401`, and deliberately not a quiet downgrade to the public view. The two
    // failure modes on this route mean different things and are answered
    // differently: a credential that verifies but grants nothing here (wrong
    // product group, expired) yields the public view with a `200`, while one
    // whose signature does not verify is refused outright. Collapsing the
    // second into the first would let a forger probe by watching the body
    // shrink instead of being told no.
    assert_eq!(
        status, 401,
        "a forged signature must be refused, got {view}"
    );
    // The forgery keeps the genuine header, so the `kid` resolves and the type is
    // right: the signature is the one thing wrong, and that is what is said.
    assert_eq!(
        view["detail"], "Credential signature did not verify.",
        "the refusal must name the signature, not the holder or the passport, \
         got {view}"
    );
}

/// Mint the legitimate-interest credential the loop tests present.
async fn issue_repairer_credential(base: &str, token: &str, client: &reqwest::Client) -> String {
    let resp = client
        .post(format!("{base}/vault/api/v1/credentials"))
        .bearer_auth(token)
        .json(&serde_json::json!({
            "holderDid": "did:web:repairs.example",
            "holderName": "Nord Repair GmbH",
            "role": "authorised_repairer",
            "country": "DE",
            "productGroups": ["battery"],
        }))
        .send()
        .await
        .expect("issue request failed");
    assert_eq!(resp.status(), 201, "issuing a repairer credential failed");
    let issued: serde_json::Value = resp.json().await.unwrap();
    issued["credentialJws"]
        .as_str()
        .expect("credentialJws must be a string")
        .to_owned()
}

/// Publish a battery carrying one field of each disclosure class above public,
/// so a credentialed read is checked by what it unlocks rather than by its
/// status code.
///
/// `stateOfHealthPct` is `individual` (Annex XIII point 4) and `cathodeMaterial`
/// is `restricted` (point 2) — both inside a legitimate interest. The ceiling is
/// shown by `retentionLocked`, which is `conformity` (point 3) and is stamped at
/// publish rather than supplied here. A fixture carrying only the field under
/// test could show that the grant reaches far enough, never that it stops.
async fn publish_layered_battery(base: &str, token: &str, client: &reqwest::Client) -> String {
    // Battery is an in-force product group, so publish requires a default
    // facility and a primary operator identifier (Annex III / Art. 13). Seeded
    // through the API rather than the repo so this fixture exercises the same
    // path an operator would.
    let resp = client
        .post(format!("{base}/vault/api/v1/facilities"))
        .bearer_auth(token)
        .json(&serde_json::json!({
            "name": "Default Plant", "identifierScheme": "gln",
            "identifierValue": "4012345000009", "country": "DE", "isDefault": true
        }))
        .send()
        .await
        .expect("facility seed request failed");
    assert!(
        resp.status().is_success(),
        "facility seed failed: {}",
        resp.status()
    );
    let resp = client
        .post(format!("{base}/vault/api/v1/operator-identifiers"))
        .bearer_auth(token)
        .json(&serde_json::json!({ "scheme": "lei", "value": "529900T8BM49AURSDO55", "isPrimary": true }))
        .send()
        .await
        .expect("operator-identifier seed request failed");
    assert!(
        resp.status().is_success(),
        "operator-identifier seed failed: {}",
        resp.status()
    );

    publish_layered_battery_record(base, token, client, "LOT-2026-09").await
}

/// Publish a unique batch after the battery operator context has been seeded.
async fn publish_layered_battery_record(
    base: &str,
    token: &str,
    client: &reqwest::Client,
    batch_id: &str,
) -> String {
    let resp = client
        .post(format!("{base}/vault/api/v1/dpp"))
        .bearer_auth(token)
        .json(&serde_json::json!({
            "productName": "Credential Loop Cell",
            "manufacturer": { "name": "Example Batteries GmbH", "address": "Berlin, DE" },
            "materials": [{ "name": "Lithium", "weightKg": 1.2 }],
            "batchId": batch_id,
            "productGroupData": {
                "productGroup": "battery",
                "productIdentifier": { "scheme": "gs1", "gtin": "09506000134352" },
                "batteryChemistry": "LFP",
                "batteryType": "portable",
                "nominalVoltageV": 48.0,
                "nominalCapacityAh": 100.0,
                "expectedLifetimeCycles": 3000,
                "co2ePerUnitKg": 45.2,
                "ratedCapacityKwh": 4.8,
                "stateOfHealthPct": 87.5,
                "cathodeMaterial": [{ "name": "LiFePO4", "weightPct": 92.0 }]
            }
        }))
        .send()
        .await
        .expect("create failed");
    let status = resp.status();
    let created: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(status, 201, "create failed: {created}");
    let id = created["id"].as_str().expect("created id").to_owned();

    let resp = client
        .post(format!("{base}/vault/api/v1/dpp/{id}/publish"))
        .bearer_auth(token)
        .json(&serde_json::json!({}))
        .send()
        .await
        .expect("publish failed");
    let status = resp.status();
    let body = resp.text().await.unwrap_or_default();
    assert_eq!(status, 200, "publish failed: {body}");
    id
}

/// "Now" by the database's clock: the one that stamps each version and that the
/// versions route measures the future by. A moment the test asks about is read
/// here and not from this process's clock, which can drift from it where Postgres
/// runs in a VM.
async fn db_now(pg: &TestPg) -> chrono::DateTime<chrono::Utc> {
    dpp_dal::pg::sqlx::query_scalar("SELECT clock_timestamp()")
        .fetch_one(pg.dal.pool())
        .await
        .expect("the database's clock")
}

/// A change to a passport is retrievable afterwards, and the route tells its two
/// empty-handed answers apart.
///
/// ✅ COMPLIANCE-PIN: EN 18221:2026 clause 4.2 — an authenticated, authorised
/// reader can retrieve the passport as it stood at any given moment.
///
/// 🚨 Nothing but an assembled node proves this. The version store is wired in
/// the composition root, so a suite that builds its own `PassportService` without
/// it would pass while the shipped node served no versions.
///
/// The `404`/`422` pair is the one CLAUDE.md asks to be constructed rather than
/// described: `422` means the `asOf` value is not a timestamp, or names the
/// future, and `404` means it is a perfectly good past moment that no archived
/// version covers. Both are reachable, so the contract gate is satisfied either
/// way and only this can tell whether the sentences beside them are true.
#[tokio::test]
async fn an_archived_version_is_retrievable_and_a_bad_as_of_is_told_from_an_uncovered_one() {
    let (base, pg) = start_db_and_node().await;
    let token = make_jwt("00000000-0000-0000-0000-000000000077");
    let client = reqwest::Client::new();

    let created: serde_json::Value = client
        .post(format!("{base}/vault/api/v1/dpp"))
        .bearer_auth(&token)
        .json(&serde_json::json!({
            "productName": "Archivable Battery",
            "manufacturer": {"name": "SmokeTestCorp", "address": "Berlin, DE"},
            "materials": [],
        }))
        .send()
        .await
        .expect("create request failed")
        .json()
        .await
        .unwrap();
    let id = created["id"].as_str().expect("id").to_owned();

    let versions = |query: String| {
        let (client, base, id, token) = (client.clone(), base.clone(), id.clone(), token.clone());
        async move {
            let resp = client
                .get(format!("{base}/vault/api/v1/dpp/{id}/versions{query}"))
                .bearer_auth(&token)
                .send()
                .await
                .expect("versions request failed");
            let status = resp.status().as_u16();
            (status, resp.text().await.unwrap_or_default())
        }
    };

    // Created and not yet changed: archiving has not begun, and the clause says
    // it begins at the first change. An empty list, not a 404 — the passport is
    // there, its history is not yet.
    let (status, body) = versions(String::new()).await;
    assert_eq!(status, 200, "listing versions failed: {body}");
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&body).expect("json"),
        serde_json::json!([]),
        "a passport that has never changed has no archived versions"
    );

    let before_the_change = db_now(&pg).await;

    let resp = client
        .put(format!("{base}/vault/api/v1/dpp/{id}"))
        .bearer_auth(&token)
        .json(&serde_json::json!({ "productName": "Archivable Battery Mk II" }))
        .send()
        .await
        .expect("update request failed");
    let status = resp.status();
    let body = resp.text().await.unwrap_or_default();
    assert_eq!(status, 200, "update failed: {body}");
    let after_the_change = db_now(&pg).await;

    // The change archived what it replaced, and the route hands it back.
    let (status, body) = versions(String::new()).await;
    assert_eq!(status, 200, "listing versions failed: {body}");
    let listed: serde_json::Value = serde_json::from_str(&body).expect("json");
    assert_eq!(
        listed.as_array().map(Vec::len),
        Some(1),
        "one change, one archived version: {listed}"
    );
    assert_eq!(
        listed[0]["doc"]["productName"].as_str(),
        Some("Archivable Battery"),
        "the archived version is the passport as it was, not as it became"
    );
    assert_eq!(
        listed[0]["passportId"].as_str(),
        Some(id.as_str()),
        "and it is a version of the passport asked about"
    );

    // `asOf` before the change: the version that was current then.
    // `Z` rather than `+00:00`: a literal `+` in a query string is a space, so
    // the offset form has to be percent-encoded and this form does not.
    let (status, body) = versions(format!(
        "?asOf={}",
        before_the_change.to_rfc3339_opts(chrono::SecondsFormat::Micros, true)
    ))
    .await;
    assert_eq!(status, 200, "as-of read failed: {body}");
    let at: serde_json::Value = serde_json::from_str(&body).expect("json");
    assert_eq!(
        at.as_array().map(Vec::len),
        Some(1),
        "`asOf` answers with one version, and answers in the same shape as the \
         list so a client parses the body one way: {at}"
    );
    assert_eq!(
        at[0]["doc"]["productName"].as_str(),
        Some("Archivable Battery"),
        "as of a moment before the change, the answer is what the change replaced"
    );

    // A good timestamp that nothing covers — the passport's most recent change
    // is behind it, so the live record is the state then. `404`, not `422`.
    let (status, after_the_last_change) = versions(format!(
        "?asOf={}",
        after_the_change.to_rfc3339_opts(chrono::SecondsFormat::Micros, true)
    ))
    .await;
    assert_eq!(
        status, 404,
        "a timestamp no archived version covers must be 404, not 422"
    );
    assert!(
        after_the_last_change.contains("The live record is the state at that time"),
        "and it says so: {after_the_last_change}"
    );

    // The future is not a moment nothing covers but one nothing has reached: a
    // change not yet made could still be its state, so it is refused, `422`.
    let (status, in_the_future) = versions(format!(
        "?asOf={}",
        (chrono::Utc::now() + chrono::Duration::days(365))
            .to_rfc3339_opts(chrono::SecondsFormat::Micros, true)
    ))
    .await;
    assert_eq!(status, 422, "a moment in the future: {in_the_future}");
    assert!(
        in_the_future.contains("must not be in the future"),
        "and it says why: {in_the_future}"
    );

    // 🚨 Before the passport existed. Also a `404`, and deliberately **not the
    // same one**: the store answers "the earliest version that stopped being
    // current after this", which for any instant before the first change is the
    // initial version — so this returned `200` and the initial record until the
    // service learned to check `created_at`. Answering at all asserts the
    // passport existed in 1990; answering with the sentence above would assert
    // the live record was its state then.
    let (status, before_it_existed) = versions("?asOf=1990-01-01T00:00:00Z".to_owned()).await;
    assert_eq!(
        status, 404,
        "a moment before the passport was created has no version, and no live \
         record either: {before_it_existed}"
    );
    assert!(
        before_it_existed.contains("before this passport was created"),
        "and it says which of the two nothings it is: {before_it_existed}"
    );
    assert!(
        !before_it_existed.contains("The live record is the state at that time"),
        "never this sentence — there was no record at all then: {before_it_existed}"
    );

    // Not a timestamp at all. `422`, not `404` — the difference between a
    // request this route cannot read and one it read and could not answer.
    let (status, _) = versions("?asOf=yesterday".to_owned()).await;
    assert_eq!(
        status, 422,
        "an unparseable asOf must be 422, not 404 — the request is the problem"
    );
}

/// A printed carrier keeps working after the passport behind it is amended.
///
/// ✅ COMPLIANCE-PIN: ESPR Art. 9(1) — the data carrier links to *the* digital
/// product passport for the product. A carrier is printed on a physical thing
/// and cannot be recalled, so the record it lands on has to stay the current one
/// across an amendment.
///
/// 🚨 This is the door that used to answer differently from the one beside it. A
/// passport carrying a GTIN gets a GS1 Digital Link carrier, and every
/// `/01/{gtin}` route resolves on the GTIN alone — so an amended product's
/// printed label already landed on the successor. A passport with **no** GTIN
/// falls back to `/dpp/{id}`, and that one served the predecessor's frozen view,
/// whose `status` was fixed at publish and therefore still read `active`.
///
/// What a consumer got was a passport that said it was live, described the
/// superseded product, and pointed nowhere. What they get now is the successor:
/// published, separately signed, verifiable, and naming the passport they
/// scanned in its own `supersedesId`.
#[tokio::test]
async fn an_amended_passports_printed_carrier_lands_on_the_successor() {
    let (base, _container) = start_db_and_node().await;
    let token = make_jwt("00000000-0000-0000-0000-000000000079");
    let client = reqwest::Client::new();

    // 🚨 **No GTIN**, which is the whole point. `build_carrier_url` mints a GS1
    // Digital Link carrier when the product group data carries one, and falls
    // back to `/dpp/{id}` only when it does not — so a passport *with* a GTIN
    // exercises a door that already worked. This one is printed with the
    // fallback carrier, and the test follows that URL rather than constructing
    // its own.
    let created: serde_json::Value = client
        .post(format!("{base}/vault/api/v1/dpp"))
        .bearer_auth(&token)
        .json(&serde_json::json!({
            "productName": "Carrier Battery",
            "manufacturer": {"name": "SmokeTestCorp", "address": "Berlin, DE"},
            "materials": [],
        }))
        .send()
        .await
        .expect("create request failed")
        .json()
        .await
        .unwrap();
    let original_id = created["id"].as_str().expect("id").to_owned();

    let resp = client
        .post(format!("{base}/vault/api/v1/dpp/{original_id}/publish"))
        .bearer_auth(&token)
        .json(&serde_json::json!({}))
        .send()
        .await
        .expect("publish failed");
    let status = resp.status();
    let published: serde_json::Value = resp.json().await.expect("json");
    assert_eq!(status, 200, "publish failed: {published}");

    let carrier = published["qrCodeUrl"]
        .as_str()
        .expect("a published passport carries a carrier URL")
        .to_owned();
    assert!(
        carrier.ends_with(&format!("/dpp/{original_id}")),
        "this passport must fall back to the by-id carrier, or the test is exercising \
         the Digital Link door that already worked: {carrier}"
    );

    // The path a scan of that printed carrier resolves to on this node.
    let scan = format!("{base}/vault/public/dpp/{original_id}");

    // Before the amendment the public door serves the passport itself.
    let resp = client.get(&scan).send().await.expect("public read failed");
    assert_eq!(resp.status(), 200);
    assert!(
        resp.headers()
            .get(reqwest::header::CONTENT_LOCATION)
            .is_none(),
        "an ordinary read carries no Content-Location — its presence is what tells a \
         client the body is a different record from the one it asked for"
    );
    let served: serde_json::Value = resp.json().await.expect("json");
    assert_eq!(served["id"].as_str(), Some(original_id.as_str()));

    let resp = client
        .post(format!("{base}/vault/api/v1/dpp/{original_id}/amend"))
        .bearer_auth(&token)
        .json(&serde_json::json!({
            "patch": { "productName": "Corrected Battery" },
            "reason": "Product name restated after supplier re-declaration"
        }))
        .send()
        .await
        .expect("amend failed");
    let status = resp.status();
    let body = resp.text().await.unwrap_or_default();
    assert_eq!(status, 201, "amend should mint a successor: {body}");
    let successor: serde_json::Value = serde_json::from_str(&body).expect("json");
    let successor_id = successor["id"].as_str().expect("successor id").to_owned();
    assert_ne!(successor_id, original_id);

    // ── The scan ────────────────────────────────────────────────────────────
    // The same carrier URL as before, printed on a product that has not changed.
    let resp = client.get(&scan).send().await.expect("public read failed");
    let status = resp.status();
    // 🚨 The response says, at the protocol layer, that the body is not the
    // record that was asked for. A human following a QR code never notices; a
    // client asserting `response.id == requested_id` would, and would be right
    // to. Relative, because this router is mounted at `/vault` by the node and
    // at the root when the vault runs alone.
    let content_location = resp
        .headers()
        .get(reqwest::header::CONTENT_LOCATION)
        .and_then(|v| v.to_str().ok())
        .map(ToOwned::to_owned);
    let served: serde_json::Value = resp.json().await.expect("json");
    assert_eq!(status, 200, "the carrier must not stop working: {served}");
    assert_eq!(
        content_location.as_deref(),
        Some(format!("./{successor_id}").as_str()),
        "a superseded read must name where the record it served actually lives"
    );

    assert_eq!(
        served["id"].as_str(),
        Some(successor_id.as_str()),
        "a scan of the printed carrier lands on the record that is current now"
    );
    assert_eq!(
        served["supersedesId"].as_str(),
        Some(original_id.as_str()),
        "and the document itself names the passport that was scanned, so the pointer \
         is part of something the reader can verify rather than a claim beside it"
    );
    assert_eq!(
        served["productName"].as_str(),
        Some("Corrected Battery"),
        "with the corrected content, which is the whole reason the amendment happened"
    );
    assert_eq!(
        served["status"].as_str(),
        Some("active"),
        "🚨 and `active` is now TRUE of the record being served. It is the \
         successor's own frozen payload, and the successor is published — where \
         before this was the predecessor's publish-time status, describing a \
         passport that had been retired"
    );
    assert!(
        served["publicJwsSignature"]
            .as_str()
            .is_some_and(|s| !s.is_empty()),
        "served with its own proof, so none of the above has to be taken on trust"
    );
}

/// 🚨 A recall reaches the label that was printed before the amendment.
///
/// The passport on the product was amended, and the record that replaced it is
/// suspended. The scan used to answer `200` with the replaced passport, whose
/// signed `status` still reads `active`: the one person holding the withdrawn
/// product was told nothing was wrong. Lifting the suspension brings the
/// successor back, so the answer follows the record and is not a one-way door.
#[tokio::test]
async fn a_suspended_successor_answers_the_carrier_of_the_passport_it_replaced() {
    let (base, _container) = start_db_and_node().await;
    let token = make_jwt("00000000-0000-0000-0000-000000000082");
    let client = reqwest::Client::new();
    let post = |path: String, body: serde_json::Value| {
        let request = client
            .post(format!("{base}/vault/api/v1/dpp{path}"))
            .bearer_auth(&token)
            .json(&body);
        async move {
            let resp = request.send().await.expect("request failed");
            let status = resp.status();
            let body: serde_json::Value = resp.json().await.expect("json");
            assert!(status.is_success(), "{path}: {status} {body}");
            body
        }
    };

    // No GTIN, so the printed carrier is the by-id one.
    let created = post(
        String::new(),
        serde_json::json!({
            "productName": "Recalled Carrier Battery",
            "manufacturer": {"name": "SmokeTestCorp", "address": "Berlin, DE"},
            "materials": [],
        }),
    )
    .await;
    let original = created["id"].as_str().expect("id").to_owned();
    post(format!("/{original}/publish"), serde_json::json!({})).await;
    let amended = post(
        format!("/{original}/amend"),
        serde_json::json!({
            "patch": { "productName": "Corrected Carrier Battery" },
            "reason": "Product name restated after supplier re-declaration"
        }),
    )
    .await;
    let successor = amended["id"].as_str().expect("successor id").to_owned();
    post(
        format!("/{successor}/suspend"),
        serde_json::json!({ "reason": "safety recall" }),
    )
    .await;

    let scan = |id: &str| client.get(format!("{base}/vault/public/dpp/{id}")).send();
    let resp = scan(&original).await.expect("public read failed");
    let status = resp.status();
    let body: serde_json::Value = resp.json().await.expect("json");
    assert_eq!(
        status, 410,
        "the product carrying this label was withdrawn: {body}"
    );
    assert!(
        body["detail"]
            .as_str()
            .is_some_and(|d| d.contains("suspended")),
        "and the answer says so: {body}"
    );

    post(format!("/{successor}/publish"), serde_json::json!({})).await;
    let resp = scan(&original).await.expect("public read failed");
    assert_eq!(resp.status(), 200, "the suspension was lifted");
    let served: serde_json::Value = resp.json().await.expect("json");
    assert_eq!(served["id"].as_str(), Some(successor.as_str()));
}

/// A life status declared at create survives to the record.
///
/// ✅ COMPLIANCE-PIN: Annex XIII point 4(c) of Reg. (EU) 2023/1542, and
/// Art. 77(7) — each operation produces a **new** passport, so a repurposed unit
/// is created as `repurposed` rather than transitioned into it.
///
/// 🚨 This is the property that did not exist. `lifeStatus` is in core's
/// `PROTECTED_PATCH_FIELDS` so `PATCH` refused it; the create body had no field
/// for it; and the handler wrote a literal `None` under a comment saying the
/// value was "set by the life-status transitions", of which there were none. So
/// the field could not be set by any means — the read route served something
/// nothing could fill, and core's consistency rule had nothing to check.
///
/// Asserted through the assembled node rather than on the validator, because the
/// defect was in the *wiring*: the validation would have passed either way.
#[tokio::test]
async fn a_life_status_declared_at_create_reaches_the_stored_passport() {
    let (base, _container) = start_db_and_node().await;
    let token = make_jwt("00000000-0000-0000-0000-000000000081");
    let client = reqwest::Client::new();

    let resp = client
        .post(format!("{base}/vault/api/v1/dpp"))
        .bearer_auth(&token)
        .json(&serde_json::json!({
            "productName": "Second-life Cell",
            "productGroup": "battery",
            "manufacturer": {"name": "SmokeTestCorp", "address": "Berlin, DE"},
            "materials": [],
            "lifeStatus": "repurposed",
        }))
        .send()
        .await
        .expect("create request failed");
    let status = resp.status();
    let created: serde_json::Value = resp.json().await.expect("json");
    assert_eq!(status, 201, "create failed: {created}");
    assert_eq!(
        created["lifeStatus"].as_str(),
        Some("repurposed"),
        "the response must carry what was declared: {created}"
    );

    let id = created["id"].as_str().expect("id");
    let read: serde_json::Value = client
        .get(format!("{base}/vault/api/v1/dpp/{id}"))
        .bearer_auth(&token)
        .send()
        .await
        .expect("read failed")
        .json()
        .await
        .expect("json");
    assert_eq!(
        read["lifeStatus"].as_str(),
        Some("repurposed"),
        "and it must survive the round trip through the database, which is what \
         a hardcoded `None` in the handler broke: {read}"
    );
}

/// A passport cannot be created already waste, and the refusal says why.
///
/// 🚨 `waste` is the one value that happens to a record which continues, and
/// under Art. 77(7)'s second subparagraph it moves responsibility as well.
/// Accepting it at create would record the end of a life this node never saw —
/// no predecessor, no version bump, no transfer.
#[tokio::test]
async fn a_passport_cannot_be_created_already_waste() {
    let (base, _container) = start_db_and_node().await;
    let token = make_jwt("00000000-0000-0000-0000-000000000082");
    let client = reqwest::Client::new();

    let resp = client
        .post(format!("{base}/vault/api/v1/dpp"))
        .bearer_auth(&token)
        .json(&serde_json::json!({
            "productName": "Spent Cell",
            "productGroup": "battery",
            "manufacturer": {"name": "SmokeTestCorp", "address": "Berlin, DE"},
            "materials": [],
            "lifeStatus": "waste",
        }))
        .send()
        .await
        .expect("create request failed");
    let status = resp.status();
    let body = resp.text().await.unwrap_or_default();

    assert_eq!(status, 422, "must be refused: {body}");
    assert!(
        body.contains("transition") && body.contains("Art. 77(7)"),
        "and the refusal has to point at the versioning event that is the right \
         way to record it: {body}"
    );
}

/// The body of a textile draft whose `repairHistoryUrl` — a log of repairs to
/// one specific item, marked as able to hold personal data — has a value.
fn textile_with_a_repair_history(personal_data: Option<serde_json::Value>) -> serde_json::Value {
    let mut body = serde_json::json!({
        "productName": "Organic Cotton Tee",
        "productGroup": "textile",
        "manufacturer": {"name": "SmokeTestCorp", "address": "Berlin, DE"},
        "materials": [],
        "productGroupData": {
            "carbonFootprintKgCo2e": 4.2,
            "careInstructions": "Machine wash cold, line dry",
            "chemicalComplianceStandard": "OEKO-TEX 100",
            "countryOfOrigin": "IT",
            "countryOfRawMaterialOrigin": "IN",
            "disassemblyInstructions": "Remove label and neck tape before recycling",
            "endOfLifeInstructions": "Return to a textile collection point",
            "expectedWashCycles": 50,
            "fibreComposition": [{"fibre": "cotton", "pct": 95}, {"fibre": "elastane", "pct": 5}],
            "microplasticSheddingMgPerWash": 12,
            "productGroup": "textile",
            "productIdentifier": {"gtin": "09506000134369", "scheme": "gs1"},
            "productWeightGrams": 220,
            "recyclabilityClass": "B",
            "recycledContentPct": 30,
            "sparePartsAvailable": false,
            "waterUseLitres": 1800,
            "repairHistoryUrl": "https://repairs.example.com/item/42",
        },
    });
    if let Some(statements) = personal_data {
        body["personalData"] = statements;
    }
    body
}

/// 🚨 ESPR Art. 10(1)(e) forbids *storing* customer personal data in a passport
/// without consent, and a draft is stored. So a field the schema marks as able to
/// hold it is refused on the write that would store it, not left until publish,
/// and the refusal names the field. Create and every later draft update are
/// held to it, and a statement lets the write through.
#[tokio::test]
async fn a_draft_holding_personal_data_without_a_statement_is_refused_on_every_write() {
    let (base, _container) = start_db_and_node().await;
    let token = make_jwt("00000000-0000-0000-0000-000000000084");
    let client = reqwest::Client::new();
    let nothing_held = serde_json::json!({ "repairHistoryUrl": { "held": "nothing" } });

    // Create, with the field filled and no statement.
    let resp = client
        .post(format!("{base}/vault/api/v1/dpp"))
        .bearer_auth(&token)
        .json(&textile_with_a_repair_history(None))
        .send()
        .await
        .expect("create request failed");
    let status = resp.status();
    let body = resp.text().await.unwrap_or_default();
    assert_eq!(status, 422, "must be refused: {body}");
    assert!(
        body.contains("/productGroupData/repairHistoryUrl"),
        "and the refusal names the field: {body}"
    );

    // Create, with the statement.
    let resp = client
        .post(format!("{base}/vault/api/v1/dpp"))
        .bearer_auth(&token)
        .json(&textile_with_a_repair_history(Some(nothing_held.clone())))
        .send()
        .await
        .expect("create request failed");
    assert_eq!(resp.status(), 201, "a stated field is accepted");
    let created: serde_json::Value = resp.json().await.unwrap();
    let id = created["id"].as_str().expect("an id").to_owned();
    assert_eq!(
        created["personalData"], nothing_held,
        "the statement is stored with the draft and served back: {created}"
    );

    // Withdrawing the statement from the draft leaves the content bare: refused.
    let resp = client
        .put(format!("{base}/vault/api/v1/dpp/{id}"))
        .bearer_auth(&token)
        .json(&serde_json::json!({ "personalData": {} }))
        .send()
        .await
        .expect("update request failed");
    let status = resp.status();
    let body = resp.text().await.unwrap_or_default();
    assert_eq!(status, 422, "a draft update is held to it too: {body}");
    assert!(
        body.contains("/productGroupData/repairHistoryUrl"),
        "{body}"
    );

    // Restating it is accepted.
    let resp = client
        .put(format!("{base}/vault/api/v1/dpp/{id}"))
        .bearer_auth(&token)
        .json(&serde_json::json!({ "personalData": nothing_held }))
        .send()
        .await
        .expect("update request failed");
    assert_eq!(resp.status(), 200, "personalData is patchable on a draft");
}

/// 🚨 The reason the records have a store of their own: a published passport is
/// signed, frozen, archived, sealed and copied to the back-up provider, so
/// nothing that reaches any of those can be erased. The content of a record is
/// found in none of them, however the passport is read and whatever it went on
/// to feed.
///
/// Two halves, because each alone can pass by not looking. Every read route and
/// audience is asked for the passport and none returns the content. And every
/// table other than the record's own is searched for it, which covers the
/// archive of past versions, the audit chain, the outboxes and everything a
/// later change adds — a route nobody thought to list cannot hide it.
///
/// A record the passport's statement names, so the statement is in every view
/// that carries it. The *identifier* is meant to appear there; the *content* is
/// not.
#[tokio::test(flavor = "multi_thread")]
async fn a_personal_data_record_is_in_no_view_of_the_passport_and_no_other_table() {
    use dpp_domain::ports::personal_data::PersonalDataPort as _;
    use sqlx::Row as _;

    const MARKER: &str = "accident-report-of-jane-example-7f3a91";

    let (base, pg) = start_db_and_node().await;
    let token = make_jwt("00000000-0000-0000-0000-000000000085");
    let client = reqwest::Client::new();

    // A draft that says nothing is held, to mint the passport; then the record,
    // then the statement naming it.
    let created: serde_json::Value = client
        .post(format!("{base}/vault/api/v1/dpp"))
        .bearer_auth(&token)
        .json(&textile_with_a_repair_history(Some(
            serde_json::json!({ "repairHistoryUrl": { "held": "nothing" } }),
        )))
        .send()
        .await
        .expect("create request failed")
        .json()
        .await
        .unwrap();
    let id = created["id"].as_str().expect("an id").to_owned();

    let store = dpp_dal::pg::PgPersonalDataRepo::new(pg.dal.clone());
    let record = store
        .store(
            dpp_domain::passport::PassportId(id.parse().expect("uuid")),
            "repairHistoryUrl",
            &serde_json::json!({ "report": MARKER }),
        )
        .await
        .expect("the record is held");
    let statement = serde_json::json!({
        "repairHistoryUrl": {
            "held": "outside", "lawfulBasis": "consent", "record": record.as_str()
        }
    });
    let resp = client
        .put(format!("{base}/vault/api/v1/dpp/{id}"))
        .bearer_auth(&token)
        .json(&serde_json::json!({ "personalData": statement }))
        .send()
        .await
        .expect("update request failed");
    assert_eq!(resp.status(), 200);

    let resp = client
        .post(format!("{base}/vault/api/v1/dpp/{id}/publish"))
        .bearer_auth(&token)
        .json(&serde_json::json!({}))
        .send()
        .await
        .expect("publish request failed");
    let status = resp.status();
    let body = resp.text().await.unwrap_or_default();
    assert_eq!(status, 200, "the passport publishes: {body}");

    // Every way of reading the passport, and the audiences above public.
    let jws = issue_repairer_credential(&base, &token, &client).await;
    let evidence = client
        .post(format!("{base}/vault/api/v1/dpp/{id}/evidence"))
        .bearer_auth(&token)
        .json(&serde_json::json!({}))
        .send()
        .await
        .expect("evidence request failed");
    assert_eq!(evidence.status(), 201);

    let reads = vec![
        (
            "public",
            client.get(format!("{base}/vault/public/dpp/{id}")),
        ),
        (
            "authenticated",
            client
                .get(format!("{base}/vault/api/v1/dpp/{id}"))
                .bearer_auth(&token),
        ),
        (
            "credentialed",
            client
                .get(format!("{base}/vault/credential/dpp/{id}"))
                .header("X-DPP-Credential", &jws),
        ),
        (
            "history",
            client
                .get(format!("{base}/vault/api/v1/dpp/{id}/history"))
                .bearer_auth(&token),
        ),
        (
            "versions",
            client
                .get(format!("{base}/vault/api/v1/dpp/{id}/versions"))
                .bearer_auth(&token),
        ),
        (
            "evidence",
            client
                .get(format!("{base}/vault/api/v1/dpp/{id}/evidence"))
                .bearer_auth(&token),
        ),
        (
            "list",
            client
                .get(format!("{base}/vault/api/v1/dpps"))
                .bearer_auth(&token),
        ),
    ];
    let mut served = Vec::new();
    for (name, request) in reads {
        let resp = request.send().await.expect("read request failed");
        assert!(resp.status().is_success(), "{name}: {}", resp.status());
        let text = resp.text().await.unwrap_or_default();
        assert!(
            !text.contains(MARKER),
            "the {name} view carries the content of a record: {text}"
        );
        served.push((name, text));
    }
    assert!(
        served
            .iter()
            .any(|(name, text)| *name == "authenticated" && text.contains(record.as_str())),
        "the statement names the record in the view that serves statements, so the \
         absence above is not an empty read"
    );

    // And no other table holds it. Searched as whole rows, so a column nobody
    // thought of is covered; the record's own table is the control that the
    // search can find it at all.
    let admin = sqlx::PgPool::connect(&pg.admin_url).await.expect("admin");
    let tables = sqlx::query(
        "SELECT table_schema, table_name FROM information_schema.tables
          WHERE table_schema IN ('odal', 'identity') AND table_type = 'BASE TABLE'",
    )
    .fetch_all(&admin)
    .await
    .expect("tables");
    assert!(
        tables.len() > 10,
        "the search covers the schema, not an empty list"
    );
    let mut holding = Vec::new();
    for row in &tables {
        let table = format!(
            "{}.{}",
            row.get::<String, _>("table_schema"),
            row.get::<String, _>("table_name")
        );
        // Names come from the catalogue just read, not from a caller.
        let found: i64 = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
            "SELECT count(*) FROM {table} t WHERE to_jsonb(t.*)::text LIKE '%' || $1 || '%'"
        )))
        .bind(MARKER)
        .fetch_one(&admin)
        .await
        .unwrap_or_else(|e| panic!("search {table}: {e}"));
        if found > 0 {
            holding.push(table);
        }
    }
    assert_eq!(
        holding,
        ["odal.personal_data_record"],
        "the content is held in its own table and in no other"
    );

    // Erasing it changes none of what the passport serves.
    let erased = client
        .delete(format!(
            "{base}/vault/api/v1/personal-data/{}",
            record.as_str()
        ))
        .bearer_auth(&token)
        .send()
        .await
        .expect("erase request failed");
    assert_eq!(erased.status(), 200);
    let public_after = client
        .get(format!("{base}/vault/public/dpp/{id}"))
        .send()
        .await
        .expect("read request failed")
        .text()
        .await
        .unwrap_or_default();
    let authenticated_after = client
        .get(format!("{base}/vault/api/v1/dpp/{id}"))
        .bearer_auth(&token)
        .send()
        .await
        .expect("read request failed")
        .text()
        .await
        .unwrap_or_default();
    for (name, after) in [
        ("public", public_after),
        ("authenticated", authenticated_after),
    ] {
        let before = &served
            .iter()
            .find(|(n, _)| *n == name)
            .expect("read above")
            .1;
        assert_eq!(*before, after, "the {name} view is as it was after erasure");
    }
    let remaining: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM odal.personal_data_record WHERE content IS NOT NULL",
    )
    .fetch_one(&admin)
    .await
    .expect("count");
    assert_eq!(remaining, 0, "and nothing of the content is left");
}

/// The vocabulary belongs to one regulation, so it belongs to one product group.
#[tokio::test]
async fn a_non_battery_passport_may_not_claim_a_battery_life_status() {
    let (base, _container) = start_db_and_node().await;
    let token = make_jwt("00000000-0000-0000-0000-000000000083");
    let client = reqwest::Client::new();

    let resp = client
        .post(format!("{base}/vault/api/v1/dpp"))
        .bearer_auth(&token)
        .json(&serde_json::json!({
            "productName": "A Shirt",
            "productGroup": "textile",
            "manufacturer": {"name": "SmokeTestCorp", "address": "Berlin, DE"},
            "materials": [],
            "lifeStatus": "original",
        }))
        .send()
        .await
        .expect("create request failed");
    let status = resp.status();
    let body = resp.text().await.unwrap_or_default();

    assert_eq!(status, 422, "must be refused: {body}");
    assert!(
        body.contains("2023/1542"),
        "naming the regulation that defines the vocabulary, so an operator can \
         see why their product group has none: {body}"
    );
}

/// A file of exactly the cap attaches through the assembled node, whose own
/// default body limit is 8 MiB. The vault route's raised limit is what admits it.
#[tokio::test(flavor = "multi_thread")]
async fn an_evidence_file_at_the_cap_attaches_through_the_assembled_node() {
    let (base, _container) = start_db_and_node().await;
    let token = make_jwt("00000000-0000-0000-0000-000000000077");
    let client = reqwest::Client::new();

    let created = client
        .post(format!("{base}/vault/api/v1/discard-records"))
        .bearer_auth(&token)
        .json(&serde_json::json!({
            "record": {
                "discardedOn": "2026-08-01",
                "cnCodes": ["420300"],
                "description": "Jackets, unsold season stock",
                "units": {"value": 1240},
                "weight": {"grams": 860500},
                "packagingIncluded": false,
                "treatment": "recycling",
                "receiver": {"name": "Nord Recycling GmbH"}
            },
            "passportIds": [],
        }))
        .send()
        .await
        .expect("the discard reaches the node");
    assert_eq!(
        created.status(),
        201,
        "{}",
        created.text().await.unwrap_or_default()
    );
    let stored: serde_json::Value = created.json().await.expect("the stored record");
    let id = stored["id"].as_str().expect("an id");

    let file = reqwest::multipart::Part::bytes(vec![0u8; dpp_types::EVIDENCE_FILE_MAX_BYTES])
        .file_name("delivery-note.pdf");
    let form = reqwest::multipart::Form::new()
        .text("kind", "deliveryDocumentation")
        .part("file", file);
    let attached = client
        .post(format!("{base}/vault/api/v1/discard-records/{id}/evidence"))
        .bearer_auth(&token)
        .multipart(form)
        .send()
        .await
        .expect("the attachment reaches the node");
    let status = attached.status();
    let body = attached.text().await.unwrap_or_default();
    assert_eq!(status, 201, "{body}");
    let body: serde_json::Value = serde_json::from_str(&body).expect("the attachment");
    assert_eq!(body["sizeBytes"], dpp_types::EVIDENCE_FILE_MAX_BYTES);
}

// ---------------------------------------------------------------------------
// Rotating the node's signing key through the route (requires Docker)
// ---------------------------------------------------------------------------

const ROTATE_ROUTE: &str = "/vault/api/v1/signing-key/rotate";

async fn node_did_document(client: &reqwest::Client, base: &str) -> serde_json::Value {
    client
        .get(format!("{base}/identity/.well-known/did.json"))
        .send()
        .await
        .expect("GET the DID document failed")
        .json()
        .await
        .expect("the DID document must be JSON")
}

/// The proof a published passport carries in its public view.
async fn public_proof(client: &reqwest::Client, base: &str, id: &str) -> String {
    let public: serde_json::Value = client
        .get(format!("{base}/vault/public/dpp/{id}"))
        .send()
        .await
        .expect("public read failed")
        .json()
        .await
        .expect("the public view is JSON");
    public["publicJwsSignature"]
        .as_str()
        .unwrap_or_else(|| panic!("a published passport carries a public proof, got {public}"))
        .to_owned()
}

fn protected_header(jws: &str) -> serde_json::Value {
    let header = jws.split('.').next().expect("a JWS has a header");
    serde_json::from_slice(
        &base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(header)
            .expect("the header is base64url"),
    )
    .expect("the header is JSON")
}

/// The proof names `kid` under `alg`, the document lists that key, and it verifies.
fn assert_proof_verifies_under(
    did_document: &serde_json::Value,
    proof: &str,
    alg: &str,
    kid: &str,
) {
    let header = protected_header(proof);
    assert_eq!(header["alg"], alg, "got {header}");
    assert_eq!(header["kid"], kid, "got {header}");
    let key = dpp_crypto::jws::resolve_verification_key(did_document, proof)
        .unwrap_or_else(|| panic!("the DID document lists no key for {kid}: {did_document}"));
    dpp_crypto::jws::verify_jws(proof, &key).expect("the proof verifies under the listed key");
}

async fn rotate_signing_key(
    client: &reqwest::Client,
    base: &str,
    token: &str,
    body: serde_json::Value,
    idempotency_key: Option<&str>,
) -> reqwest::Response {
    let mut request = client
        .post(format!("{base}{ROTATE_ROUTE}"))
        .bearer_auth(token)
        .json(&body);
    if let Some(key) = idempotency_key {
        request = request.header("Idempotency-Key", key);
    }
    request
        .send()
        .await
        .expect("POST signing-key/rotate failed")
}

async fn generate_evidence_file(
    client: &reqwest::Client,
    base: &str,
    token: &str,
    id: &str,
) -> Vec<u8> {
    let response = client
        .post(format!("{base}/vault/api/v1/dpp/{id}/evidence"))
        .bearer_auth(token)
        .send()
        .await
        .expect("evidence generation failed");
    let status = response.status();
    let record: serde_json::Value = response.json().await.expect("evidence record is JSON");
    assert_eq!(status, 201, "evidence generation failed: {record}");
    serde_json::to_vec(&record["dossier"]).expect("evidence dossier serialises")
}

async fn verify_evidence_file_in_node(
    client: &reqwest::Client,
    base: &str,
    token: &str,
    file: &[u8],
) -> serde_json::Value {
    let response = client
        .post(format!("{base}/vault/api/v1/evidence/verify"))
        .bearer_auth(token)
        .header(reqwest::header::CONTENT_TYPE, "application/json")
        .body(file.to_vec())
        .send()
        .await
        .expect("evidence verification failed");
    let status = response.status();
    let report: serde_json::Value = response.json().await.expect("verification report is JSON");
    assert_eq!(status, 200, "evidence verification failed: {report}");
    report
}

/// Checked without the node, against a copy of its DID document.
fn verify_evidence_file_offline(
    file: &[u8],
    did_document: &serde_json::Value,
) -> dpp_types::evidence::VerificationReport {
    let issuer = dpp_vault::domain::verify::IssuerDocument::Known {
        document: did_document,
        source: "the node's DID document",
    };
    dpp_vault::domain::verify::verify_dossier_json(file, issuer, None)
        .expect("the evidence file is a dossier")
}

fn node_report_all_verified(report: &serde_json::Value) -> bool {
    serde_json::from_value::<dpp_types::evidence::VerificationReport>(report.clone())
        .expect("node response is a verification report")
        .all_verified()
}

fn node_report_has_failed_check(report: &serde_json::Value, name: &str) -> bool {
    let report: dpp_types::evidence::VerificationReport =
        serde_json::from_value(report.clone()).expect("node response is a verification report");
    report
        .checks
        .iter()
        .any(|check| check.name == name && check.status.is_failure())
}

/// A compromise rotation removes the old key from the current DID document.
/// Active public reads keep the old proof until a successor replaces it; inactive
/// records keep their lifecycle state and are inventoried rather than rewritten.
#[tokio::test(flavor = "multi_thread")]
async fn a_compromise_rotation_revokes_the_old_proof_until_a_successor_is_published() {
    let (base, _pg) = start_db_and_node().await;
    let token = make_jwt("00000000-0000-0000-0000-000000000077");
    let client = reqwest::Client::new();

    let original_id = publish_layered_battery(&base, &token, &client).await;
    let suspended_id = publish_layered_battery_record(&base, &token, &client, "LOT-2026-10").await;
    let suspension = client
        .post(format!("{base}/vault/api/v1/dpp/{suspended_id}/suspend"))
        .bearer_auth(&token)
        .json(&serde_json::json!({ "reason": "recall investigation" }))
        .send()
        .await
        .expect("suspending the second passport failed");
    assert_eq!(suspension.status(), 200);
    let suspended_before = client
        .get(format!("{base}/vault/api/v1/dpp/{suspended_id}"))
        .bearer_auth(&token)
        .send()
        .await
        .expect("suspended passport read failed");
    assert_eq!(suspended_before.status(), 200);
    let suspended_before: serde_json::Value = suspended_before
        .json()
        .await
        .expect("suspended passport JSON");
    assert_eq!(suspended_before["status"], "suspended");
    let suspended_old_proof = suspended_before["publicJwsSignature"]
        .as_str()
        .expect("suspended passport retains its published proof")
        .to_owned();

    let original_read = client
        .get(format!("{base}/vault/public/dpp/{original_id}"))
        .send()
        .await
        .expect("initial public read failed");
    assert_eq!(original_read.status(), 200);
    let original_read: serde_json::Value = original_read.json().await.expect("public JSON");
    assert_eq!(original_read["id"], original_id);
    let old_proof = original_read["publicJwsSignature"]
        .as_str()
        .expect("published passport has a public proof")
        .to_owned();
    let old_key_id = protected_header(&old_proof)["kid"]
        .as_str()
        .expect("proof names its signing key")
        .to_owned();
    assert_eq!(
        protected_header(&suspended_old_proof)["kid"],
        old_key_id,
        "the preserved suspended passport was signed by the compromised key"
    );
    let old_document = node_did_document(&client, &base).await;
    assert_proof_verifies_under(&old_document, &old_proof, "EdDSA", &old_key_id);
    assert_proof_verifies_under(&old_document, &suspended_old_proof, "EdDSA", &old_key_id);

    let old_evidence_file = generate_evidence_file(&client, &base, &token, &original_id).await;
    let old_node_report =
        verify_evidence_file_in_node(&client, &base, &token, &old_evidence_file).await;
    assert!(node_report_all_verified(&old_node_report));
    assert!(verify_evidence_file_offline(&old_evidence_file, &old_document).all_verified());

    // This is the operator's compromise rotation action. It is intentionally a
    // distinct mode from routine rotation, which keeps the replaced key valid.
    let rotated_response = rotate_signing_key(
        &client,
        &base,
        &token,
        serde_json::json!({ "compromised": true }),
        None,
    )
    .await;
    let status = rotated_response.status();
    let rotated: serde_json::Value = rotated_response
        .json()
        .await
        .expect("rotation response is JSON");
    assert_eq!(status, 200, "compromise rotation failed: {rotated}");

    let current_document = node_did_document(&client, &base).await;
    let new_key_id = rotated["keyId"].as_str().expect("new key id");
    assert_eq!(current_document["authentication"][0], new_key_id);
    let methods = current_document["verificationMethod"]
        .as_array()
        .expect("DID document methods");
    assert!(
        methods.iter().all(|method| method["id"] != old_key_id),
        "the compromised key is absent from the current DID document: {current_document}"
    );
    assert!(
        dpp_crypto::jws::resolve_verification_key(&current_document, &old_proof).is_none(),
        "offline verification against the current DID cannot resolve the old proof"
    );

    let suspended_after = client
        .get(format!("{base}/vault/api/v1/dpp/{suspended_id}"))
        .bearer_auth(&token)
        .send()
        .await
        .expect("inactive passport read after rotation failed");
    assert_eq!(suspended_after.status(), 200);
    let suspended_after: serde_json::Value = suspended_after
        .json()
        .await
        .expect("suspended passport JSON");
    assert_eq!(suspended_after["status"], "suspended");
    assert_eq!(suspended_after["publicJwsSignature"], suspended_old_proof);
    let suspended_public = client
        .get(format!("{base}/vault/public/dpp/{suspended_id}"))
        .send()
        .await
        .expect("suspended public read failed");
    assert_eq!(suspended_public.status(), 410);

    let inventory = client
        .get(format!("{base}/vault/api/v1/dpps?limit=100"))
        .bearer_auth(&token)
        .send()
        .await
        .expect("all-status inventory request failed");
    assert_eq!(inventory.status(), 200);
    let inventory: serde_json::Value = inventory.json().await.expect("inventory JSON");
    let records = inventory["dpps"].as_array().expect("inventory records");
    assert!(
        records
            .iter()
            .any(|record| { record["id"] == original_id && record["status"] == "active" })
    );
    assert!(
        records
            .iter()
            .any(|record| { record["id"] == suspended_id && record["status"] == "suspended" })
    );

    let still_public = client
        .get(format!("{base}/vault/public/dpp/{original_id}"))
        .send()
        .await
        .expect("public read after key revocation failed");
    assert_eq!(still_public.status(), 200);
    let still_public: serde_json::Value = still_public.json().await.expect("public JSON");
    assert_eq!(still_public["id"], original_id);
    assert_eq!(still_public["status"], "active");
    assert!(
        still_public.get("revoked").is_none(),
        "public reads do not add a revoked marker"
    );
    assert_eq!(still_public["publicJwsSignature"], old_proof);
    let authenticated_read = client
        .get(format!("{base}/vault/api/v1/dpp/{original_id}"))
        .bearer_auth(&token)
        .send()
        .await
        .expect("authenticated predecessor read failed");
    assert_eq!(authenticated_read.status(), 200);
    let authenticated_read: serde_json::Value =
        authenticated_read.json().await.expect("predecessor JSON");
    assert_eq!(authenticated_read["status"], "active");
    assert_eq!(authenticated_read["publicJwsSignature"], old_proof);

    // An old dossier still brings the revoked key along, and every signature in
    // it fits that key. The issuer does not publish the key any more.
    let stale_node_report =
        verify_evidence_file_in_node(&client, &base, &token, &old_evidence_file).await;
    assert!(
        node_report_has_failed_check(&stale_node_report, "issuer_key"),
        "a dossier signed with the revoked key: {stale_node_report}"
    );
    assert!(verify_evidence_file_offline(&old_evidence_file, &current_document).any_failed());

    // A dossier generated now carries the current DID document, which no longer
    // names the key that signed this passport.
    let fresh_evidence_file = generate_evidence_file(&client, &base, &token, &original_id).await;
    let fresh_node_report =
        verify_evidence_file_in_node(&client, &base, &token, &fresh_evidence_file).await;
    assert!(
        !node_report_all_verified(&fresh_node_report),
        "the current DID makes the old passport proof unverifiable: {fresh_node_report}"
    );
    let fresh_offline_report =
        verify_evidence_file_offline(&fresh_evidence_file, &current_document);
    assert!(
        fresh_offline_report.any_failed(),
        "offline verification of the fresh dossier must fail too"
    );
    for name in ["full_view_signature", "public_view_signature"] {
        assert!(
            node_report_has_failed_check(&fresh_node_report, name),
            "node must identify the revoked passport proof as {name}: {fresh_node_report}"
        );
        assert!(
            fresh_offline_report
                .checks
                .iter()
                .any(|check| check.name == name && check.status.is_failure()),
            "offline verifier must identify the revoked passport proof as {name}"
        );
    }

    // Reissue rather than alter the published passport. An empty patch preserves
    // its product content while the ordinary publish path signs the successor.
    let amendment = client
        .post(format!("{base}/vault/api/v1/dpp/{original_id}/amend"))
        .bearer_auth(&token)
        .json(&serde_json::json!({
            "patch": {},
            "reason": "Successor issued after signing-key compromise"
        }))
        .send()
        .await
        .expect("successor publication failed");
    let status = amendment.status();
    let successor: serde_json::Value = amendment.json().await.expect("successor is JSON");
    assert_eq!(status, 201, "successor publication failed: {successor}");
    let successor_id = successor["id"].as_str().expect("successor id").to_owned();
    assert_eq!(successor["supersedesId"], original_id);
    assert_ne!(successor_id, original_id);

    let predecessor = client
        .get(format!("{base}/vault/api/v1/dpp/{original_id}"))
        .bearer_auth(&token)
        .send()
        .await
        .expect("predecessor read failed");
    assert_eq!(predecessor.status(), 200);
    let predecessor: serde_json::Value = predecessor.json().await.expect("predecessor JSON");
    assert_eq!(predecessor["status"], "superseded");
    assert_eq!(predecessor["publicJwsSignature"], old_proof);

    let successor_read = client
        .get(format!("{base}/vault/public/dpp/{original_id}"))
        .send()
        .await
        .expect("public successor read failed");
    assert_eq!(successor_read.status(), 200);
    assert_eq!(
        successor_read
            .headers()
            .get(reqwest::header::CONTENT_LOCATION)
            .and_then(|value| value.to_str().ok()),
        Some(format!("./{successor_id}").as_str())
    );
    let successor_read: serde_json::Value = successor_read.json().await.expect("successor JSON");
    assert_eq!(successor_read["id"], successor_id);
    assert_eq!(successor_read["supersedesId"], original_id);
    assert_proof_verifies_under(
        &current_document,
        successor_read["publicJwsSignature"]
            .as_str()
            .expect("successor public proof"),
        "EdDSA",
        new_key_id,
    );

    let successor_evidence_file =
        generate_evidence_file(&client, &base, &token, &successor_id).await;
    let successor_node_report =
        verify_evidence_file_in_node(&client, &base, &token, &successor_evidence_file).await;
    assert!(node_report_all_verified(&successor_node_report));

    let final_document = node_did_document(&client, &base).await;
    assert!(verify_evidence_file_offline(&successor_evidence_file, &final_document).all_verified());
    assert!(
        final_document["verificationMethod"]
            .as_array()
            .expect("final DID methods")
            .iter()
            .all(|method| method["id"] != old_key_id),
        "publishing a successor does not restore the revoked key"
    );

    // The successor changes nothing for the two old files: the revoked key signed
    // the old passport, whichever document the file brings along.
    let stale_after_successor =
        verify_evidence_file_in_node(&client, &base, &token, &old_evidence_file).await;
    assert!(node_report_has_failed_check(
        &stale_after_successor,
        "issuer_key"
    ));
    assert!(verify_evidence_file_offline(&old_evidence_file, &final_document).any_failed());
    let fresh_after_successor =
        verify_evidence_file_in_node(&client, &base, &token, &fresh_evidence_file).await;
    assert!(!node_report_all_verified(&fresh_after_successor));
    assert!(verify_evidence_file_offline(&fresh_evidence_file, &final_document).any_failed());
}

/// A node that published one passport under its Ed25519 key and was then rotated
/// to the requested EC algorithm through the route.
struct RotatedNode {
    base: String,
    token: String,
    client: reqwest::Client,
    published_before: String,
    rotated: serde_json::Value,
    _pg: TestPg,
}

async fn a_node_rotated_to(algorithm: dpp_crypto::jws::KeyAlgorithm) -> RotatedNode {
    let (base, pg) = start_db_and_node().await;
    let token = make_jwt("00000000-0000-0000-0000-000000000077");
    let client = reqwest::Client::new();

    let published_before = publish_layered_battery(&base, &token, &client).await;
    let resp = rotate_signing_key(
        &client,
        &base,
        &token,
        serde_json::json!({ "algorithm": algorithm.jose_alg() }),
        None,
    )
    .await;
    assert_eq!(resp.status(), 200);
    let rotated = resp.json().await.expect("the rotation answers JSON");
    RotatedNode {
        base,
        token,
        client,
        published_before,
        rotated,
        _pg: pg,
    }
}

async fn assert_rotation_publishes_both_key_shapes(
    algorithm: dpp_crypto::jws::KeyAlgorithm,
    curve: &str,
) {
    let node = a_node_rotated_to(algorithm).await;

    assert_eq!(
        node.rotated["algorithm"],
        algorithm.jose_alg(),
        "{}",
        node.rotated
    );
    assert_eq!(
        node.rotated["previousAlgorithm"], "EdDSA",
        "{}",
        node.rotated
    );
    assert_eq!(node.rotated["keyStoreHoldsEcKey"], true, "{}", node.rotated);

    let document = node_did_document(&node.client, &node.base).await;
    let methods = document["verificationMethod"].as_array().expect("methods");
    assert_eq!(
        methods.len(),
        2,
        "the new key and the one it replaced: {document}"
    );
    let shape_of = |id: &serde_json::Value| {
        let method = methods
            .iter()
            .find(|method| &method["id"] == id)
            .unwrap_or_else(|| panic!("the document does not list {id}: {document}"));
        (
            method["publicKeyJwk"]["kty"]
                .as_str()
                .unwrap_or("")
                .to_owned(),
            method["publicKeyJwk"]["crv"]
                .as_str()
                .unwrap_or("")
                .to_owned(),
        )
    };
    assert_eq!(
        shape_of(&node.rotated["keyId"]),
        ("EC".to_owned(), curve.to_owned())
    );
    assert_eq!(
        shape_of(&node.rotated["previousKeyId"]),
        ("OKP".to_owned(), "Ed25519".to_owned())
    );
}

async fn assert_passport_published_before_rotation_still_verifies(
    algorithm: dpp_crypto::jws::KeyAlgorithm,
) {
    let node = a_node_rotated_to(algorithm).await;
    let proof = public_proof(&node.client, &node.base, &node.published_before).await;
    let document = node_did_document(&node.client, &node.base).await;

    assert_proof_verifies_under(
        &document,
        &proof,
        "EdDSA",
        node.rotated["previousKeyId"].as_str().expect("a key id"),
    );
}

async fn assert_passport_published_after_rotation_uses_new_algorithm(
    algorithm: dpp_crypto::jws::KeyAlgorithm,
) {
    let node = a_node_rotated_to(algorithm).await;
    let after = publish_battery(
        &node.client,
        &node.base,
        &node.token,
        "09506000134369",
        "Published After The Rotation",
        None,
    )
    .await;
    let proof = public_proof(&node.client, &node.base, &after).await;
    let document = node_did_document(&node.client, &node.base).await;

    assert_proof_verifies_under(
        &document,
        &proof,
        algorithm.jose_alg(),
        node.rotated["keyId"].as_str().expect("a key id"),
    );
}

/// An operator rotates the node to ES256 through the route, and the DID document
/// then lists both keys, each in its own JWK shape.
#[tokio::test(flavor = "multi_thread")]
async fn rotating_to_es256_through_the_route_leaves_a_did_document_listing_both_keys_each_in_its_own_jwk_shape()
 {
    assert_rotation_publishes_both_key_shapes(dpp_crypto::jws::KeyAlgorithm::EcdsaP256, "P-256")
        .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_passport_published_before_a_rotation_to_es256_still_verifies_after_it() {
    assert_passport_published_before_rotation_still_verifies(
        dpp_crypto::jws::KeyAlgorithm::EcdsaP256,
    )
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_passport_published_after_a_rotation_to_es256_is_signed_es256_and_verifies() {
    assert_passport_published_after_rotation_uses_new_algorithm(
        dpp_crypto::jws::KeyAlgorithm::EcdsaP256,
    )
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn rotating_to_es384_through_the_route_leaves_a_did_document_listing_both_key_shapes() {
    assert_rotation_publishes_both_key_shapes(dpp_crypto::jws::KeyAlgorithm::EcdsaP384, "P-384")
        .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn rotating_to_es512_through_the_route_leaves_a_did_document_listing_both_key_shapes() {
    assert_rotation_publishes_both_key_shapes(dpp_crypto::jws::KeyAlgorithm::EcdsaP521, "P-521")
        .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_passport_published_before_a_rotation_to_es384_still_verifies_after_it() {
    assert_passport_published_before_rotation_still_verifies(
        dpp_crypto::jws::KeyAlgorithm::EcdsaP384,
    )
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_passport_published_before_a_rotation_to_es512_still_verifies_after_it() {
    assert_passport_published_before_rotation_still_verifies(
        dpp_crypto::jws::KeyAlgorithm::EcdsaP521,
    )
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_passport_published_after_a_rotation_to_es384_is_signed_es384_and_verifies() {
    assert_passport_published_after_rotation_uses_new_algorithm(
        dpp_crypto::jws::KeyAlgorithm::EcdsaP384,
    )
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_passport_published_after_a_rotation_to_es512_is_signed_es512_and_verifies() {
    assert_passport_published_after_rotation_uses_new_algorithm(
        dpp_crypto::jws::KeyAlgorithm::EcdsaP521,
    )
    .await;
}

/// A rotation that names no algorithm gives an Ed25519 node an Ed25519 successor:
/// ES256 is chosen, never arrived at.
#[tokio::test(flavor = "multi_thread")]
async fn a_rotation_naming_no_algorithm_leaves_an_ed25519_node_on_ed25519() {
    let (base, _pg) = start_db_and_node().await;
    let token = make_jwt("00000000-0000-0000-0000-000000000076");
    let client = reqwest::Client::new();

    let resp = rotate_signing_key(&client, &base, &token, serde_json::json!({}), None).await;

    assert_eq!(resp.status(), 200);
    let rotated: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(rotated["algorithm"], "EdDSA", "{rotated}");
    assert_eq!(rotated["keyStoreHoldsEcKey"], false, "{rotated}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_key_that_is_not_admin_cannot_rotate_the_signing_key() {
    let (base, _pg) = start_db_and_node().await;
    let client = reqwest::Client::new();
    let before = node_did_document(&client, &base).await;

    for scope in ["read", "write"] {
        let token = make_jwt_scoped("00000000-0000-0000-0000-000000000075", scope);
        let resp = rotate_signing_key(
            &client,
            &base,
            &token,
            serde_json::json!({ "algorithm": "ES256" }),
            None,
        )
        .await;
        assert_eq!(resp.status(), 403, "a {scope} key");
    }

    let unauthenticated = client
        .post(format!("{base}{ROTATE_ROUTE}"))
        .json(&serde_json::json!({}))
        .send()
        .await
        .expect("request failed");
    assert_eq!(unauthenticated.status(), 401);
    assert_eq!(
        node_did_document(&client, &base).await,
        before,
        "a refused rotation rotates nothing"
    );
}

/// A name the crypto library does not offer is still refused, with no rotation.
#[tokio::test(flavor = "multi_thread")]
async fn an_algorithm_the_node_does_not_offer_is_422_and_the_signing_key_is_unchanged() {
    let (base, _pg) = start_db_and_node().await;
    let token = make_jwt("00000000-0000-0000-0000-000000000075");
    let client = reqwest::Client::new();
    let before = node_did_document(&client, &base).await;

    for refused in ["RS256", "ES256K"] {
        let response = rotate_signing_key(
            &client,
            &base,
            &token,
            serde_json::json!({ "algorithm": refused }),
            None,
        )
        .await;
        assert_eq!(response.status(), 422, "{refused}");
        let problem: serde_json::Value = response.json().await.expect("a problem document");
        assert!(
            problem["detail"]
                .as_str()
                .is_some_and(|detail| detail.contains(refused) && detail.contains("ES384")),
            "the problem names the rejected and offered algorithms: {problem}"
        );
    }

    assert_eq!(
        node_did_document(&client, &base).await,
        before,
        "a refused algorithm rotates nothing"
    );
}

/// A lost amend answer is recoverable: the same key returns the first successor
/// rather than trying to amend the now-superseded predecessor again.
#[tokio::test(flavor = "multi_thread")]
async fn a_retried_amend_under_the_same_idempotency_key_returns_the_same_successor() {
    let pg = start_pg().await;
    let base = start_node_with_idempotency(pg.dal.clone()).await;
    let token = make_jwt("00000000-0000-0000-0000-000000000082");
    let client = reqwest::Client::new();

    let created = client
        .post(format!("{base}/vault/api/v1/dpp"))
        .bearer_auth(&token)
        .json(&serde_json::json!({
            "productName": "Retry-safe battery",
            "manufacturer": {"name": "SmokeTestCorp", "address": "Berlin, DE"},
            "materials": [],
        }))
        .send()
        .await
        .expect("create request failed");
    let status = created.status();
    let created: serde_json::Value = created.json().await.expect("created passport JSON");
    assert_eq!(status, 201, "create failed: {created}");
    let original_id = created["id"].as_str().expect("original passport id");

    let published = client
        .post(format!("{base}/vault/api/v1/dpp/{original_id}/publish"))
        .bearer_auth(&token)
        .json(&serde_json::json!({}))
        .send()
        .await
        .expect("publish request failed");
    let status = published.status();
    let published_body = published.text().await.unwrap_or_default();
    assert_eq!(status, 200, "publish failed: {published_body}");

    let amend_url = format!("{base}/vault/api/v1/dpp/{original_id}/amend");
    let body = br#"{"patch":{"productName":"Retry-safe successor"}}"#;
    let first = client
        .post(&amend_url)
        .bearer_auth(&token)
        .header("Idempotency-Key", "amend-once")
        .header(reqwest::header::CONTENT_TYPE, "application/json")
        .body(body.to_vec())
        .send()
        .await
        .expect("first amend request failed");
    let status = first.status();
    let first: serde_json::Value = first.json().await.expect("first successor JSON");
    assert_eq!(status, 201, "first amend failed: {first}");
    let successor_id = first["id"].as_str().expect("successor id").to_owned();

    let replay = client
        .post(&amend_url)
        .bearer_auth(&token)
        .header("Idempotency-Key", "amend-once")
        .header(reqwest::header::CONTENT_TYPE, "application/json")
        .body(body.to_vec())
        .send()
        .await
        .expect("amend retry failed");
    assert_eq!(replay.status(), 201, "retry must return the first outcome");
    assert_eq!(
        replay
            .headers()
            .get("idempotency-replayed")
            .and_then(|value| value.to_str().ok()),
        Some("true"),
        "the response identifies a replay"
    );
    let replay: serde_json::Value = replay.json().await.expect("replayed successor JSON");
    assert_eq!(
        replay["id"].as_str(),
        Some(successor_id.as_str()),
        "a retry returns the successor created by the first amend"
    );
}

/// A rotation cannot be undone: each key it archives stays published. A client that
/// retries a request whose answer it lost, under the same `Idempotency-Key`, must
/// get that answer again, and not a second rotation.
#[tokio::test(flavor = "multi_thread")]
async fn a_retried_rotation_under_the_same_idempotency_key_rotates_once() {
    let pg = start_pg().await;
    let base = start_node_with_idempotency(pg.dal.clone()).await;
    let token = make_jwt("00000000-0000-0000-0000-000000000073");
    let client = reqwest::Client::new();
    let body = serde_json::json!({ "algorithm": "ES256" });

    let first = rotate_signing_key(&client, &base, &token, body.clone(), Some("rotate-once")).await;
    assert_eq!(first.status(), 200);
    let first: serde_json::Value = first.json().await.unwrap();
    let retry = rotate_signing_key(&client, &base, &token, body, Some("rotate-once")).await;
    assert_eq!(retry.status(), 200);
    let retry: serde_json::Value = retry.json().await.unwrap();

    assert_eq!(retry, first, "the retry is answered with the first answer");
    let document = node_did_document(&client, &base).await;
    assert_eq!(
        document["verificationMethod"].as_array().map(Vec::len),
        Some(2),
        "one rotation, so the new key and the one it replaced: {document}"
    );
}

/// Two successive EC rotations preserve every published key and the passports
/// signed under each one.
#[tokio::test(flavor = "multi_thread")]
async fn rotating_through_es384_and_es512_keeps_each_passport_verifiable() {
    let (base, _pg) = start_db_and_node().await;
    let token = make_jwt("00000000-0000-0000-0000-000000000074");
    let client = reqwest::Client::new();
    let ed25519_id = publish_layered_battery(&base, &token, &client).await;
    let ed25519_proof = public_proof(&client, &base, &ed25519_id).await;

    let p384_response = rotate_signing_key(
        &client,
        &base,
        &token,
        serde_json::json!({ "algorithm": "ES384" }),
        None,
    )
    .await;
    assert_eq!(p384_response.status(), 200);
    let p384_rotation: serde_json::Value = p384_response.json().await.expect("P-384 rotation");
    assert_eq!(p384_rotation["algorithm"], "ES384", "{p384_rotation}");

    let p384_id = publish_battery(
        &client,
        &base,
        &token,
        "09506000133362",
        "P-384 battery",
        None,
    )
    .await;
    let p384_proof = public_proof(&client, &base, &p384_id).await;

    let p521_response = rotate_signing_key(
        &client,
        &base,
        &token,
        serde_json::json!({ "algorithm": "ES512" }),
        None,
    )
    .await;
    assert_eq!(p521_response.status(), 200);
    let p521_rotation: serde_json::Value = p521_response.json().await.expect("P-521 rotation");
    assert_eq!(p521_rotation["algorithm"], "ES512", "{p521_rotation}");
    assert_eq!(p384_rotation["keyId"], p521_rotation["previousKeyId"]);

    let p521_id = publish_battery(
        &client,
        &base,
        &token,
        "09506000132372",
        "P-521 battery",
        None,
    )
    .await;
    let p521_proof = public_proof(&client, &base, &p521_id).await;
    let document = node_did_document(&client, &base).await;
    let methods = document["verificationMethod"].as_array().expect("methods");
    assert_eq!(methods.len(), 3, "the current key and both replaced keys");
    let curves: Vec<(&str, &str)> = methods
        .iter()
        .map(|method| {
            let jwk = &method["publicKeyJwk"];
            (
                jwk["kty"].as_str().unwrap_or(""),
                jwk["crv"].as_str().unwrap_or(""),
            )
        })
        .collect();
    assert!(curves.contains(&("OKP", "Ed25519")), "{curves:?}");
    assert!(curves.contains(&("EC", "P-384")), "{curves:?}");
    assert!(curves.contains(&("EC", "P-521")), "{curves:?}");

    assert_proof_verifies_under(
        &document,
        &ed25519_proof,
        "EdDSA",
        p384_rotation["previousKeyId"].as_str().expect("old key id"),
    );
    assert_proof_verifies_under(
        &document,
        &p384_proof,
        "ES384",
        p521_rotation["previousKeyId"]
            .as_str()
            .expect("P-384 key id"),
    );
    assert_proof_verifies_under(
        &document,
        &p521_proof,
        "ES512",
        p521_rotation["keyId"].as_str().expect("P-521 key id"),
    );
}

// ---------------------------------------------------------------------------
// One request id, and what never reaches a log line
// ---------------------------------------------------------------------------

/// Every log line written on this thread while the guard lives, as the node
/// writes them at `LOG_LEVEL=trace`. A test using it keeps the default
/// current-thread runtime, so that the node it starts logs on this thread too.
#[derive(Clone, Default)]
struct Logs(Arc<std::sync::Mutex<Vec<u8>>>);

impl std::io::Write for Logs {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for Logs {
    type Writer = Self;

    fn make_writer(&'a self) -> Self {
        self.clone()
    }
}

impl Logs {
    fn capture() -> (Self, tracing::subscriber::DefaultGuard) {
        let logs = Self::default();
        let subscriber = tracing_subscriber::fmt()
            .json()
            .with_env_filter(tracing_subscriber::EnvFilter::new("trace"))
            .with_writer(logs.clone())
            .finish();
        (logs, tracing::subscriber::set_default(subscriber))
    }

    fn text(&self) -> String {
        String::from_utf8(self.0.lock().unwrap().clone()).expect("UTF-8")
    }
}

const TRACE_ID: &str = "4bf92f3577b34da6a3ce929d0e0e4736";

fn traceparent() -> String {
    format!("00-{TRACE_ID}-00f067aa0ba902b7-01")
}

#[tokio::test]
async fn a_callers_trace_id_is_on_every_log_line_of_its_request_and_on_the_answer() {
    let (base, _pg) = start_db_and_node().await;
    let token = make_jwt("00000000-0000-0000-0000-000000000101");
    let client = reqwest::Client::new();
    let (logs, guard) = Logs::capture();

    let created = client
        .post(format!("{base}/vault/api/v1/dpp"))
        .bearer_auth(&token)
        .header("traceparent", traceparent())
        .json(&serde_json::json!({
            "productName": "Traced Battery",
            "manufacturer": {"name": "TraceCorp", "address": "Berlin, DE"},
        }))
        .send()
        .await
        .expect("create request failed");
    assert_eq!(created.status(), 201);
    assert_eq!(created.headers()["x-request-id"], TRACE_ID);
    let created: serde_json::Value = created.json().await.expect("JSON");
    let id = created["id"].as_str().expect("an id");

    let published = client
        .post(format!("{base}/vault/api/v1/dpp/{id}/publish"))
        .bearer_auth(&token)
        .header("traceparent", traceparent())
        .send()
        .await
        .expect("publish request failed");
    assert_eq!(published.status(), 200);
    assert_eq!(published.headers()["x-request-id"], TRACE_ID);
    drop(guard);

    // What the node and the libraries it serves with wrote. The test's own
    // client logs on this thread too, outside any request.
    let mut queries = 0;
    let mut served = 0;
    for line in logs.text().lines() {
        let line: serde_json::Value = serde_json::from_str(line).expect("JSON");
        let target = line["target"].as_str().expect("a target");
        match target {
            "sqlx::query" => queries += 1,
            _ if target.starts_with("tower_http") => served += 1,
            _ if target.starts_with("dpp_") => {}
            _ => continue,
        }
        let ids: Vec<&str> = line["spans"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|span| span["request_id"].as_str())
            .collect();
        assert_eq!(ids, [TRACE_ID], "{line}");
    }
    assert!(
        queries > 0,
        "no statement was logged, so nothing was checked"
    );
    assert!(served > 0, "no request was logged, so nothing was checked");
}

/// What a webhook receiver was sent: the event and `X-Odal-Request-Id`.
type Delivered = Arc<std::sync::Mutex<Vec<(String, Option<String>)>>>;

/// Subscribe a receiver to every event, and answer where it records them.
async fn subscribe_a_receiver(dal: PgDal) -> Delivered {
    use dpp_types::{CreateWebhookRequest, WebhookSubscriptionStore as _};

    let delivered = Delivered::default();
    let seen = delivered.clone();
    let app = axum::Router::new().route(
        "/hook",
        axum::routing::post(move |headers: axum::http::HeaderMap| async move {
            let header = |name: &str| {
                headers
                    .get(name)
                    .and_then(|v| v.to_str().ok())
                    .map(str::to_owned)
            };
            seen.lock().unwrap().push((
                header("x-odal-event").unwrap_or_default(),
                header("x-odal-request-id"),
            ));
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind a receiver");
    let url = format!("http://{}/hook", listener.local_addr().expect("address"));
    tokio::spawn(async move { axum::serve(listener, app).await.expect("receiver") });
    PgWebhookRepo::new(dal)
        .create(
            &CreateWebhookRequest {
                url,
                events: vec!["*".into()],
                description: None,
            },
            &format!("whsec_{}", uuid::Uuid::now_v7().simple()),
        )
        .await
        .expect("subscribe");
    delivered
}

/// Send every due delivery, as the node's drain does.
async fn drain_webhooks(dal: PgDal) {
    let outbox: Arc<dyn dpp_types::WebhookOutbox> = Arc::new(PgWebhookRepo::new(dal));
    dpp_node::infra::webhook_drain::drain_once(
        &outbox,
        &dpp_node::infra::webhook_drain::delivery_client(),
        500,
        true,
        &tokio_util::sync::CancellationToken::new(),
    )
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_webhook_delivery_carries_the_id_of_the_request_that_caused_it() {
    let (base, pg) = start_db_and_node().await;
    let token = make_jwt("00000000-0000-0000-0000-000000000102");
    let client = reqwest::Client::new();
    let delivered = subscribe_a_receiver(pg.dal.clone()).await;

    let created: serde_json::Value = client
        .post(format!("{base}/vault/api/v1/dpp"))
        .bearer_auth(&token)
        .header("traceparent", traceparent())
        .json(&serde_json::json!({
            "productName": "Traced Battery",
            "manufacturer": {"name": "TraceCorp", "address": "Berlin, DE"},
        }))
        .send()
        .await
        .expect("create request failed")
        .json()
        .await
        .expect("JSON");
    let id = created["id"].as_str().expect("an id");
    let published = client
        .post(format!("{base}/vault/api/v1/dpp/{id}/publish"))
        .bearer_auth(&token)
        .header("x-request-id", "publish-1")
        .send()
        .await
        .expect("publish request failed");
    assert_eq!(published.status(), 200);

    drain_webhooks(pg.dal.clone()).await;
    let got = delivered.lock().unwrap().clone();
    let id_of = |event: &str| {
        got.iter()
            .find(|(sent, _)| sent == event)
            .unwrap_or_else(|| panic!("no {event} in {got:?}"))
            .1
            .clone()
    };
    assert_eq!(id_of("dpp.passport.created").as_deref(), Some(TRACE_ID));
    assert_eq!(
        id_of("dpp.passport.published").as_deref(),
        Some("publish-1")
    );

    // An import creates its passports through further requests to the vault, and
    // those are still the upload's doing.
    delivered.lock().unwrap().clear();
    let template = client
        .get(format!("{base}/integrator/api/v1/templates/battery-ev"))
        .send()
        .await
        .expect("template request failed")
        .text()
        .await
        .expect("template is text");
    let file = reqwest::multipart::Part::text(template).file_name("battery.csv");
    let imported = client
        .post(format!("{base}/integrator/api/v1/import/battery-ev"))
        .bearer_auth(&token)
        .header("x-request-id", "import-1")
        .multipart(reqwest::multipart::Form::new().part("file", file))
        .send()
        .await
        .expect("import request failed");
    assert_eq!(imported.status(), 200);

    drain_webhooks(pg.dal.clone()).await;
    let got = delivered.lock().unwrap().clone();
    let mut events: Vec<&str> = got.iter().map(|(event, _)| event.as_str()).collect();
    events.sort_unstable();
    assert_eq!(events, ["dpp.import.completed", "dpp.passport.created"]);
    assert!(
        got.iter().all(|(_, id)| id.as_deref() == Some("import-1")),
        "{got:?}"
    );
}

/// Drives the routes that take a passport, a secret or personal data, and fails
/// if any of it is written to the log, refused requests included.
#[tokio::test]
async fn no_passport_body_token_or_credential_reaches_a_log_line() {
    let (base, _pg) = start_db_and_node().await;
    let token = make_jwt("00000000-0000-0000-0000-000000000103");
    let client = reqwest::Client::new();
    let create = format!("{base}/vault/api/v1/dpp");
    // A key of the node's own, made and then used.
    let key: serde_json::Value = client
        .post(format!("{base}/vault/api/v1/api-keys"))
        .bearer_auth(&token)
        .json(&serde_json::json!({"name": "leak-check", "scope": "admin"}))
        .send()
        .await
        .expect("key request failed")
        .json()
        .await
        .expect("JSON");
    let key = key["secret"]
        .as_str()
        .expect("the secret, shown once")
        .to_owned();
    let credential = issue_repairer_credential(&base, &token, &client).await;

    let (logs, guard) = Logs::capture();
    let body = serde_json::json!({
        "productName": "secret-product-name",
        "manufacturer": {"name": "secret-manufacturer", "address": "secret-address"},
    });
    let created: serde_json::Value = client
        .post(&create)
        .bearer_auth(&token)
        .json(&body)
        .send()
        .await
        .expect("create request failed")
        .json()
        .await
        .expect("JSON");
    let id = created["id"].as_str().expect("an id");
    let publish = client
        .post(format!("{base}/vault/api/v1/dpp/{id}/publish"))
        .bearer_auth(&token)
        .send()
        .await
        .expect("publish request failed");
    assert_eq!(publish.status(), 200);
    // Refused: a body that is not a passport, and one that is not JSON.
    for refused in [
        r#"{"productName": ["secret-refused-value"]}"#,
        r#"{"productName": "secret-broken-json"#,
    ] {
        let response = client
            .post(&create)
            .bearer_auth(&token)
            .header("content-type", "application/json")
            .body(refused)
            .send()
            .await
            .expect("request failed");
        assert!(response.status().is_client_error());
    }
    let mistyped_key = format!("odal_sk_{}", uuid::Uuid::now_v7().simple());
    for bearer in [
        key.as_str(),
        "secretbearer-of-another-system",
        mistyped_key.as_str(),
    ] {
        client
            .get(format!("{base}/vault/api/v1/dpps"))
            .bearer_auth(bearer)
            .send()
            .await
            .expect("request failed");
    }
    for presented in [credential.as_str(), "secret-credential-that-is-none"] {
        client
            .get(format!("{base}/vault/credential/dpp/{id}"))
            .header("X-DPP-Credential", presented)
            .send()
            .await
            .expect("request failed");
    }
    // Personal data, held beside a draft whose marked field it relates to.
    let textile: serde_json::Value = client
        .post(&create)
        .bearer_auth(&token)
        .json(&serde_json::json!({
            "productName": "Leak-check Tee",
            "personalData": {"repairHistoryUrl": {"held": "nothing"}},
            "productGroup": "textile",
            "manufacturer": {"name": "TeeCorp", "address": "Berlin, DE"},
            "productGroupData": {
                "carbonFootprintKgCo2e": 4.2,
                "careInstructions": "Machine wash cold",
                "chemicalComplianceStandard": "OEKO-TEX 100",
                "countryOfOrigin": "IT",
                "countryOfRawMaterialOrigin": "IN",
                "disassemblyInstructions": "Remove the label before recycling",
                "endOfLifeInstructions": "Return to a textile collection point",
                "expectedWashCycles": 50,
                "fibreComposition": [{"fibre": "cotton", "pct": 100}],
                "microplasticSheddingMgPerWash": 12,
                "productGroup": "textile",
                "productIdentifier": {"gtin": "09506000134369", "scheme": "gs1"},
                "productWeightGrams": 220,
                "recyclabilityClass": "B",
                "recycledContentPct": 30,
                "repairHistoryUrl": "https://repairs.example.com/item/secret-item",
                "sparePartsAvailable": false,
                "waterUseLitres": 1800,
            },
        }))
        .send()
        .await
        .expect("textile create failed")
        .json()
        .await
        .expect("JSON");
    let textile_id = textile["id"]
        .as_str()
        .unwrap_or_else(|| panic!("no textile draft: {textile}"));
    let held = client
        .post(format!(
            "{base}/vault/api/v1/dpp/{textile_id}/personal-data"
        ))
        .bearer_auth(&token)
        .json(&serde_json::json!({
            "field": "repairHistoryUrl",
            "content": {"owner": "secret-personal-data"},
        }))
        .send()
        .await
        .expect("personal data request failed");
    assert_eq!(held.status(), 201);
    client
        .get(format!("{base}/vault/api/v1/dpps"))
        .basic_auth("admin", Some("secret-admin-password"))
        .send()
        .await
        .expect("request failed");
    // In a query and a path, where a caller can put anything.
    for path in [
        format!("{base}/vault/api/v1/dpps?token=secret-in-a-query"),
        format!("{base}/vault/api/v1/secret-in-a-path"),
    ] {
        client.get(path).send().await.expect("request failed");
    }
    drop(guard);

    let text = logs.text();
    assert!(text.contains("sqlx::query"), "nothing was captured");
    // A key's lookup prefix is logged; the rest of it never is.
    let past_the_prefix = &key["odal_sk_".len() + 4..];
    for (n, secret) in [
        "secret-product-name",
        "secret-manufacturer",
        "secret-address",
        "secret-refused-value",
        "secret-broken-json",
        &token,
        past_the_prefix,
        "secretbearer",
        &mistyped_key["odal_sk_".len() + 4..],
        &credential,
        "secret-credential",
        "secret-in-a-query",
        "secret-in-a-path",
        "secret-item",
        "secret-personal-data",
        "secret-admin-password",
        // `admin:secret-admin-password`, as a Basic credential carries it.
        "YWRtaW46c2VjcmV0LWFkbWluLXBhc3N3b3Jk",
    ]
    .into_iter()
    .enumerate()
    {
        let line = text.lines().find(|line| line.contains(secret));
        assert_eq!(line, None, "entry {n} of this list reached a log line");
    }
}
