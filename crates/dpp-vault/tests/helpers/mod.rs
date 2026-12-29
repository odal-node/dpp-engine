//! Shared test helpers for integration tests.
//!
//! Compiled only when the `integration-tests` feature is enabled.

#![cfg(feature = "integration-tests")]
// Each integration-test binary `mod helpers;`-includes this whole module but uses
// only a subset, so per-binary dead_code warnings are expected and not real debt.
#![allow(dead_code)]

pub mod response_contract;

use std::sync::Arc;

use async_trait::async_trait;
use base64::Engine;

use dpp_dal::pg::{
    PgApiKeyRepo, PgAuditRepo, PgDal, PgEvidenceDossierRepo, PgNodeSignalRepo,
    PgOperatorConfigRepo, PgPassportRepo, PgPassportVersionRepo, PgRegistryIdentityRepo,
    PgRegistrySyncRepo, PgRegistryTransferRepo, PgScanTelemetryRepo, PgSealOutboxRepo,
    PgTransferRepo, PgWebhookRepo,
};
use dpp_dal::test_harness::temp_keystore_passphrase;
use dpp_domain::{
    DppError, GhostBackup, GhostRegistrySync, PassthroughRegistry,
    credential::{PassportCredential, PassportCredentialSubject, SignedCredential},
    passport::PassportId,
    ports::identity::IdentityPort,
};
use dpp_types::auth::{AuthContext, AuthError, AuthProvider};
use dpp_vault::{
    domain::{
        api_key_service::ApiKeyService,
        operator_service::OperatorService,
        registry_identity_service::RegistryIdentityService,
        service::{OperatorIdentity, PassportService},
        webhook_service::WebhookService,
    },
    router,
    state::{AppState, DbPing},
};

// ---------------------------------------------------------------------------
// Test auth provider
// ---------------------------------------------------------------------------

/// Test-only auth provider: accepts the unsigned dev JWTs minted by `make_jwt`
/// (structural + `exp` + `operator_suspended` checks only). The shipped node
/// authenticates with real API keys / local-admin Basic auth; this lives here
/// so the HTTP-level integration tests can drive authenticated routes without
/// seeding API keys. Single-tenant: no operator scope.
pub struct TestAuthProvider;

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
        if claims
            .get("operator_suspended")
            .and_then(|v| v.as_bool())
            .unwrap_or(false)
        {
            return Err(AuthError::Suspended);
        }

        // Honour an optional `scope` claim: tests that omit it get Admin so
        // existing lifecycle/key tests retain full access; `make_jwt_scoped` can
        // mint a least-privilege principal to drive the scope-enforcement PoC.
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
// PostgreSQL container
// ---------------------------------------------------------------------------

/// A database ready for use, and whatever is keeping it alive.
///
/// The name is kept because 109 call sites across 27 files use it. What it
/// holds is no longer necessarily a container — see [`start_postgres`].
pub struct PgContainer {
    pub dal: PgDal,
    /// Held so the database outlives the test. On the shared-server path this
    /// owns nothing; on the fallback path it owns the container.
    _pg: dpp_dal::test_harness::TestPg,
}

impl PgContainer {
    /// The superuser's connection, for what the app role is not allowed to do.
    pub fn admin_url(&self) -> &str {
        &self._pg.admin_url
    }
}

/// A migrated database with an app-role `PgDal` connected to it.
///
/// Delegates to the shared harness. This used to start its own `postgres:17`
/// per call — a **ninth** copy of a harness that had already been consolidated,
/// missed by `just harness-check` only because it was spelled `start_postgres`
/// rather than `start_pg`. That gate now matches on starting a Postgres
/// container at all, not on a function name.
///
/// The cost was not small: these 109 call sites were the bulk of the 171 tests
/// that consumed 86% of all test time, at 12-16s each. Through the shared
/// harness the same tests take one to two seconds.
pub async fn start_postgres() -> PgContainer {
    let pg = dpp_dal::test_harness::start_pg().await;
    PgContainer {
        dal: pg.dal.clone(),
        _pg: pg,
    }
}

// ---------------------------------------------------------------------------
// What the router has accepted
// ---------------------------------------------------------------------------

/// Requests the vault's router has accepted and not yet answered.
static IN_FLIGHT: std::sync::Mutex<Vec<(u64, String, std::time::Instant)>> =
    std::sync::Mutex::new(Vec::new());
/// The last few it did answer, newest last.
static ANSWERED: std::sync::Mutex<Vec<String>> = std::sync::Mutex::new(Vec::new());
static NEXT_REQUEST: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
const ANSWERED_KEPT: usize = 6;

/// Takes a request off [`IN_FLIGHT`] however its handler ends — returned,
/// panicked, or dropped along with its connection.
struct InFlightGuard(u64);

impl Drop for InFlightGuard {
    fn drop(&mut self) {
        if let Ok(mut in_flight) = IN_FLIGHT.lock() {
            in_flight.retain(|(id, _, _)| *id != self.0);
        }
    }
}

/// Outermost layer of the test router: records each request until it is
/// answered, so a client that times out can say whether the router ever saw it.
async fn track_requests(
    req: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    let id = NEXT_REQUEST.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let label = format!("{} {}", req.method(), req.uri().path());
    let started = std::time::Instant::now();
    if let Ok(mut in_flight) = IN_FLIGHT.lock() {
        in_flight.push((id, label.clone(), started));
    }
    let _guard = InFlightGuard(id);

    let response = next.run(req).await;

    if let Ok(mut answered) = ANSWERED.lock() {
        if answered.len() == ANSWERED_KEPT {
            answered.remove(0);
        }
        answered.push(format!(
            "{label} -> {} in {}ms",
            response.status().as_u16(),
            started.elapsed().as_millis()
        ));
    }
    response
}

/// What the router is holding, and what it last answered.
fn in_flight_report() -> String {
    let in_flight = IN_FLIGHT.lock().map(|g| g.clone()).unwrap_or_default();
    let answered = ANSWERED.lock().map(|g| g.join(", ")).unwrap_or_default();
    let holding = if in_flight.is_empty() {
        "the router has no request in flight".to_owned()
    } else {
        let held: Vec<String> = in_flight
            .iter()
            .map(|(_, label, since)| format!("{label} for {:.1}s", since.elapsed().as_secs_f64()))
            .collect();
        format!("in the router: {}", held.join("; "))
    };
    format!("{holding}; last answered: [{answered}]")
}

// ---------------------------------------------------------------------------
// Mock identity service
// ---------------------------------------------------------------------------

pub struct MockIdentity;
pub struct FailingIdentity;

#[async_trait]
impl IdentityPort for FailingIdentity {
    async fn sign_passport(
        &self,
        _passport_id: PassportId,
        _payload: &serde_json::Value,
    ) -> Result<SignedCredential, DppError> {
        Err(DppError::Signing("identity service unavailable".into()))
    }

    async fn verify_signature(
        &self,
        _jws: &str,
        _payload: &serde_json::Value,
    ) -> Result<bool, DppError> {
        Err(DppError::Signing("identity service unavailable".into()))
    }

    async fn own_did_document(&self) -> Result<serde_json::Value, DppError> {
        Err(DppError::Signing("identity service unavailable".into()))
    }
}

#[async_trait]
impl IdentityPort for MockIdentity {
    async fn sign_passport(
        &self,
        passport_id: PassportId,
        payload: &serde_json::Value,
    ) -> Result<SignedCredential, DppError> {
        // base64url **without** padding — a compact JWS payload segment is
        // defined that way (RFC 7515 §2), and anything that decodes a real JWS
        // (the public read, the resolver) decodes it that way. Encoding the
        // mock with the padded standard alphabet made it emit a string that is
        // not a JWS, which no test noticed until a caller actually decoded it.
        let payload_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(serde_json::to_vec(payload).unwrap_or_default());
        Ok(SignedCredential {
            credential: PassportCredential {
                context: vec![
                    "https://www.w3.org/ns/credentials/v2".into(),
                    "https://schema.odal-node.io/credentials/dpp-passport/v1".into(),
                ],
                credential_type: vec![
                    "VerifiableCredential".into(),
                    "DppPassportCredential".into(),
                ],
                id: format!("urn:uuid:{}", passport_id),
                issuer: "did:web:test.mock".to_owned(),
                valid_from: chrono::Utc::now(),
                credential_subject: PassportCredentialSubject {
                    id: format!("urn:uuid:{}", passport_id),
                    payload_hash: payload_b64.clone(),
                },
            },
            jws: format!("test-header.{payload_b64}.test-sig"),
            issuer_did: "did:web:test.mock".to_owned(),
        })
    }

    async fn verify_signature(
        &self,
        _jws: &str,
        _payload: &serde_json::Value,
    ) -> Result<bool, DppError> {
        Ok(true)
    }

    async fn own_did_document(&self) -> Result<serde_json::Value, DppError> {
        Ok(serde_json::json!({
            "id": "did:web:test.mock",
            "verificationMethod": [],
            "assertionMethod": [],
        }))
    }
}

/// A signer with a real key, and the verification key a reader resolves from its
/// DID document.
///
/// For a test that has to show a proof *verifies*. [`MockIdentity`] signs nothing,
/// so a test over it can say the payload matches the proof and not that anyone
/// could check the proof against the operator.
pub struct RealSigner {
    pub identity: Arc<dpp_vc::LocalIdentityService>,
    /// The DID document whose verification method signs publications.
    pub did_document: serde_json::Value,
    /// The key as a verifier gets it: resolved from the DID document by the
    /// `kid` a token this signer made names.
    pub public_key: dpp_crypto::jws::PublicKey,
    /// Returned and held, not dropped: the key store lives in it, and
    /// `CLAUDE.md` asks that a test keystore's directory outlive the store.
    _key_dir: tempfile::TempDir,
}

pub async fn real_signer() -> RealSigner {
    let (key_dir, passphrase) = temp_keystore_passphrase();
    let store =
        dpp_crypto::keystore::KeyStore::create(key_dir.path().join("keystore.json"), &passphrase)
            .expect("open keystore");
    store.generate_key("root").expect("generate key");
    let did_document = dpp_vc::build_did_document(&store, "signer-test.example.com", "root")
        .expect("build did document");
    let identity = Arc::new(dpp_vc::LocalIdentityService::new(
        Arc::new(store),
        "root".to_owned(),
        "signer-test.example.com".to_owned(),
    ));
    let probe = identity
        .sign_passport(PassportId::new(), &serde_json::json!({}))
        .await
        .expect("sign probe")
        .jws;
    let public_key = dpp_crypto::jws::resolve_verification_key(&did_document, &probe)
        .expect("did document carries the signing key");
    RealSigner {
        identity,
        did_document,
        public_key,
        _key_dir: key_dir,
    }
}

/// [`MockIdentity`], taking its time over each signature.
///
/// Signing sits between publish's last check and its write, so a slow signer
/// holds that gap open long enough for a second request to arrive inside it.
pub struct SlowIdentity(pub std::time::Duration);

#[async_trait]
impl IdentityPort for SlowIdentity {
    async fn sign_passport(
        &self,
        passport_id: PassportId,
        payload: &serde_json::Value,
    ) -> Result<SignedCredential, DppError> {
        tokio::time::sleep(self.0).await;
        MockIdentity.sign_passport(passport_id, payload).await
    }

    async fn verify_signature(
        &self,
        jws: &str,
        payload: &serde_json::Value,
    ) -> Result<bool, DppError> {
        MockIdentity.verify_signature(jws, payload).await
    }

    async fn own_did_document(&self) -> Result<serde_json::Value, DppError> {
        MockIdentity.own_did_document().await
    }
}

// ---------------------------------------------------------------------------
// Vault Axum app factory
// ---------------------------------------------------------------------------

/// How a harness wires the two seal ports.
///
/// Both are optional in production — a node with no provider selected links
/// neither — and the handlers behave differently for each combination, so the
/// tests that care must be able to say which node they are talking to.
pub struct SealWiring {
    /// The adapter that reads seals. `None` is a node that stores seals and
    /// cannot open them, which is the shipped default: the crate that parses
    /// CAdES is resolved by the composition root, never linked by the vault.
    pub inspector: Option<Arc<dyn dpp_types::SealInspector>>,
    /// Whether the outbox is wired at all. `false` is a node with no sealing
    /// backend, where anything queued would sit forever.
    pub outbox: bool,
}

impl Default for SealWiring {
    fn default() -> Self {
        // Mirrors every other harness default: an outbox, as any node with a
        // provider has, and no inspector, as any node without the seal crate.
        Self {
            inspector: None,
            outbox: true,
        }
    }
}

/// How a harness wires the registry.
///
/// The port is optional because the ghost is the shipped default, and the queues
/// are optional because a node with no Postgres outboxes reports the registry
/// surface as unconfigured, which is the one node some routes' answers turn on.
pub struct RegistryWiring {
    /// The adapter that answers the registry. `None` is the ghost, which holds no
    /// submission and confirms nothing.
    pub port: Option<Arc<dyn dpp_domain::ports::registry_sync::RegistrySyncPort>>,
    /// Whether the registration and transfer outboxes are wired. `false` is a node
    /// with no registry queues, where nothing is queued and no registration is
    /// owed or tracked.
    pub queues: bool,
}

impl Default for RegistryWiring {
    fn default() -> Self {
        // Every node that publishes wires the queues, so the harness does.
        Self {
            port: None,
            queues: true,
        }
    }
}

pub async fn start_vault(dal: PgDal) -> String {
    start_vault_with_identity(
        dal,
        Arc::new(MockIdentity),
        None,
        SealWiring::default(),
        RegistryWiring::default(),
    )
    .await
}

pub async fn start_vault_failing_signer(dal: PgDal) -> String {
    start_vault_with_identity(
        dal,
        Arc::new(FailingIdentity),
        None,
        SealWiring::default(),
        RegistryWiring::default(),
    )
    .await
}

/// A vault whose signer takes `delay` per signature — for requests that must
/// overlap inside a publish.
pub async fn start_vault_slow_signer(dal: PgDal, delay: std::time::Duration) -> String {
    start_vault_with_identity(
        dal,
        Arc::new(SlowIdentity(delay)),
        None,
        SealWiring::default(),
        RegistryWiring::default(),
    )
    .await
}

/// A vault signing with `identity` — for a test that has to decide when each
/// signature returns.
pub async fn start_vault_with_signer(dal: PgDal, identity: Arc<dyn IdentityPort>) -> String {
    start_vault_with_identity(
        dal,
        identity,
        None,
        SealWiring::default(),
        RegistryWiring::default(),
    )
    .await
}

/// A vault with a real signer and the idempotency layer wired to PostgreSQL.
pub async fn start_vault_with_signer_and_idempotency(
    dal: PgDal,
    identity: Arc<dyn IdentityPort>,
) -> String {
    start_vault_wired(
        dal,
        identity,
        None,
        SealWiring::default(),
        RegistryWiring::default(),
        OptionalPorts::default(),
        true,
    )
    .await
}

/// A vault whose seal ports are wired to order — for the routes whose answers
/// turn on whether this node can read a seal, or buy one.
pub async fn start_vault_with_seal(dal: PgDal, seal: SealWiring) -> String {
    start_vault_with_identity(
        dal,
        Arc::new(MockIdentity),
        None,
        seal,
        RegistryWiring::default(),
    )
    .await
}

/// A vault whose registry port is the one given — for the routes whose answers turn
/// on what the registry says, which the ghost never does.
pub async fn start_vault_with_registry(
    dal: PgDal,
    registry: Arc<dyn dpp_domain::ports::registry_sync::RegistrySyncPort>,
) -> String {
    start_vault_with_identity(
        dal,
        Arc::new(MockIdentity),
        None,
        SealWiring::default(),
        RegistryWiring {
            port: Some(registry),
            ..RegistryWiring::default()
        },
    )
    .await
}

/// A vault with no registry queues — the node the registry routes answer
/// `configured: false` for, and the only one that can show what they refuse when
/// there is nothing to record on.
pub async fn start_vault_without_registry_queues(dal: PgDal) -> String {
    start_vault_with_identity(
        dal,
        Arc::new(MockIdentity),
        None,
        SealWiring::default(),
        RegistryWiring {
            queues: false,
            ..RegistryWiring::default()
        },
    )
    .await
}

/// A vault with the credential path **configured** — the audience-scoped route
/// resolves credentials instead of falling through to the public view.
pub async fn start_vault_with_credentials(
    dal: PgDal,
    directory: Arc<dyn dpp_vault::middleware::credential::CredentialDirectory>,
    trust: Arc<dyn dpp_vc::TrustedIssuerRegistry>,
) -> String {
    start_vault_with_identity(
        dal,
        Arc::new(MockIdentity),
        Some((directory, trust)),
        SealWiring::default(),
        RegistryWiring::default(),
    )
    .await
}

/// [`start_vault_with_credentials`], signing with `identity` instead of
/// [`MockIdentity`]: the proofs a test reads back can then be verified against
/// the key that made them, which a mock's cannot.
pub async fn start_vault_with_credentials_signed_by(
    dal: PgDal,
    identity: Arc<dyn IdentityPort>,
    directory: Arc<dyn dpp_vault::middleware::credential::CredentialDirectory>,
    trust: Arc<dyn dpp_vc::TrustedIssuerRegistry>,
) -> String {
    start_vault_with_identity(
        dal,
        identity,
        Some((directory, trust)),
        SealWiring::default(),
        RegistryWiring::default(),
    )
    .await
}

type CredentialWiring = (
    Arc<dyn dpp_vault::middleware::credential::CredentialDirectory>,
    Arc<dyn dpp_vc::TrustedIssuerRegistry>,
);

/// The ports a node may or may not have, none of which the harness wires by
/// default. A test that is about what a node answers when one is **present**
/// names it here; every other test keeps the node the harness has always built.
#[derive(Default)]
pub struct OptionalPorts {
    /// The runtime plugin installer. `None` is a node with no plugin host.
    pub plugin_admin: Option<Arc<dyn dpp_common::plugin_admin::PluginAdmin>>,
    /// The records a passport's personal-data statement names. `None` is the
    /// real PostgreSQL store; a test that wants to observe reads supplies one.
    pub personal_data: Option<Arc<dyn dpp_domain::PersonalDataPort>>,
    /// The rotator of the node's own signing key. `None` is a deployment that
    /// holds no key of its own.
    pub signing_key_admin: Option<Arc<dyn dpp_common::signing_key_admin::SigningKeyAdmin>>,
    /// The signer of access credentials. `None` is a node with no key in reach.
    pub credential_issuer: Option<Arc<dyn dpp_vault::state::CredentialIssuer>>,
    /// What the service reads the operator's configuration, facility and
    /// identifier through. `None` is the real one, over the same database; a test
    /// that wants to see what is read, and how often, hands in a wrapper of it.
    pub registry_reader: Option<Arc<dyn dpp_types::operator::OperatorConfigRepository>>,
}

/// A vault with `ports` wired, and the harness's usual signer and registry.
pub async fn start_vault_with_ports(dal: PgDal, ports: OptionalPorts) -> String {
    start_vault_wired(
        dal,
        Arc::new(MockIdentity),
        None,
        SealWiring::default(),
        RegistryWiring::default(),
        ports,
        false,
    )
    .await
}

async fn start_vault_with_identity(
    dal: PgDal,
    identity: Arc<dyn IdentityPort>,
    credentials: Option<CredentialWiring>,
    seal: SealWiring,
    registry: RegistryWiring,
) -> String {
    start_vault_wired(
        dal,
        identity,
        credentials,
        seal,
        registry,
        OptionalPorts::default(),
        false,
    )
    .await
}

async fn start_vault_wired(
    dal: PgDal,
    identity: Arc<dyn IdentityPort>,
    credentials: Option<CredentialWiring>,
    seal: SealWiring,
    registry: RegistryWiring,
    ports: OptionalPorts,
    with_idempotency: bool,
) -> String {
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

    // The repository archives every change it writes, as `boot::db` wires it;
    // the store is handed to the service so the versions a node would have
    // taken are read back rather than answered from nothing.
    let version_store: Arc<dyn dpp_types::audit::PassportVersionStore> =
        Arc::new(PgPassportVersionRepo::new(dal.clone()));
    let passport_repo = Arc::new(PgPassportRepo::new(dal.clone()));
    let audit_repo = Arc::new(PgAuditRepo::new(dal.clone()));
    let operator_repo = Arc::new(PgOperatorConfigRepo::new(dal.clone()));
    let api_key_repo = Arc::new(PgApiKeyRepo::new(dal.clone()));
    let compliance = Arc::new(PassthroughRegistry::new());
    let event_bus: Arc<dyn dpp_common::event::EventBus> = Arc::new(dpp_common::event::NoOpEventBus);
    let registry_sync: Arc<dyn dpp_domain::ports::registry_sync::RegistrySyncPort> =
        registry.port.unwrap_or_else(|| Arc::new(GhostRegistrySync));

    // Mirror production: the registry reader stamps the default facility + primary
    // operator identifier onto new passports, read live from the operator config.
    let mut service = PassportService::new(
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
    .with_registry_reader(ports.registry_reader.clone().unwrap_or_else(|| {
        operator_repo.clone() as Arc<dyn dpp_types::operator::OperatorConfigRepository>
    }))
    // Same reasoning again, and it had already cost something: without a
    // transfer store the seal route's `responsibilityMayHaveTransferred`
    // took its `None => false` branch, so a test asserting the flag was
    // `false` passed because nothing *could* be recorded rather than
    // because nothing was.
    .with_transfer_store(Arc::new(PgTransferRepo::new(dal.clone())))
    .with_evidence_store(Arc::new(PgEvidenceDossierRepo::new(dal.clone())))
    .with_derivation_evidence(Arc::new(dpp_dal::pg::PgDerivationEvidenceRepo::new(
        dal.clone(),
    )))
    .with_signals(Arc::new(PgNodeSignalRepo::new(dal.clone())))
    // The node commits every state change through the state-change log, so a
    // harness without it would write the parts one after another, a path no
    // real deployment takes.
    .with_state_changes(Arc::new(dpp_dal::pg::PgStateChangeLog::new(dal.clone())))
    .with_versions(version_store);

    // Wired after the chain rather than inside it, because unlike every port
    // above these two are what a test is *about* when it is about sealing: any
    // node with a seal provider selected wires the outbox, so a harness without
    // it reports the sealing surface as unconfigured and cannot exercise it at
    // all — which is exactly the node some of these tests need to talk to.
    // Mirror production: the node wires both registry outboxes, so a harness
    // without them exercises a publish path that does not exist in any real
    // deployment — and reports the registry surface as unconfigured. A test
    // that is about exactly that node asks for it with `queues: false`.
    if registry.queues {
        service = service
            .with_registry_outbox(Arc::new(PgRegistrySyncRepo::new(dal.clone())))
            .with_transfer_outbox(Arc::new(PgRegistryTransferRepo::new(dal.clone())));
    }
    if seal.outbox {
        service = service.with_seal_outbox(Arc::new(PgSealOutboxRepo::new(dal.clone())));
    }
    if let Some(inspector) = seal.inspector {
        service = service.with_seal_inspector(inspector);
    }
    let service = Arc::new(service);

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
    let auth_provider: Arc<dyn dpp_types::auth::AuthProvider> = Arc::new(TestAuthProvider);
    let scan_repo = Arc::new(PgScanTelemetryRepo::new(dal.clone()));
    let discard_records = Arc::new(dpp_dal::pg::PgDiscardRecordRepo::new(dal.clone()));
    let evidence_store = Arc::new(dpp_dal::pg::PgEvidenceFileRepo::new(dal.clone()));
    let unsold_goods_disclosures =
        Arc::new(dpp_dal::pg::PgUnsoldGoodsDisclosureRepo::new(dal.clone()));
    let personal_data: Arc<dyn dpp_domain::PersonalDataPort> = ports
        .personal_data
        .unwrap_or_else(|| Arc::new(dpp_dal::pg::PgPersonalDataRepo::new(dal.clone())));
    let obligation_notices = Arc::new(dpp_dal::pg::PgObligationNoticeRepo::new(dal.clone()));
    let idempotency = with_idempotency.then(|| {
        Arc::new(dpp_dal::pg::PgIdempotencyRepo::new(dal.clone()))
            as Arc<dyn dpp_common::idempotency::IdempotencyStore>
    });

    let state = AppState {
        service,
        operator_service,
        api_key_service,
        registry_identity_service,
        webhook_service,
        db_ping: Arc::new(PgPing(dal)),
        auth_provider,
        local_auth_provider: None,
        credential_directory: credentials.as_ref().map(|(d, _)| d.clone()),
        trusted_issuers: credentials.as_ref().map(|(_, t)| t.clone()),
        credential_issuer: ports.credential_issuer,
        cors_allowed_origins: Vec::new(),
        scan_repo,
        discard_records,
        evidence_store,
        unsold_goods_disclosures,
        personal_data,
        obligation_notices,
        obligation_schedule: Arc::new(dpp_vault::state::BuiltInObligationSchedule),
        plugin_admin: ports.plugin_admin,
        // These tests exercise the vault in isolation, with no composition
        // root resolving trust ports or a ruleset.
        trust: None,
        // No audit task in a test harness, and so no report — which is the
        // honest answer rather than a clean one nothing produced.
        seal_audit: None,
        ruleset_admin: None,
        signing_key_admin: ports.signing_key_admin,
        // Off by default: these suites exercise handlers, not retry semantics.
        // `dpp-common`'s `idempotency_flow` suite drives the middleware itself.
        idempotency,
    };

    let vault = router::build(state);
    let vault = if with_idempotency {
        // The policy keys the full path the node registers after mounting the
        // vault, so this harness mounts it at the production `/vault` prefix.
        axum::Router::new().nest("/vault", vault)
    } else {
        vault
    };
    let app = vault.layer(axum::middleware::from_fn(track_requests));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("failed to bind");
    let addr = listener.local_addr().unwrap();

    tokio::spawn(async move {
        axum::serve(listener, app)
            .await
            .expect("vault server error");
    });

    let origin = format!("http://127.0.0.1:{}", addr.port());
    if with_idempotency {
        format!("{origin}/vault")
    } else {
        origin
    }
}

// ---------------------------------------------------------------------------
// Operator seeding
// ---------------------------------------------------------------------------

/// Seed only the operator-config row (the FK parent for facilities / identifiers /
/// passports). Use this in tests that manage facilities or operator identifiers
/// themselves and assert on their counts — it does **not** pre-seed any.
///
/// Writes directly via the operator repo. Deliberately NOT folded into
/// `start_vault`: `operator_config.rs` asserts the empty default on a fresh DB,
/// so seeding must be opt-in, called right after `start_vault`.
pub async fn seed_operator_config(dal: &PgDal) {
    seed_operator_config_stating(dal, Some(seeded_responsibility())).await;
}

/// The role and legal basis a seeded operator states: a manufacturer answerable
/// under Art. 4 of Regulation (EU) 2019/1020.
pub fn seeded_responsibility() -> dpp_types::operator::OperatorResponsibility {
    use dpp_domain::{OperatorRole, ResponsibilityBasis};

    dpp_types::operator::OperatorResponsibility {
        role: OperatorRole::Manufacturer,
        basis: ResponsibilityBasis::MarketSurveillanceArt4,
    }
}

/// As [`seed_operator_config`], with the operator's statement of its role and
/// legal basis given, or `None` for an operator that has stated neither.
pub async fn seed_operator_config_stating(
    dal: &PgDal,
    responsibility: Option<dpp_types::operator::OperatorResponsibility>,
) {
    use dpp_types::operator::{OperatorConfig, OperatorConfigRepository, STANDALONE_OPERATOR_ID};

    let mut cfg = OperatorConfig::empty(STANDALONE_OPERATOR_ID);
    cfg.legal_name = "Test Operator GmbH".into();
    cfg.address = "Unter den Linden 1, Berlin".into();
    cfg.country = "DE".into();
    cfg.contact_email = "ops@test.example".into();
    cfg.did_web_url = Some("https://test.mock/.well-known/did.json".into());
    cfg.responsibility = responsibility;

    PgOperatorConfigRepo::new(dal.clone())
        .upsert(cfg)
        .await
        .expect("seed operator config");
}

/// Seed a *complete, publishable* operator: the config plus the Annex III default
/// facility (point (i)) and primary operator identifier (point (k)) that
/// `publish` now requires for in-force product groups. Use in publish-flow tests.
pub async fn seed_complete_operator(dal: &PgDal) {
    seed_operator_config(dal).await;
    seed_registry_identity(dal).await;
}

/// As [`seed_complete_operator`], for an operator whose statement of its role and
/// legal basis is the one given, or `None` for one that has stated neither.
pub async fn seed_complete_operator_stating(
    dal: &PgDal,
    responsibility: Option<dpp_types::operator::OperatorResponsibility>,
) {
    seed_operator_config_stating(dal, responsibility).await;
    seed_registry_identity(dal).await;
}

/// The default facility and primary operator identifier, which belong to a
/// config row that already exists.
async fn seed_registry_identity(dal: &PgDal) {
    use dpp_types::operator::STANDALONE_OPERATOR_ID;
    use dpp_types::registry_identity::{
        Facility, OperatorIdentifierRecord, RegistryIdentityRepository,
    };

    let repo = PgRegistryIdentityRepo::new(dal.clone());
    repo.add_facility(
        STANDALONE_OPERATOR_ID,
        Facility {
            id: uuid::Uuid::now_v7(),
            name: "Seed Plant".into(),
            identifier_scheme: "gln".into(),
            identifier_value: "4012345000009".into(),
            country: "DE".into(),
            address: None,
            is_default: true,
            created_at: chrono::Utc::now(),
        },
    )
    .await
    .expect("seed default facility");
    repo.add_operator_identifier(
        STANDALONE_OPERATOR_ID,
        OperatorIdentifierRecord {
            id: uuid::Uuid::now_v7(),
            // An LEI: a registration carries only a scheme with an EN 18219
            // clause 6 route, so a VAT number here would refuse every publish
            // that owes one.
            scheme: "lei".into(),
            value: "529900T8BM49AURSDO55".into(),
            label: None,
            is_primary: true,
            created_at: chrono::Utc::now(),
        },
    )
    .await
    .expect("seed primary operator identifier");
}

// ---------------------------------------------------------------------------
// JWT helpers
// ---------------------------------------------------------------------------

pub fn make_jwt(operator_id: &str) -> String {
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

/// Like [`make_jwt`] but carries a `scope` claim (`"admin"`/`"write"`/`"read"`)
/// so integration tests can drive the scope-enforcement paths.
pub fn make_jwt_scoped(operator_id: &str, scope: &str) -> String {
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

pub fn make_expired_jwt(operator_id: &str) -> String {
    let header =
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(r#"{"alg":"HS256","typ":"JWT"}"#);
    let exp = chrono::Utc::now().timestamp() - 3600;
    let payload = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(
        serde_json::json!({
            "operator_id": operator_id,
            "sub": "user-expired",
            "plan": "pro",
            "exp": exp
        })
        .to_string(),
    );
    format!("{header}.{payload}.test-sig-not-verified")
}

// ---------------------------------------------------------------------------
// HTTP client helpers
// ---------------------------------------------------------------------------

pub struct TestClient {
    base_url: String,
    token: String,
    inner: reqwest::Client,
    /// Whether a response is checked against the API description. Only a client
    /// pointed at something other than the vault turns it off.
    checked: bool,
}

/// How long one test request may take before it is a failure rather than a hang.
///
/// **`reqwest` sets no request timeout by default**, so a request the server
/// never answers parks until the harness kills the whole test. That is not
/// hypothetical: `publish_serve_cycle::published_passport_is_served_as_the_payload_its_proof_signed`
/// failed CI twice this way — 120 seconds, no assertion, no panic, and nothing
/// saying which call was waiting or what for. A test that cannot say why it
/// failed costs a full CI cycle and teaches nothing.
///
/// It sits deliberately between the two numbers that matter: far above anything
/// a local container should need, so this never fires on a slow machine, and far
/// below the harness ceiling, so a stall is reported **as a timed-out request
/// against a named URL** rather than as a dead test.
///
/// The stall that prompted this has since been traced to its cause — see
/// [`TestClient::send`] — and the timeout stays: the next hang, of whatever kind,
/// should be a named request and not a dead test.
///
/// # 🚨 Why forty-five and not thirty
///
/// It was thirty, and thirty is the one value that throws the evidence away.
///
/// `PgDal::connect` builds a pool with `max_connections(10)` and no explicit
/// `acquire_timeout`, so sqlx applies its default — **also thirty seconds**. The
/// two candidate explanations for a request that is stuck in the vault are "the
/// pool had no connection to give" and "the handler is stuck on something else",
/// and at thirty-all they expire together: whichever fires first is a race, and
/// the failure looks identical either way.
///
/// Above sqlx's ceiling, they separate. If the cause is pool starvation the
/// request now comes back as a **500 naming the acquire failure** while this
/// client is still waiting; if it is anything else, this still fires with the
/// named-URL timeout it fired with before.
///
/// Still far below nextest's 120-second ceiling, so a stall is a failed request
/// rather than a killed test.
const REQUEST_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(45);

/// How long opening the connection may take, apart from the request as a whole.
///
/// `reqwest`'s total timeout fires in whichever phase the request is in, so
/// without this a request that never got a connection reads exactly like one the
/// server accepted and never answered. Loopback connects in microseconds; ten
/// seconds is a stall, and the failure now says it was in the connect.
const CONNECT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

impl TestClient {
    pub fn new(base_url: impl Into<String>, token: impl Into<String>) -> Self {
        Self {
            base_url: base_url.into(),
            token: token.into(),
            inner: reqwest::Client::builder()
                .timeout(REQUEST_TIMEOUT)
                .connect_timeout(CONNECT_TIMEOUT)
                .build()
                .expect("a reqwest client"),
            checked: true,
        }
    }

    /// This client without the response check, for a test that points it at a
    /// server that is not the vault. The check is what keeps the vault's answers
    /// to the description it publishes, and a fake server has no description.
    pub fn unchecked(mut self) -> Self {
        self.checked = false;
        self
    }

    /// Says what was happening when a request timed out, or nothing if it did not.
    ///
    /// A timeout can mean two very different things: the request never reached
    /// the router (a fault in the connection or in the client), or it is inside a
    /// handler and has not come out (a database call, a lock, an await that never
    /// resolves). The client cannot tell which, so the router keeps a list of what
    /// it has accepted and not answered and the note reports it.
    ///
    /// It must not claim the server received the request. `reqwest`'s total
    /// timeout cannot know that — and in the stall this was written for, the
    /// server **never had**.
    fn stall_note(&self, e: &reqwest::Error) -> String {
        if !e.is_timeout() {
            return String::new();
        }
        if e.is_connect() {
            return format!(
                " (timed out connecting after {}s, so the request was never sent)",
                CONNECT_TIMEOUT.as_secs()
            );
        }
        format!(
            " (no response in {}s; {})",
            REQUEST_TIMEOUT.as_secs(),
            in_flight_report()
        )
    }

    /// Sends `request` and returns the response with its **body already read**.
    ///
    /// # 🚨 Why the body is read here, and not left to the test
    ///
    /// A `reqwest::Response` that still has body to read owns its connection.
    /// `hyper` reads from the socket 8 KiB at a time, and the publish response is
    /// about 10 KiB, so when the headers arrive some two kilobytes are still in
    /// the kernel and the connection cannot take another request until someone
    /// reads them or drops the response.
    ///
    /// The tests do neither. They assert on `resp.status()` and then write
    /// `let resp = ...` for the next call, and **a shadowed binding is not
    /// dropped** — the first response lives to the end of the test. In almost
    /// every run that is harmless, because the next request is given a different
    /// connection. In a narrow race `hyper-util`'s pool hands that same
    /// still-busy connection to the next request, which then queues behind a body
    /// nobody is going to read, while the test waits for the request. Nothing is
    /// running anywhere and nothing ever will, until the client timeout fires —
    /// about one run in a thousand on Linux, on a request that follows `publish`.
    ///
    /// That was the intermittent hang in `publish_serve_cycle`, `textile` and
    /// `suspension`, and it was never in the vault: the router had not received
    /// the request it was blamed for, and the server's socket was empty while the
    /// client's held the unread tail. Reading the body before returning makes it
    /// impossible to hold a response
    /// that still owns a connection, and the response handed back is an ordinary
    /// `reqwest::Response` over those bytes, so no test has to change.
    ///
    /// Every response is also checked against the API description before it is
    /// returned: see [`response_contract`]. A response the description does not
    /// document, or whose body does not validate against the schema it does,
    /// fails the test here.
    async fn send(
        &self,
        method: &str,
        path: &str,
        request: reqwest::RequestBuilder,
    ) -> reqwest::Response {
        let url = format!("{}{path}", self.base_url);
        let response = request
            .send()
            .await
            .unwrap_or_else(|e| panic!("{method} {url} failed{}: {e}", self.stall_note(&e)));

        buffer_and_check(method, path, response, self.checked).await
    }

    pub async fn post_json(&self, path: &str, body: serde_json::Value) -> reqwest::Response {
        let request = self
            .inner
            .post(format!("{}{path}", self.base_url))
            .bearer_auth(&self.token)
            .json(&body);
        self.send("POST", path, request).await
    }

    pub async fn get(&self, path: &str) -> reqwest::Response {
        let request = self
            .inner
            .get(format!("{}{path}", self.base_url))
            .bearer_auth(&self.token);
        self.send("GET", path, request).await
    }

    pub async fn put_json(&self, path: &str, body: serde_json::Value) -> reqwest::Response {
        let request = self
            .inner
            .put(format!("{}{path}", self.base_url))
            .bearer_auth(&self.token)
            .json(&body);
        self.send("PUT", path, request).await
    }

    pub async fn patch_json(&self, path: &str, body: serde_json::Value) -> reqwest::Response {
        let request = self
            .inner
            .patch(format!("{}{path}", self.base_url))
            .bearer_auth(&self.token)
            .json(&body);
        self.send("PATCH", path, request).await
    }

    pub async fn post_no_auth(&self, path: &str, body: serde_json::Value) -> reqwest::Response {
        let request = self
            .inner
            .post(format!("{}{path}", self.base_url))
            .json(&body);
        self.send("POST", path, request).await
    }

    pub async fn post_with_token(
        &self,
        path: &str,
        body: serde_json::Value,
        token: &str,
    ) -> reqwest::Response {
        let request = self
            .inner
            .post(format!("{}{path}", self.base_url))
            .bearer_auth(token)
            .json(&body);
        self.send("POST", path, request).await
    }

    pub async fn delete(&self, path: &str) -> reqwest::Response {
        let request = self
            .inner
            .delete(format!("{}{path}", self.base_url))
            .bearer_auth(&self.token);
        self.send("DELETE", path, request).await
    }
}

/// Reads a response's body and checks it against the API description, returning
/// an ordinary `reqwest::Response` over the same bytes.
///
/// `target` is the path the request went to (or its full URL). Reading the body
/// here is what the check needs, and is what [`TestClient::send`] documents as
/// the reason it never hands a test a response that still owns its connection.
async fn buffer_and_check(
    method: &str,
    target: &str,
    response: reqwest::Response,
    checked: bool,
) -> reqwest::Response {
    let (status, version, headers) = (
        response.status(),
        response.version(),
        response.headers().clone(),
    );
    let body = response.bytes().await.unwrap_or_else(|e| {
        panic!("{method} {target} answered {status}, but its body failed: {e}")
    });

    if checked {
        response_contract::check_response(
            method,
            target,
            status.as_u16(),
            headers
                .get(reqwest::header::CONTENT_TYPE)
                .and_then(|value| value.to_str().ok()),
            &body,
        );
    }

    let mut buffered = axum::http::Response::new(body);
    *buffered.status_mut() = status;
    *buffered.version_mut() = version;
    *buffered.headers_mut() = headers;
    reqwest::Response::from(buffered)
}

/// Sends a request built on any `reqwest` client and checks the response the way
/// [`TestClient`] does. For a test that needs a header or a client the helper
/// does not offer.
pub async fn send_checked(request: reqwest::RequestBuilder) -> reqwest::Response {
    let (client, request) = request.build_split();
    let request = request.expect("a well-formed request");
    let (method, url) = (request.method().to_string(), request.url().to_string());
    let response = client
        .execute(request)
        .await
        .unwrap_or_else(|e| panic!("{method} {url} failed: {e}"));
    buffer_and_check(&method, &url, response, true).await
}

/// `GET url`, checked. A drop-in for `reqwest::get` in a test.
pub async fn get_checked(url: impl reqwest::IntoUrl) -> reqwest::Response {
    send_checked(reqwest::Client::new().get(url)).await
}
