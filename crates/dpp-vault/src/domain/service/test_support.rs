//! Database-free service ports shared by domain unit tests.

use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use base64::Engine as _;
use dpp_common::event::NoOpEventBus;
use dpp_dal::in_memory_repo::InMemoryPassportRepo;
use dpp_domain::ports::passport_repo::PassportRepository;
use dpp_domain::{
    DppError, GhostBackup, GhostRegistrySync, PassthroughRegistry,
    credential::{PassportCredential, PassportCredentialSubject, SignedCredential},
    passport::{ManufacturerInfo, Passport, PassportId},
    ports::identity::IdentityPort,
    product_group::{BatteryData, ProductGroup, ProductGroupData},
    status::PassportStatus,
    transfer::{TransferChain, TransferReason, TransferRecord},
};
use dpp_types::{
    api_key::ApiKeyScope,
    audit::{AuditRepository, PassportAuditEntry},
    auth::AuthContext,
    operator::{OperatorConfig, OperatorConfigRepository, UpdateOperatorConfig},
    transfer::{ChainError, TransferStore, VersionedChain},
};

use super::{OperatorIdentity, PassportService};

pub(crate) struct ServiceHarness {
    pub(crate) service: PassportService,
    pub(crate) repo: Arc<InMemoryPassportRepo>,
    pub(crate) audit: Arc<MemoryAudit>,
}

impl ServiceHarness {
    pub(crate) async fn store(&self, passport: Passport) -> Passport {
        self.repo
            .create(passport)
            .await
            .expect("the in-memory store accepts it")
    }
}

pub(crate) fn draft() -> Passport {
    Passport {
        id: PassportId::new(),
        batch_id: None,
        serial_number: None,
        product_name: "Test passport".into(),
        product_group: ProductGroup::Battery,
        applicable_instruments: Vec::new(),
        granularity: None,
        manufacturer: ManufacturerInfo {
            name: "ACME".into(),
            address: "1 Street".into(),
            registered_trade_name: None,
            electronic_address: None,
            country: Some("DE".into()),
            did_web_url: None,
        },
        materials: vec![],
        co2e_per_unit: None,
        repairability_score: None,
        compliance_result: None,
        lint_result: None,
        product_group_data: None,
        personal_data: Default::default(),
        status: PassportStatus::Draft,
        qr_code_url: None,
        jws_signature: None,
        public_jws_signature: None,
        disclosure_signatures: Default::default(),
        created_at: chrono::Utc::now(),
        updated_at: chrono::Utc::now(),
        published_at: None,
        placed_on_market_date: None,
        schema_version: "1.0.0".into(),
        retention_locked: false,
        version: 1,
        supersedes_id: None,
        derived_from: Vec::new(),
        component_refs: Vec::new(),
        life_status: None,
        retention_until: None,
        product_id: None,
        commodity_code: None,
        operator_identifier: None,
        responsible_operator: None,
        facility: None,
        seal: None,
        carrier_serial: None,
    }
}

pub(crate) fn published() -> Passport {
    let mut passport = draft();
    passport.status = PassportStatus::Published;
    passport.published_at = Some(chrono::Utc::now());
    passport
}

pub(crate) fn battery_draft() -> Passport {
    let battery: BatteryData = serde_json::from_value(serde_json::json!({
        "productIdentifier": { "scheme": "gs1", "gtin": "09506000134352" },
        "batteryChemistry": "NMC",
        "batteryType": "ev",
        "nominalVoltageV": 400.0,
        "nominalCapacityAh": 200.0,
        "co2ePerUnitKg": 5100.0,
    }))
    .expect("a minimal battery deserialises");
    let mut passport = draft();
    passport.product_group_data = Some(ProductGroupData::Battery(Box::new(battery)));
    passport.carrier_serial = Some("SN-1".into());
    passport
}

pub(crate) fn auth() -> AuthContext {
    AuthContext {
        user_id: "mutation-test".into(),
        scope: ApiKeyScope::Admin,
        key_id: None,
    }
}

#[derive(Default)]
pub(crate) struct MemoryAudit {
    pub(crate) entries: Mutex<Vec<PassportAuditEntry>>,
}

struct FixedOperatorReader {
    config: OperatorConfig,
    primary_identifier: Option<(String, String)>,
}

#[async_trait]
impl OperatorConfigRepository for FixedOperatorReader {
    async fn get(&self, _: &str) -> Result<Option<OperatorConfig>, DppError> {
        Ok(Some(self.config.clone()))
    }

    async fn upsert(&self, config: OperatorConfig) -> Result<OperatorConfig, DppError> {
        Ok(config)
    }

    async fn update(&self, _: &str, _: &UpdateOperatorConfig) -> Result<OperatorConfig, DppError> {
        Ok(self.config.clone())
    }

    async fn primary_operator_identifier(
        &self,
        _: &str,
    ) -> Result<Option<(String, String)>, DppError> {
        Ok(self.primary_identifier.clone())
    }
}

pub(crate) fn operator_reader(
    config: OperatorConfig,
    primary_identifier: Option<(String, String)>,
) -> Arc<dyn OperatorConfigRepository> {
    Arc::new(FixedOperatorReader {
        config,
        primary_identifier,
    })
}

#[async_trait]
impl AuditRepository for MemoryAudit {
    async fn append(&self, entry: PassportAuditEntry) -> Result<(), DppError> {
        self.entries.lock().unwrap().push(entry);
        Ok(())
    }

    async fn list_by_passport(
        &self,
        passport_id: &str,
    ) -> Result<Vec<PassportAuditEntry>, DppError> {
        Ok(self
            .entries
            .lock()
            .unwrap()
            .iter()
            .filter(|entry| entry.passport_id == passport_id)
            .cloned()
            .collect())
    }
}

/// One transfer chain, of whichever passport is asked for.
pub(crate) struct FixedTransferStore(pub(crate) TransferChain);

#[async_trait]
impl TransferStore for FixedTransferStore {
    async fn get_chain(&self, _: PassportId) -> Result<Option<VersionedChain>, ChainError> {
        Ok(Some(VersionedChain::unstored(self.0.clone())))
    }

    async fn save_chain(&self, _: &TransferChain) -> Result<(), DppError> {
        Ok(())
    }
}

/// A chain with one handover of `id` to `did:web:recycler.example`, pending or completed.
pub(crate) fn handover(id: PassportId, reason: TransferReason, complete: bool) -> TransferChain {
    let from: dpp_domain::ResponsibleOperator = serde_json::from_value(serde_json::json!({
        "did": "did:web:operator.example",
        "name": "Test Operator",
        "role": "distributor",
        "country": "DE",
    }))
    .expect("valid outgoing operator");
    let to: dpp_domain::ResponsibleOperator = serde_json::from_value(serde_json::json!({
        "did": "did:web:recycler.example",
        "name": "Recycler",
        "role": "recycler",
        "country": "DE",
    }))
    .expect("valid incoming operator");
    let mut chain = TransferChain::new(id, from.clone());
    chain
        .initiate_transfer(TransferRecord {
            transfer_id: uuid::Uuid::now_v7(),
            passport_id: id,
            from_operator: from,
            to_operator: to,
            reason,
            from_signature: Some("test-signature".into()),
            node_acceptance_attestation: None,
            initiated_at: chrono::Utc::now(),
            completed_at: None,
            rejected_at: None,
            cancelled_at: None,
            notes: None,
        })
        .expect("append the pending handover");
    if complete {
        chain
            .complete_pending("test-acceptance-attestation".into())
            .expect("complete the handover");
    }
    chain
}

struct TestIdentity;

#[async_trait]
impl IdentityPort for TestIdentity {
    async fn sign_passport(
        &self,
        passport_id: PassportId,
        payload: &serde_json::Value,
    ) -> Result<SignedCredential, DppError> {
        let payload_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(
            serde_json::to_vec(payload)
                .map_err(|error| DppError::Serialisation(error.to_string()))?,
        );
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
                id: format!("urn:uuid:{passport_id}"),
                issuer: "did:web:test.mock".to_owned(),
                valid_from: chrono::Utc::now(),
                credential_subject: PassportCredentialSubject {
                    id: format!("urn:uuid:{passport_id}"),
                    payload_hash: payload_b64.clone(),
                },
            },
            jws: format!("test-header.{payload_b64}.test-sig"),
            issuer_did: "did:web:test.mock".to_owned(),
        })
    }

    async fn verify_signature(&self, _: &str, _: &serde_json::Value) -> Result<bool, DppError> {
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

pub(crate) fn service() -> ServiceHarness {
    let repo = Arc::new(InMemoryPassportRepo::default());
    let audit = Arc::new(MemoryAudit::default());
    let service = PassportService::new(
        Arc::clone(&repo) as Arc<dyn dpp_domain::ports::passport_repo::PassportRepository>,
        Arc::new(TestIdentity),
        Arc::new(PassthroughRegistry::new()),
        Arc::clone(&audit) as Arc<dyn AuditRepository>,
        Arc::new(NoOpEventBus),
        Arc::new(GhostRegistrySync),
        Arc::new(GhostBackup),
        OperatorIdentity {
            legal_name: "Test Operator GmbH".to_owned(),
            country: "DE".to_owned(),
        },
        "https://id.example.test".to_owned(),
    );

    ServiceHarness {
        service,
        repo,
        audit,
    }
}

/// A registry queue whose conditional writes always lose the race.
///
/// The first read answers `before`, the row as the service finds it; every later
/// read answers `after`, the row as another request or the drain left it between
/// the service's read and its write. `abandon` and `record_handle` take nothing,
/// as the store's conditional `UPDATE` does when the row no longer matches.
pub(crate) struct RacedRegistryOutbox {
    before: dpp_types::RegistrySyncRow,
    after: dpp_types::RegistrySyncRow,
    pub(crate) reads: Mutex<usize>,
}

impl RacedRegistryOutbox {
    pub(crate) fn new(
        before: dpp_types::RegistrySyncRow,
        after: dpp_types::RegistrySyncRow,
    ) -> Self {
        Self {
            before,
            after,
            reads: Mutex::new(0),
        }
    }
}

#[async_trait]
impl dpp_types::RegistrySyncOutbox for RacedRegistryOutbox {
    async fn commit_publish(&self, _: &Passport, _: serde_json::Value) -> Result<(), DppError> {
        Ok(())
    }

    async fn enqueue_status(
        &self,
        _: PassportId,
        _: dpp_types::RegistryStatusIntent,
    ) -> Result<(), DppError> {
        Ok(())
    }

    async fn due(&self, _: i64) -> Result<Vec<dpp_types::RegistrySyncRow>, DppError> {
        Ok(Vec::new())
    }

    async fn mark_submitted(&self, _: PassportId, _: String) -> Result<(), DppError> {
        Ok(())
    }

    async fn mark_submitted_noting(&self, _: PassportId, _: String) -> Result<(), DppError> {
        Ok(())
    }

    async fn record_handle(&self, _: PassportId, _: &str) -> Result<bool, DppError> {
        Ok(false)
    }

    async fn abandon(&self, _: PassportId, _: String) -> Result<bool, DppError> {
        Ok(false)
    }

    async fn mark_deactivated(&self, _: PassportId, _: String) -> Result<(), DppError> {
        Ok(())
    }

    async fn mark_registered(&self, _: PassportId, _: String) -> Result<(), DppError> {
        Ok(())
    }

    async fn mark_rejected(&self, _: PassportId, _: String) -> Result<(), DppError> {
        Ok(())
    }

    async fn mark_attempt_failed(&self, _: PassportId, _: String) -> Result<(), DppError> {
        Ok(())
    }

    async fn pending_for(
        &self,
        _: PassportId,
    ) -> Result<Option<dpp_types::RegistrySyncRow>, DppError> {
        let mut reads = self.reads.lock().unwrap();
        *reads += 1;
        Ok(Some(if *reads == 1 {
            self.before.clone()
        } else {
            self.after.clone()
        }))
    }

    async fn status_counts(&self, _: i32) -> Result<dpp_types::RegistrySyncCounts, DppError> {
        Ok(dpp_types::RegistrySyncCounts::default())
    }

    async fn unregistered_published_count(&self) -> Result<i64, DppError> {
        Ok(0)
    }
}

/// A registry that has read its whole task list and holds nothing for the
/// passport, and that confirms any handle a person supplies as the passport's.
/// Everything else is the ghost's.
pub(crate) struct AgreeableRegistry;

#[async_trait]
impl dpp_domain::ports::registry_sync::RegistrySyncPort for AgreeableRegistry {
    async fn register(
        &self,
        request: dpp_domain::ports::registry_sync::RegistrationRequest,
    ) -> Result<dpp_domain::ports::registry_sync::SubmissionAcknowledgement, DppError> {
        GhostRegistrySync.register(request).await
    }

    async fn check_submission(
        &self,
        correlation_id: &str,
    ) -> Result<dpp_domain::ports::registry_sync::SubmissionReport, DppError> {
        GhostRegistrySync.check_submission(correlation_id).await
    }

    async fn find_submission(
        &self,
        _: &dpp_domain::ports::registry_sync::RegistrationRequest,
    ) -> Result<dpp_domain::ports::registry_sync::SubmissionLookup, DppError> {
        Ok(dpp_domain::ports::registry_sync::SubmissionLookup::NotFound { exhaustive: true })
    }

    async fn confirm_submission(
        &self,
        _: &dpp_domain::ports::registry_sync::RegistrationRequest,
        _: &str,
    ) -> Result<dpp_domain::ports::registry_sync::SubmissionConfirmation, DppError> {
        Ok(
            dpp_domain::ports::registry_sync::SubmissionConfirmation::Confirmed {
                report: dpp_domain::ports::registry_sync::SubmissionReport::Processing,
            },
        )
    }

    async fn check_status(
        &self,
        registration_id: &str,
    ) -> Result<dpp_domain::ports::registry_sync::RegistryRecord, DppError> {
        GhostRegistrySync.check_status(registration_id).await
    }

    async fn notify_transfer(
        &self,
        record: &dpp_domain::transfer::TransferRecord,
        registration_id: &str,
    ) -> Result<dpp_domain::ports::registry_sync::TransferReport, DppError> {
        GhostRegistrySync
            .notify_transfer(record, registration_id)
            .await
    }
}

/// A registry queue row for `passport_id` carrying a readable frozen payload.
pub(crate) fn registry_row(
    passport_id: PassportId,
    status: dpp_types::RegistrySyncStatus,
    registry_id: Option<&str>,
) -> dpp_types::RegistrySyncRow {
    let request = dpp_domain::ports::registry_sync::RegistrationRequest {
        request_id: uuid::Uuid::now_v7(),
        passport_id,
        operator_identifier: "did:web:test.example".into(),
        operator_identifier_scheme: "did".into(),
        operator_name: "Test Operator GmbH".into(),
        facility_identifier: "4012345000009".into(),
        facility: None,
        product_category: "battery".into(),
        data_carrier_uri: "https://id.example.com/01/09506000134352/21/abc123".into(),
        schema_version: "2.7.0".into(),
        jws_signature: None,
        published_at: None,
        country_code: "DE".into(),
        granularity: dpp_domain::ports::registry_sync::RegistrationGranularity::Item,
        model_id: None,
        commodity_code: None,
        backup_url: None,
        product_identifier: None,
        batch_id: None,
        item_serial: None,
        service_provider: None,
    };
    dpp_types::RegistrySyncRow {
        passport_id,
        status,
        status_intent: None,
        registry_id: registry_id.map(str::to_owned),
        payload: Some(serde_json::to_value(request).expect("a request serialises")),
        message: None,
        attempts: 1,
        next_attempt_at: chrono::Utc::now() + chrono::Duration::hours(1),
    }
}

/// The harness with `outbox` as its registry queue and [`AgreeableRegistry`] as
/// its registry.
pub(crate) fn raced_registry_service(outbox: Arc<RacedRegistryOutbox>) -> ServiceHarness {
    let mut harness = service();
    harness.service.registry_sync = Arc::new(AgreeableRegistry);
    harness.service.registry_outbox = Some(outbox as Arc<dyn dpp_types::RegistrySyncOutbox>);
    harness
}
