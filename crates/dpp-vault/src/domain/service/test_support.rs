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
};
use dpp_types::{
    api_key::ApiKeyScope,
    audit::{AuditRepository, PassportAuditEntry},
    auth::AuthContext,
    operator::{OperatorConfig, OperatorConfigRepository, UpdateOperatorConfig},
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
