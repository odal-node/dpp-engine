//! `RegistryIdentityService` — manage the operator's facilities (ESPR Annex III)
//! and economic-operator identifiers (ESPR Art. 13).
//!
//! Validation reuses the `dpp-registry` structural/checksum validators (the same
//! ones that gate an EU registry payload), so a malformed GLN/LEI/VAT is rejected
//! at entry rather than at sync time.

use std::sync::Arc;

use chrono::Utc;
use uuid::Uuid;

use dpp_domain::error::DppError;
use dpp_types::operator::STANDALONE_OPERATOR_ID;
use dpp_types::registry_identity::{
    CreateFacilityRequest, CreateOperatorIdentifierRequest, Facility, OperatorIdentifierRecord,
    RegistryIdentityAuditEntry, RegistryIdentityRepository,
};

/// `entity_type` discriminators for registry-identity audit records.
const ENTITY_FACILITY: &str = "facility";
const ENTITY_OPERATOR_IDENTIFIER: &str = "operator_identifier";

/// Application service for facility / operator-identifier management.
///
/// Single-tenant: every call is scoped to `STANDALONE_OPERATOR_ID`.
pub struct RegistryIdentityService {
    pub repo: Arc<dyn RegistryIdentityRepository>,
}

impl RegistryIdentityService {
    pub fn new(repo: Arc<dyn RegistryIdentityRepository>) -> Self {
        Self { repo }
    }

    // ── Facilities ───────────────────────────────────────────────────────────

    pub async fn list_facilities(&self) -> Result<Vec<Facility>, DppError> {
        self.repo.list_facilities(STANDALONE_OPERATOR_ID).await
    }

    pub async fn add_facility(
        &self,
        req: CreateFacilityRequest,
        actor: &str,
    ) -> Result<Facility, DppError> {
        validate_facility(&req)?;
        let facility = Facility {
            id: Uuid::now_v7(),
            name: req.name.trim().to_owned(),
            identifier_scheme: req.identifier_scheme.trim().to_owned(),
            identifier_value: req.identifier_value.trim().to_owned(),
            country: req.country.trim().to_uppercase(),
            address: req
                .address
                .map(|a| a.trim().to_owned())
                .filter(|a| !a.is_empty()),
            is_default: req.is_default,
            created_at: Utc::now(),
        };
        let created = self
            .repo
            .add_facility(STANDALONE_OPERATOR_ID, facility)
            .await?;
        self.audit(
            ENTITY_FACILITY,
            created.id,
            "added",
            actor,
            snapshot(&created),
        )
        .await?;
        Ok(created)
    }

    pub async fn set_default_facility(&self, id: Uuid, actor: &str) -> Result<(), DppError> {
        if self
            .repo
            .set_default_facility(STANDALONE_OPERATOR_ID, id)
            .await?
        {
            self.audit(ENTITY_FACILITY, id, "set_default", actor, None)
                .await?;
            Ok(())
        } else {
            Err(DppError::NotFound(id.to_string()))
        }
    }

    /// Retire a facility (soft-delete). The row is preserved as Annex III
    /// provenance for passports that stamped its identifier; only the audit-
    /// bearing `retired_at`/default flags change. Returns `NotFound` when no live
    /// facility with `id` exists (including one already retired).
    ///
    /// Guarded: retiring the **default** facility while other live facilities
    /// exist is refused (it would silently leave new passports with no facility);
    /// the operator must set a different default first. Retiring the *only*
    /// facility is allowed — there is nothing to promote.
    pub async fn retire_facility(&self, id: Uuid, actor: &str) -> Result<(), DppError> {
        let live = self.repo.list_facilities(STANDALONE_OPERATOR_ID).await?;
        match live.iter().find(|f| f.id == id) {
            None => return Err(DppError::NotFound(id.to_string())),
            Some(f) if f.is_default && live.len() > 1 => {
                return Err(DppError::Validation(
                    "cannot retire the default facility while other facilities exist; \
                     set a different facility as default first"
                        .into(),
                ));
            }
            Some(_) => {}
        }
        match self
            .repo
            .retire_facility(STANDALONE_OPERATOR_ID, id)
            .await?
        {
            Some(retired) => {
                self.audit(ENTITY_FACILITY, id, "retired", actor, snapshot(&retired))
                    .await?;
                Ok(())
            }
            None => Err(DppError::NotFound(id.to_string())),
        }
    }

    /// Append an append-only audit record for a registry-identity mutation. The
    /// mutation is applied first; an audit-write failure is propagated (surfaced
    /// as 500) rather than swallowed, so an un-recorded change is never reported
    /// as clean success. (Full write+audit atomicity would need a shared
    /// transaction — a later hardening; the append is a single trivial INSERT
    /// that does not fail in practice.)
    async fn audit(
        &self,
        entity_type: &str,
        entity_id: Uuid,
        action: &str,
        actor: &str,
        snapshot: Option<serde_json::Value>,
    ) -> Result<(), DppError> {
        self.repo
            .append_audit(RegistryIdentityAuditEntry::new(
                STANDALONE_OPERATOR_ID,
                entity_type,
                entity_id,
                action,
                actor,
                snapshot,
            ))
            .await
    }

    // ── Operator identifiers ─────────────────────────────────────────────────

    pub async fn list_operator_identifiers(
        &self,
    ) -> Result<Vec<OperatorIdentifierRecord>, DppError> {
        self.repo
            .list_operator_identifiers(STANDALONE_OPERATOR_ID)
            .await
    }

    pub async fn add_operator_identifier(
        &self,
        req: CreateOperatorIdentifierRequest,
        operator_country: &str,
        actor: &str,
    ) -> Result<OperatorIdentifierRecord, DppError> {
        validate_operator_identifier(&req, operator_country)?;
        let identifier = OperatorIdentifierRecord {
            id: Uuid::now_v7(),
            scheme: req.scheme.trim().to_lowercase(),
            value: req.value.trim().to_owned(),
            label: req
                .label
                .map(|l| l.trim().to_owned())
                .filter(|l| !l.is_empty()),
            is_primary: req.is_primary,
            created_at: Utc::now(),
        };
        let created = self
            .repo
            .add_operator_identifier(STANDALONE_OPERATOR_ID, identifier)
            .await?;
        self.audit(
            ENTITY_OPERATOR_IDENTIFIER,
            created.id,
            "added",
            actor,
            snapshot(&created),
        )
        .await?;
        Ok(created)
    }

    pub async fn set_primary_operator_identifier(
        &self,
        id: Uuid,
        actor: &str,
    ) -> Result<(), DppError> {
        if self
            .repo
            .set_primary_operator_identifier(STANDALONE_OPERATOR_ID, id)
            .await?
        {
            self.audit(ENTITY_OPERATOR_IDENTIFIER, id, "set_primary", actor, None)
                .await?;
            Ok(())
        } else {
            Err(DppError::NotFound(id.to_string()))
        }
    }

    /// Retire an operator identifier (soft-delete). Like a facility, its value is
    /// stamped by value onto immutable passports (ESPR Art. 13), so the row is
    /// preserved as provenance; only `retired_at`/primary flags change. Returns
    /// `NotFound` when no live identifier with `id` exists.
    ///
    /// Guarded like [`Self::retire_facility`]: retiring the **primary** identifier
    /// while other live identifiers exist is refused; set a different primary first.
    pub async fn retire_operator_identifier(&self, id: Uuid, actor: &str) -> Result<(), DppError> {
        let live = self
            .repo
            .list_operator_identifiers(STANDALONE_OPERATOR_ID)
            .await?;
        match live.iter().find(|o| o.id == id) {
            None => return Err(DppError::NotFound(id.to_string())),
            Some(o) if o.is_primary && live.len() > 1 => {
                return Err(DppError::Validation(
                    "cannot retire the primary operator identifier while others exist; \
                     set a different primary first"
                        .into(),
                ));
            }
            Some(_) => {}
        }
        match self
            .repo
            .retire_operator_identifier(STANDALONE_OPERATOR_ID, id)
            .await?
        {
            Some(retired) => {
                self.audit(
                    ENTITY_OPERATOR_IDENTIFIER,
                    id,
                    "retired",
                    actor,
                    snapshot(&retired),
                )
                .await?;
                Ok(())
            }
            None => Err(DppError::NotFound(id.to_string())),
        }
    }

    // ── Audit trail ──────────────────────────────────────────────────────────

    /// Append-only mutation history for one facility (oldest first).
    pub async fn facility_audit(
        &self,
        id: Uuid,
    ) -> Result<Vec<RegistryIdentityAuditEntry>, DppError> {
        self.repo.list_registry_audit(ENTITY_FACILITY, id).await
    }

    /// Append-only mutation history for one operator identifier (oldest first).
    pub async fn operator_identifier_audit(
        &self,
        id: Uuid,
    ) -> Result<Vec<RegistryIdentityAuditEntry>, DppError> {
        self.repo
            .list_registry_audit(ENTITY_OPERATOR_IDENTIFIER, id)
            .await
    }
}

/// Serialise a record to a JSON audit snapshot; `None` if it can't be encoded
/// (never expected — these are plain data) so auditing degrades to a
/// snapshot-less record rather than failing the mutation.
fn snapshot<T: serde::Serialize>(record: &T) -> Option<serde_json::Value> {
    serde_json::to_value(record).ok()
}

/// Validate a facility via the `dpp-registry` structural/checksum check (country
/// code + GLN checksum when `scheme == "gln"`), plus non-empty required fields.
fn validate_facility(req: &CreateFacilityRequest) -> Result<(), DppError> {
    if req.name.trim().is_empty() {
        return Err(DppError::Validation("facility name is required".into()));
    }
    if req.identifier_scheme.trim().is_empty() || req.identifier_value.trim().is_empty() {
        return Err(DppError::Validation(
            "identifierScheme and identifierValue are required".into(),
        ));
    }
    let fid = dpp_registry::FacilityIdentifier {
        scheme: req.identifier_scheme.trim().to_owned(),
        value: req.identifier_value.trim().to_owned(),
        name: Some(req.name.trim().to_owned()),
        country: req.country.trim().to_uppercase(),
        address: req.address.clone(),
    };
    fid.validate()
        .map_err(|e| DppError::Validation(facility_refusal(&e).into()))
}

/// Why a facility identifier was refused, in words.
///
/// `dpp-registry` reports a GLN that fails to parse by the parse error's `Debug`
/// form, so the refusal read `invalid GLN '..': InvalidCheckDigit { gln: ..,
/// expected: 6, actual: 7 }` — a Rust value in an operator's terminal. The parse
/// error has a sentence of its own, so it is asked for that.
fn facility_refusal(e: &dpp_registry::RegistryValidationError) -> String {
    if let dpp_registry::RegistryValidationError::InvalidGln { value, .. } = e
        && let Err(cause) = dpp_domain::Gln::parse(value)
    {
        return cause.to_string();
    }
    e.to_string()
}

/// Validate an operator identifier via the `dpp-registry` scheme check
/// (LEI ISO 7064, DUNS length, EORI/VAT prefix), plus non-empty fields.
///
/// `operator_country` is the operator's own registered country (`OperatorConfig`):
/// an Art. 13 identifier belongs to the operator, not a location, so it has no
/// per-entry country of its own — the operator's country is reused for the
/// `dpp-registry` validation, which requires a non-empty ISO code.
fn validate_operator_identifier(
    req: &CreateOperatorIdentifierRequest,
    operator_country: &str,
) -> Result<(), DppError> {
    if req.scheme.trim().is_empty() || req.value.trim().is_empty() {
        return Err(DppError::Validation("scheme and value are required".into()));
    }
    let oid = dpp_registry::OperatorIdentifier {
        scheme: req.scheme.trim().to_lowercase(),
        value: req.value.trim().to_owned(),
        name: req
            .label
            .clone()
            .unwrap_or_else(|| req.value.trim().to_owned()),
        country: operator_country.trim().to_uppercase(),
        did: None,
    };
    oid.validate()
        .map_err(|e| DppError::Validation(e.to_string().into()))
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use async_trait::async_trait;

    use super::*;

    #[derive(Default)]
    struct MemoryRepo {
        facilities: Mutex<Vec<Facility>>,
        identifiers: Mutex<Vec<OperatorIdentifierRecord>>,
        audit: Mutex<Vec<RegistryIdentityAuditEntry>>,
    }

    #[async_trait]
    impl RegistryIdentityRepository for MemoryRepo {
        async fn list_facilities(&self, operator_id: &str) -> Result<Vec<Facility>, DppError> {
            assert_eq!(operator_id, STANDALONE_OPERATOR_ID);
            Ok(self.facilities.lock().unwrap().clone())
        }

        async fn add_facility(
            &self,
            operator_id: &str,
            facility: Facility,
        ) -> Result<Facility, DppError> {
            assert_eq!(operator_id, STANDALONE_OPERATOR_ID);
            self.facilities.lock().unwrap().push(facility.clone());
            Ok(facility)
        }

        async fn set_default_facility(
            &self,
            operator_id: &str,
            id: Uuid,
        ) -> Result<bool, DppError> {
            assert_eq!(operator_id, STANDALONE_OPERATOR_ID);
            let mut facilities = self.facilities.lock().unwrap();
            if !facilities.iter().any(|facility| facility.id == id) {
                return Ok(false);
            }
            for facility in facilities.iter_mut() {
                facility.is_default = facility.id == id;
            }
            Ok(true)
        }

        async fn retire_facility(
            &self,
            operator_id: &str,
            id: Uuid,
        ) -> Result<Option<Facility>, DppError> {
            assert_eq!(operator_id, STANDALONE_OPERATOR_ID);
            let mut facilities = self.facilities.lock().unwrap();
            let Some(index) = facilities.iter().position(|facility| facility.id == id) else {
                return Ok(None);
            };
            let mut retired = facilities.remove(index);
            retired.is_default = false;
            Ok(Some(retired))
        }

        async fn list_operator_identifiers(
            &self,
            operator_id: &str,
        ) -> Result<Vec<OperatorIdentifierRecord>, DppError> {
            assert_eq!(operator_id, STANDALONE_OPERATOR_ID);
            Ok(self.identifiers.lock().unwrap().clone())
        }

        async fn add_operator_identifier(
            &self,
            operator_id: &str,
            identifier: OperatorIdentifierRecord,
        ) -> Result<OperatorIdentifierRecord, DppError> {
            assert_eq!(operator_id, STANDALONE_OPERATOR_ID);
            self.identifiers.lock().unwrap().push(identifier.clone());
            Ok(identifier)
        }

        async fn set_primary_operator_identifier(
            &self,
            operator_id: &str,
            id: Uuid,
        ) -> Result<bool, DppError> {
            assert_eq!(operator_id, STANDALONE_OPERATOR_ID);
            let mut identifiers = self.identifiers.lock().unwrap();
            if !identifiers.iter().any(|identifier| identifier.id == id) {
                return Ok(false);
            }
            for identifier in identifiers.iter_mut() {
                identifier.is_primary = identifier.id == id;
            }
            Ok(true)
        }

        async fn retire_operator_identifier(
            &self,
            operator_id: &str,
            id: Uuid,
        ) -> Result<Option<OperatorIdentifierRecord>, DppError> {
            assert_eq!(operator_id, STANDALONE_OPERATOR_ID);
            let mut identifiers = self.identifiers.lock().unwrap();
            let Some(index) = identifiers
                .iter()
                .position(|identifier| identifier.id == id)
            else {
                return Ok(None);
            };
            let mut retired = identifiers.remove(index);
            retired.is_primary = false;
            Ok(Some(retired))
        }

        async fn append_audit(&self, entry: RegistryIdentityAuditEntry) -> Result<(), DppError> {
            self.audit.lock().unwrap().push(entry);
            Ok(())
        }

        async fn list_registry_audit(
            &self,
            entity_type: &str,
            entity_id: Uuid,
        ) -> Result<Vec<RegistryIdentityAuditEntry>, DppError> {
            Ok(self
                .audit
                .lock()
                .unwrap()
                .iter()
                .filter(|entry| entry.entity_type == entity_type && entry.entity_id == entity_id)
                .cloned()
                .collect())
        }
    }

    fn service() -> (RegistryIdentityService, Arc<MemoryRepo>) {
        let repo = Arc::new(MemoryRepo::default());
        let service =
            RegistryIdentityService::new(Arc::clone(&repo) as Arc<dyn RegistryIdentityRepository>);
        (service, repo)
    }

    fn facility(name: &str, is_default: bool) -> CreateFacilityRequest {
        CreateFacilityRequest {
            name: name.into(),
            identifier_scheme: "gln".into(),
            identifier_value: "4012345000009".into(),
            country: "de".into(),
            address: Some("   ".into()),
            is_default,
        }
    }

    fn identifier(scheme: &str, value: &str, is_primary: bool) -> CreateOperatorIdentifierRequest {
        CreateOperatorIdentifierRequest {
            scheme: scheme.into(),
            value: value.into(),
            label: Some("  ".into()),
            is_primary,
        }
    }

    fn gln_facility(value: &str) -> CreateFacilityRequest {
        CreateFacilityRequest {
            name: "Main plant".into(),
            identifier_scheme: "gln".into(),
            identifier_value: value.into(),
            country: "DE".into(),
            address: None,
            is_default: false,
        }
    }

    fn refusal(value: &str) -> String {
        validate_facility(&gln_facility(value))
            .expect_err("the GLN is invalid")
            .to_string()
    }

    /// The registry crate reports a GLN failure as the parse error's `Debug`
    /// form, so an operator read `InvalidCheckDigit { gln: .., expected: 6,
    /// actual: 7 }` — a Rust value, not a sentence. The node words it from the
    /// parse error's `Display` instead.
    #[test]
    fn a_gln_with_a_wrong_check_digit_is_refused_in_words() {
        let message = refusal("4012345000017");

        assert!(message.contains("4012345000017"), "{message}");
        assert!(message.contains("check digit"), "{message}");
        assert!(message.contains("expected 6"), "{message}");
        assert!(!message.contains("InvalidCheckDigit"), "{message}");
    }

    #[test]
    fn a_gln_of_the_wrong_length_is_refused_in_words() {
        let message = refusal("12345");

        assert!(message.contains("13"), "{message}");
        assert!(!message.contains("InvalidFormat"), "{message}");
    }

    #[test]
    fn a_valid_gln_is_accepted() {
        assert!(validate_facility(&gln_facility("4012345000009")).is_ok());
    }

    #[test]
    fn missing_facility_fields_are_refused_individually() {
        let mut request = gln_facility("4012345000009");
        request.name = "  ".into();
        assert!(validate_facility(&request).is_err());

        let mut request = gln_facility("4012345000009");
        request.identifier_scheme = "  ".into();
        assert!(validate_facility(&request).is_err());

        let mut request = gln_facility("4012345000009");
        request.identifier_value = "  ".into();
        assert!(validate_facility(&request).is_err());
    }

    #[tokio::test]
    async fn adding_an_operator_identifier_requires_nonblank_fields() {
        let (service, _) = service();
        let blank_scheme = identifier("  ", "DE123456789", false);
        let blank_value = identifier("vat", "  ", false);

        for request in [blank_scheme, blank_value] {
            let error = service
                .add_operator_identifier(request, "DE", "operator")
                .await
                .expect_err("blank identifier fields are refused");
            assert_eq!(
                error.to_string(),
                "validation failed: scheme and value are required"
            );
        }
    }

    #[tokio::test]
    async fn facility_lifecycle_normalizes_snapshots_audits_and_protects_the_default() {
        let (service, _) = service();
        let default = service
            .add_facility(facility(" Main plant ", true), "operator")
            .await
            .expect("a valid facility is added");
        let alternate = service
            .add_facility(facility(" Alternate plant ", false), "operator")
            .await
            .expect("a second facility is added");

        assert_eq!(default.name, "Main plant");
        assert_eq!(default.identifier_scheme, "gln");
        assert_eq!(default.country, "DE");
        assert_eq!(default.address, None);
        assert!(default.is_default);
        assert_eq!(service.list_facilities().await.unwrap().len(), 2);

        let added = service.facility_audit(default.id).await.unwrap();
        assert_eq!(added.len(), 1);
        assert_eq!(added[0].action, "added");
        assert_eq!(added[0].actor, "operator");
        assert_eq!(added[0].snapshot.as_ref().unwrap()["name"], "Main plant");

        assert!(
            service
                .retire_facility(default.id, "operator")
                .await
                .is_err()
        );
        assert!(
            service
                .set_default_facility(alternate.id, "operator")
                .await
                .is_ok()
        );
        assert!(
            service
                .list_facilities()
                .await
                .unwrap()
                .iter()
                .any(|facility| facility.id == alternate.id && facility.is_default)
        );
        assert!(
            service
                .retire_facility(default.id, "operator")
                .await
                .is_ok()
        );
        assert!(
            service
                .retire_facility(alternate.id, "operator")
                .await
                .is_ok()
        );
        assert!(
            service
                .retire_facility(alternate.id, "operator")
                .await
                .is_err()
        );
        assert!(
            service
                .set_default_facility(Uuid::now_v7(), "operator")
                .await
                .is_err()
        );

        let actions: Vec<_> = service
            .facility_audit(default.id)
            .await
            .unwrap()
            .into_iter()
            .map(|entry| entry.action)
            .collect();
        assert_eq!(actions, ["added", "retired"]);
    }

    #[tokio::test]
    async fn operator_identifier_lifecycle_normalizes_audits_and_protects_the_primary() {
        let (service, _) = service();
        let primary = service
            .add_operator_identifier(identifier(" VAT ", " DE123456789 ", true), "de", "operator")
            .await
            .expect("a valid VAT identifier is added");
        let alternate = service
            .add_operator_identifier(
                identifier("lei", "529900T8BM49AURSDO55", false),
                "DE",
                "operator",
            )
            .await
            .expect("a second identifier is added");

        assert_eq!(primary.scheme, "vat");
        assert_eq!(primary.value, "DE123456789");
        assert_eq!(primary.label, None);
        assert!(primary.is_primary);
        assert_eq!(service.list_operator_identifiers().await.unwrap().len(), 2);

        let added = service.operator_identifier_audit(primary.id).await.unwrap();
        assert_eq!(added.len(), 1);
        assert_eq!(added[0].action, "added");
        assert_eq!(added[0].snapshot.as_ref().unwrap()["value"], "DE123456789");

        assert!(
            service
                .retire_operator_identifier(primary.id, "operator")
                .await
                .is_err()
        );
        assert!(
            service
                .set_primary_operator_identifier(alternate.id, "operator")
                .await
                .is_ok()
        );
        assert!(
            service
                .list_operator_identifiers()
                .await
                .unwrap()
                .iter()
                .find(|identifier| identifier.id == alternate.id)
                .unwrap()
                .is_primary
        );
        assert!(
            service
                .retire_operator_identifier(primary.id, "operator")
                .await
                .is_ok()
        );
        assert!(
            service
                .retire_operator_identifier(alternate.id, "operator")
                .await
                .is_ok()
        );
        assert!(
            service
                .set_primary_operator_identifier(Uuid::now_v7(), "operator")
                .await
                .is_err()
        );

        let actions: Vec<_> = service
            .operator_identifier_audit(primary.id)
            .await
            .unwrap()
            .into_iter()
            .map(|entry| entry.action)
            .collect();
        assert_eq!(actions, ["added", "retired"]);
    }
}
