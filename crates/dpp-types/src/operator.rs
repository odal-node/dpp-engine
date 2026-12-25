//! Operator configuration and repository port for the single-tenant node.
//!
//! `STANDALONE_OPERATOR_ID` is the constant identity of the single operator
//! this node serves — it is used as a provenance tag in audit records and
//! registry submissions, never as an in-process isolation scope.

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use dpp_domain::{
    DppError, FacilitySnapshot, OperatorRole, ResponsibilityBasis, ResponsibleOperator,
    ResponsibleOperatorSnapshot, unsold_goods::EnterpriseSize,
};
use serde::{Deserialize, Serialize};

use crate::text::has_unsafe_text;

/// Constant identity of the single operator this node serves.
///
/// Used as a provenance tag in database records and EU registry submissions.
/// This is NOT a tenant-isolation key — there is exactly one operator per node
/// (DECISION-0002). Do not add operator-scoping queries around this value.
pub const STANDALONE_OPERATOR_ID: &str = "self_hosted";

/// The role an operator answers in for a product, and the law that makes it
/// answerable: the two facts ESPR Annex III point (k) asks of the economic
/// operator responsible for a product that nothing on this node can derive.
///
/// Held on the operator's configuration as the node's default, and accepted on a
/// create request for one passport. The rest of the snapshot a passport carries
/// (name, contact details, identifier, DID) is the operator's own and comes from
/// the node.
///
/// # Why it is stated, and never defaulted
///
/// Core's `ResponsibilityBasis` says why the basis is not derived: the same
/// company can be an Art. 4 operator for one product and a general
/// product-safety one for another, and inferring it works for a few product
/// groups and is a guess for the rest. A wrong value is a false claim and not a
/// missing one, and a published passport is corrected by a successor rather than
/// an edit. So an operator that has stated neither has a passport that says
/// nothing about it, and the node never fills one in.
///
/// # Why it can be sent with a passport
///
/// Core ties the basis to the pairing of operator and product, so one value for
/// the whole node would make an operator with a battery line and a textile line
/// sign one of them wrongly.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct OperatorResponsibility {
    /// The operator's role in the supply chain for the product.
    pub role: OperatorRole,
    /// Which law makes the operator the responsible one.
    pub basis: ResponsibilityBasis,
}

impl OperatorResponsibility {
    /// This statement over `operator`, as the passport carries it. The role is
    /// the statement's, whatever `operator` holds.
    #[must_use]
    pub fn of(&self, operator: ResponsibleOperator) -> ResponsibleOperatorSnapshot {
        ResponsibleOperatorSnapshot {
            operator: ResponsibleOperator {
                role: self.role.clone(),
                ..operator
            },
            basis: self.basis.clone(),
        }
    }

    /// Whether the role can be the responsible operator under the basis, which
    /// is a question core answers and this does not re-derive: only an Art. 4
    /// basis has a closed set of roles, and the check lives with it.
    ///
    /// Advisory in core, because the conditions on a role ("established in the
    /// Union") are facts about the operator it cannot see. Refused here, because
    /// this is a statement the node would sign, and a role the basis cannot name
    /// is wrong on its face.
    ///
    /// # Errors
    /// A sentence naming the role and the basis when they do not fit.
    pub fn check(&self) -> Result<(), String> {
        // The snapshot is built only to ask core its question; none of what
        // stands in for the operator is read.
        let asked = self.of(ResponsibleOperator {
            did: String::new(),
            name: String::new(),
            role: self.role.clone(),
            eu_operator_id: None,
            eu_operator_id_scheme: None,
            identifier: None,
            country: String::new(),
            registered_trade_name: None,
            postal_address: None,
            electronic_address: None,
        });
        if asked.role_fits_basis() {
            return Ok(());
        }
        Err(format!(
            "the role `{}` cannot be the responsible operator under the basis `{}`: Art. 4(2) of \
             Regulation (EU) 2019/1020 names a manufacturer, an importer, an authorised \
             representative and a fulfilment service provider, and no other role",
            wire_name(&self.role),
            wire_name(&self.basis),
        ))
    }
}

impl From<&ResponsibleOperatorSnapshot> for OperatorResponsibility {
    /// What a passport's statement was told: its role and its basis. Everything
    /// else in it is the operator's own, and is read again where it is wanted.
    fn from(snapshot: &ResponsibleOperatorSnapshot) -> Self {
        Self {
            role: snapshot.operator.role.clone(),
            basis: snapshot.basis.clone(),
        }
    }
}

/// How a value is spelled on the wire, for a sentence that quotes it.
fn wire_name<T: Serialize>(value: &T) -> String {
    match serde_json::to_value(value) {
        Ok(serde_json::Value::String(name)) => name,
        Ok(other) => other.to_string(),
        Err(_) => "?".to_owned(),
    }
}

/// Operator configuration as stored in the `operator_config` table.
///
/// Fields are optional where an operator may not have completed onboarding.
/// `operator_id` is always `STANDALONE_OPERATOR_ID` for a self-hosted node.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OperatorConfig {
    /// The constant node operator identity (`STANDALONE_OPERATOR_ID`).
    pub operator_id: String,
    /// Legal name of the economic operator (e.g. company legal name).
    pub legal_name: String,
    /// Commercial/trade name if different from the legal name.
    pub trade_name: Option<String>,
    /// Registered address of the economic operator.
    pub address: String,
    /// ISO 3166-1 alpha-2 country code of the operator's registered address.
    pub country: String,
    /// Contact email for data-access requests and compliance queries.
    pub contact_email: String,
    /// `did:web` URL for the operator's DID document (used for JWS verification).
    pub did_web_url: Option<String>,
    /// Product categories this operator handles (informational; not a dispatch key).
    pub product_categories: Option<Vec<String>>,
    /// Primary brand colour hex code (e.g. `"#1A73E8"`).
    pub brand_primary: Option<String>,
    /// Secondary brand colour hex code.
    pub brand_secondary: Option<String>,
    /// URL of the operator's brand logo image.
    pub brand_logo_url: Option<String>,
    /// Custom domain for the public resolver (e.g. `"passports.acme.example.com"`).
    pub custom_domain: Option<String>,
    /// Data residency region (default `"EU"`). Informational only.
    #[serde(default = "default_data_residency")]
    pub data_residency: String,
    /// Minimum data retention in days for draft passports (default 3650 = ~10 years).
    #[serde(default = "default_retention_days")]
    pub retention_policy_days: i64,
    /// Feature flags as an opaque JSON object; resolved at boot by the node.
    pub feature_flags: Option<serde_json::Value>,
    /// When this operator completed EU registry identity verification.
    ///
    /// `None` means never verified — the right state for a deployment that has
    /// not onboarded, and distinct from "verified, date unknown". See
    /// [`OperatorConfig::registry_verification_expires_at`] for what it implies.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub registry_verified_at: Option<DateTime<Utc>>,
    /// The operator's enterprise size class, which decides whether the ESPR
    /// Art. 25(1) ban on destroying unsold products of Annex VII reaches it
    /// (micro and small enterprises are exempt, medium-sized ones until 19 July
    /// 2030).
    ///
    /// `None` means not stated, and is treated as not exempt: a destruction the
    /// ban would reach is asked for a derogation rather than let through on a
    /// size nobody declared.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enterprise_size: Option<EnterpriseSize>,
    /// The role this operator answers in and the law that makes it answerable,
    /// stated once for the node: what a passport says under ESPR Annex III
    /// point (k) when its create request sends none of its own.
    ///
    /// `None` means not stated, and the node never fills one in. A passport can
    /// state its own on its create request, which wins for that passport. One that
    /// carries none and finds none here is refused at publish when its product
    /// group's passport obligation is live, and any other publishes without the
    /// statement and carries a lint notice saying so. See
    /// [`OperatorResponsibility`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub responsibility: Option<OperatorResponsibility>,
    /// Row creation timestamp.
    pub created_at: Option<DateTime<Utc>>,
    /// Last-update timestamp.
    pub updated_at: Option<DateTime<Utc>>,
}

/// The regulation's hard cap on how long verified-operator status lasts,
/// regardless of the electronic identification means used.
pub const REGISTRY_VERIFICATION_MAX_YEARS: i64 = 3;

impl OperatorConfig {
    /// When this operator's verified-registry status lapses, or `None` if it
    /// was never verified.
    ///
    /// This is the **three-year cap** measured from the verification date. The
    /// eID means used may expire sooner, in which case status ends then — that
    /// earlier date is not modelled here because nothing in this system knows
    /// it. So this is an upper bound: verification never lasts longer than this,
    /// and may end before it.
    #[must_use]
    pub fn registry_verification_expires_at(&self) -> Option<DateTime<Utc>> {
        self.registry_verified_at
            .map(|at| at + chrono::Duration::days(365 * REGISTRY_VERIFICATION_MAX_YEARS))
    }

    /// Whether this operator may currently register passports with the EU
    /// registry.
    ///
    /// `false` both when never verified and when verification has lapsed — the
    /// registry refuses either way, so they are one answer here even though
    /// they are different situations to an operator reading a status page.
    #[must_use]
    pub fn registry_verification_is_current(&self, now: DateTime<Utc>) -> bool {
        self.registry_verification_expires_at()
            .is_some_and(|expiry| now < expiry)
    }
}

fn default_data_residency() -> String {
    "EU".to_owned()
}

/// Minimum data-retention floor (days, 10 years). A configured retention
/// shorter than this would violate the minimum-retention guarantee.
///
/// **Not an ESPR figure.** ESPR (EU) 2024/1781 Art. 9(2)(i) sets no number — it
/// requires availability for "at least the expected lifetime of a specific
/// product". The 10 years is read off the regimes that do state a figure:
/// Reg. (EU) 2025/2509 (toys) and Reg. (EU) 2026/405 (detergents) both require
/// the passport to be available for 10 years after placing on the market,
/// "including in cases of insolvency, liquidation or cessation of activity",
/// and Reg. (EU) 2024/3110 (CPR) imposes the same 10 years on the economic
/// operator.
///
/// This is a **floor**, not the answer: the per-product group figure lives in the
/// catalog as `ProductGroupDescriptor::retention_years`, and a product group whose act
/// demands more must carry it there. Two cases this constant deliberately does
/// not express — CPR additionally requires the *construction DPP system* to
/// stay accessible for **25 years**, which binds a passport service provider
/// rather than a node; and the ESPR product groups' figure is tied to expected product
/// lifetime, so their catalog value is an assumption rather than a citation.
pub const MIN_RETENTION_DAYS: i64 = 3650;

/// The most days of retention a config can hold: the column is an `INTEGER`, and
/// a larger number would wrap to one below the floor if it were narrowed.
pub const MAX_RETENTION_DAYS: i64 = i32::MAX as i64;

fn default_retention_days() -> i64 {
    MIN_RETENTION_DAYS
}

impl OperatorConfig {
    /// Construct an empty `OperatorConfig` for bootstrapping a fresh node.
    ///
    /// All optional fields are `None`; required fields are empty strings. The
    /// caller is expected to PATCH the config before going live.
    pub fn empty(operator_id: &str) -> Self {
        Self {
            operator_id: operator_id.to_owned(),
            legal_name: String::new(),
            trade_name: None,
            address: String::new(),
            country: String::new(),
            contact_email: String::new(),
            did_web_url: None,
            product_categories: None,
            brand_primary: None,
            brand_secondary: None,
            brand_logo_url: None,
            custom_domain: None,
            data_residency: default_data_residency(),
            retention_policy_days: default_retention_days(),
            feature_flags: None,
            registry_verified_at: None,
            enterprise_size: None,
            responsibility: None,
            created_at: None,
            updated_at: None,
        }
    }

    /// True when the responsible-economic-operator identity is complete enough
    /// to publish passports. The EU DPP requires the operator's legal name,
    /// registered address, country, and a contact for data-access requests.
    pub fn is_complete(&self) -> bool {
        self.missing_fields().is_empty()
    }

    /// The camelCase names of the required identity fields still missing.
    /// Empty when the operator profile is complete.
    pub fn missing_fields(&self) -> Vec<&'static str> {
        let mut missing = Vec::new();
        if self.legal_name.trim().is_empty() {
            missing.push("legalName");
        }
        if self.address.trim().is_empty() {
            missing.push("address");
        }
        if self.country.trim().is_empty() {
            missing.push("country");
        }
        if self.contact_email.trim().is_empty() {
            missing.push("contactEmail");
        }
        missing
    }
}

/// Partial-update payload for `PATCH /api/v1/operator`.
///
/// Only `Some` fields are applied; `None` fields leave the existing value unchanged.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UpdateOperatorConfig {
    pub legal_name: Option<String>,
    pub trade_name: Option<String>,
    pub address: Option<String>,
    pub country: Option<String>,
    pub contact_email: Option<String>,
    pub did_web_url: Option<String>,
    pub product_categories: Option<Vec<String>>,
    pub brand_primary: Option<String>,
    pub brand_secondary: Option<String>,
    pub brand_logo_url: Option<String>,
    pub custom_domain: Option<String>,
    pub data_residency: Option<String>,
    pub retention_policy_days: Option<i64>,
    pub feature_flags: Option<serde_json::Value>,
    /// When this operator completed EU registry identity verification.
    ///
    /// Recorded by the operator after enrolling with the registry — nothing in
    /// this node can observe it, and until it is set the node holds every
    /// registration rather than submitting as an unverified operator.
    ///
    /// Set-only: passing `None` leaves any existing date untouched, in keeping
    /// with the rest of this patch type. Correcting a wrong date means passing
    /// the right one.
    pub registry_verified_at: Option<DateTime<Utc>>,
    /// The operator's enterprise size class (`micro`, `small`, `medium` or
    /// `large`), which decides whether the ESPR Art. 25(1) destruction ban
    /// reaches it. Set-only, like the rest of this patch type.
    pub enterprise_size: Option<EnterpriseSize>,
    /// The role this operator answers in and the law that makes it answerable,
    /// for the node as a whole. Set-only, like the rest of this patch type: both
    /// halves travel together, because a role without its basis states nothing.
    pub responsibility: Option<OperatorResponsibility>,
}

/// Two capital ASCII letters: the shape of an ISO 3166-1 alpha-2 code, and what
/// the `CHAR(2)` column and the published schema (`^[A-Z]{2}$`) both hold. Not a
/// check that the code is assigned.
fn is_country_code(s: &str) -> bool {
    s.len() == 2 && s.bytes().all(|b| b.is_ascii_uppercase())
}

/// RFC 5321's mailbox in its common form: a dot-string local part (atoms of
/// `atext` joined by single dots), `@`, and a domain of letter, digit and hyphen
/// labels joined by dots, none starting or ending with a hyphen. What the
/// published pattern for `contactEmail` states, and so what its `format: email`
/// promises. A quoted local part and an address literal, which mail rarely
/// carries, are refused. Not a check that the mailbox exists.
fn is_plausible_email(s: &str) -> bool {
    let atext = |b: u8| b.is_ascii_alphanumeric() || b"!#$%&'*+-/=?^_`{|}~".contains(&b);
    let Some((local, domain)) = s.split_once('@') else {
        return false;
    };
    s.len() <= 254
        && local
            .split('.')
            .all(|atom| !atom.is_empty() && atom.bytes().all(atext))
        && domain.split('.').all(is_host_label)
}

/// A label of a host name: letters, digits and hyphens, neither first nor last a
/// hyphen.
fn is_host_label(label: &str) -> bool {
    !label.is_empty()
        && !label.starts_with('-')
        && !label.ends_with('-')
        && label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

/// What a did:web resolves to, in the W3C CCG did:web method's terms: `https`, a
/// domain name, an optional port and an optional path. The method forbids an IP
/// address, so the last label of the host must begin with a letter, as every
/// top-level domain does: a URL parser reads a host that ends in a number, such
/// as `192.0.2.1` or `0x7f.1`, as an IPv4 address, and a bracketed IPv6 literal
/// has no labels at all. A did:web carries no user, query or fragment, so none is
/// accepted. What the published pattern for `didWebUrl` states. Not a
/// reachability check.
fn is_did_web_url(s: &str) -> bool {
    let Some((scheme, rest)) = s.split_once("://") else {
        return false;
    };
    let (authority, path) = rest.split_at(rest.find('/').unwrap_or(rest.len()));
    let (host, port) = match authority.split_once(':') {
        Some((host, port)) => (host, Some(port)),
        None => (authority, None),
    };
    scheme.eq_ignore_ascii_case("https")
        && host.split('.').all(is_host_label)
        && host
            .rsplit('.')
            .next()
            .is_some_and(|last| last.starts_with(|c: char| c.is_ascii_alphabetic()))
        && port.is_none_or(|port| !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()))
        && uri_chars(path, b":@/")
}

/// An `http` or `https` URL whose host is a name, in the characters RFC 3986
/// allows: non-ASCII is percent-encoded or punycode, a `%` is followed by two hex
/// digits, and one `#` at most starts the fragment. What the published pattern
/// for `brandLogoUrl` states, and so what its `format: uri` promises. A dotted
/// IPv4 address has a name's characters and passes; a bracketed IP literal does
/// not, since a pattern that states only valid IPv6 addresses runs to some 1,450
/// characters, against some 260 for the rest of the URL. Not a reachability check.
fn is_http_url(s: &str) -> bool {
    let Some((scheme, rest)) = s.split_once("://") else {
        return false;
    };
    if !scheme.eq_ignore_ascii_case("http") && !scheme.eq_ignore_ascii_case("https") {
        return false;
    }
    let (authority, tail) = rest.split_at(rest.find(['/', '?', '#']).unwrap_or(rest.len()));
    let (userinfo, host_port) = authority.rsplit_once('@').unwrap_or(("", authority));
    let (host, port) = host_port.split_once(':').unwrap_or((host_port, ""));
    let (path_and_query, fragment) = tail.split_once('#').unwrap_or((tail, ""));

    !host.is_empty()
        && uri_chars(host, b"")
        && port.bytes().all(|b| b.is_ascii_digit())
        && uri_chars(userinfo, b":")
        && uri_chars(path_and_query, b":@/?")
        && uri_chars(fragment, b":@/?")
}

/// Whether `s` holds only unreserved and sub-delimiter characters, the `extra`
/// ones, and percent-escapes of two hex digits: the characters of RFC 3986.
fn uri_chars(s: &str, extra: &[u8]) -> bool {
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'%' {
            if !bytes
                .get(i + 1..i + 3)
                .is_some_and(|hex| hex.iter().all(u8::is_ascii_hexdigit))
            {
                return false;
            }
            i += 3;
        } else if b.is_ascii_alphanumeric() || b"-._~!$&'()*+,;=".contains(&b) || extra.contains(&b)
        {
            i += 1;
        } else {
            return false;
        }
    }
    true
}

/// Whether any string in `value`, a key or a member, holds a NUL.
fn json_has_nul(value: &serde_json::Value) -> bool {
    match value {
        serde_json::Value::String(s) => s.contains('\0'),
        serde_json::Value::Array(items) => items.iter().any(json_has_nul),
        serde_json::Value::Object(members) => members
            .iter()
            .any(|(key, member)| key.contains('\0') || json_has_nul(member)),
        _ => false,
    }
}

impl UpdateOperatorConfig {
    /// Validate the patch's invariants before it is applied.
    ///
    /// # Errors
    /// Returns a message if `retention_policy_days` is present and below
    /// [`MIN_RETENTION_DAYS`] (the ESPR minimum-retention floor) — the config
    /// must never silently drop below the documented minimum-retention guarantee
    /// — or above [`MAX_RETENTION_DAYS`], or if a field holds what its published
    /// shape forbids: a country that is not two capital letters, an email, a
    /// did:web URL or an `http(s)` URL that is not one, control or bidirectional
    /// characters in free text. The database would refuse the first and last kinds with an opaque
    /// `500`; the others it would store, and the response schema would then call
    /// its own answer malformed.
    pub fn validate(&self) -> Result<(), String> {
        if let Some(days) = self.retention_policy_days {
            if days < MIN_RETENTION_DAYS {
                return Err(format!(
                    "retentionPolicyDays must be at least {MIN_RETENTION_DAYS} \
                     (ESPR minimum retention); got {days}"
                ));
            }
            if days > MAX_RETENTION_DAYS {
                return Err(format!(
                    "retentionPolicyDays must be at most {MAX_RETENTION_DAYS}; got {days}"
                ));
            }
        }
        if let Some(country) = &self.country
            && !is_country_code(country)
        {
            return Err("country must be an ISO 3166-1 alpha-2 code: two capital letters".into());
        }
        if let Some(email) = &self.contact_email
            && !is_plausible_email(email)
        {
            return Err("contactEmail must be an email address".into());
        }
        // The column has a `CHECK` for exactly these two, and anything else is its
        // refusal as a `500`.
        if let Some(residency) = &self.data_residency
            && !matches!(residency.as_str(), "EU" | "GLOBAL")
        {
            return Err("dataResidency must be EU or GLOBAL".into());
        }
        if let Some(url) = &self.did_web_url
            && !is_did_web_url(url)
        {
            return Err(
                "didWebUrl must be an https URL on a domain name, as a did:web is: \
                 no IP address, user, query or fragment"
                    .into(),
            );
        }
        if let Some(url) = &self.brand_logo_url
            && !is_http_url(url)
        {
            return Err("brandLogoUrl must be an http or https URL".into());
        }
        let free_text = [
            ("legalName", self.legal_name.as_deref()),
            ("tradeName", self.trade_name.as_deref()),
            ("address", self.address.as_deref()),
            ("brandPrimary", self.brand_primary.as_deref()),
            ("brandSecondary", self.brand_secondary.as_deref()),
            ("customDomain", self.custom_domain.as_deref()),
        ];
        for (field, value) in free_text {
            if value.is_some_and(has_unsafe_text) {
                return Err(format!(
                    "{field} must not contain control or bidirectional characters"
                ));
            }
        }
        if self
            .product_categories
            .iter()
            .flatten()
            .any(|category| has_unsafe_text(category))
        {
            return Err(
                "productCategories must not contain control or bidirectional characters".into(),
            );
        }
        // A NUL inside a JSON string is what PostgreSQL's `jsonb` refuses.
        if self.feature_flags.as_ref().is_some_and(json_has_nul) {
            return Err("featureFlags must not contain a NUL character".into());
        }
        // Verification is an event that has already happened. A future date
        // would silently extend the three-year window derived from it, which is
        // the one thing an operator must not be able to grant themselves.
        if let Some(at) = self.registry_verified_at
            && at > Utc::now()
        {
            return Err(format!(
                "registryVerifiedAt cannot be in the future; got {at}"
            ));
        }
        if let Some(responsibility) = &self.responsibility {
            responsibility
                .check()
                .map_err(|reason| format!("responsibility: {reason}"))?;
        }
        Ok(())
    }

    /// Apply all `Some` fields from `self` onto `cfg` in-place.
    pub fn apply(&self, cfg: &mut OperatorConfig) {
        if let Some(ref v) = self.legal_name {
            cfg.legal_name = v.clone();
        }
        if let Some(ref v) = self.trade_name {
            cfg.trade_name = Some(v.clone());
        }
        if let Some(ref v) = self.address {
            cfg.address = v.clone();
        }
        if let Some(ref v) = self.country {
            cfg.country = v.clone();
        }
        if let Some(ref v) = self.contact_email {
            cfg.contact_email = v.clone();
        }
        if let Some(ref v) = self.did_web_url {
            cfg.did_web_url = Some(v.clone());
        }
        if let Some(ref v) = self.product_categories {
            cfg.product_categories = Some(v.clone());
        }
        if let Some(ref v) = self.brand_primary {
            cfg.brand_primary = Some(v.clone());
        }
        if let Some(ref v) = self.brand_secondary {
            cfg.brand_secondary = Some(v.clone());
        }
        if let Some(ref v) = self.brand_logo_url {
            cfg.brand_logo_url = Some(v.clone());
        }
        if let Some(ref v) = self.custom_domain {
            cfg.custom_domain = Some(v.clone());
        }
        if let Some(ref v) = self.data_residency {
            cfg.data_residency = v.clone();
        }
        if let Some(v) = self.retention_policy_days {
            cfg.retention_policy_days = v;
        }
        if let Some(ref v) = self.feature_flags {
            cfg.feature_flags = Some(v.clone());
        }
        if let Some(v) = self.registry_verified_at {
            cfg.registry_verified_at = Some(v);
        }
        if let Some(v) = self.enterprise_size {
            cfg.enterprise_size = Some(v);
        }
        if let Some(ref v) = self.responsibility {
            cfg.responsibility = Some(v.clone());
        }
    }
}

/// Port trait for operator configuration persistence.
#[async_trait]
pub trait OperatorConfigRepository: Send + Sync {
    /// Fetch the operator config by id. Returns `None` if not yet bootstrapped.
    async fn get(&self, operator_id: &str) -> Result<Option<OperatorConfig>, DppError>;

    /// Create or replace the whole operator config row (upsert by `operator_id`).
    ///
    /// A whole-row write: every column of `config` is written, so it overwrites
    /// a change another caller committed after `config` was read. It is for
    /// seeding a config. A change to an existing one goes through
    /// [`update`](Self::update).
    async fn upsert(&self, config: OperatorConfig) -> Result<OperatorConfig, DppError>;

    /// Apply `patch` to the stored config with
    /// [`UpdateOperatorConfig::apply`] and return the persisted row. Creates the
    /// row from [`OperatorConfig::empty`] first when none exists.
    ///
    /// The read, the patch and the write are one atomic step: a second `update`
    /// started meanwhile waits for this one and then patches the row this one
    /// wrote, so two updates to different fields both survive. That holds when
    /// no row exists yet, too.
    ///
    /// # Errors
    /// An error leaves the stored config unchanged, and creates no row.
    async fn update(
        &self,
        operator_id: &str,
        patch: &UpdateOperatorConfig,
    ) -> Result<OperatorConfig, DppError>;

    /// Snapshot of the operator's **default** facility (ESPR Annex III), or `None`
    /// if none is configured. Read live on create and copied by value onto the
    /// new passport so the signed record carries the full facility descriptor,
    /// independent of the operator's mutable facility registry.
    ///
    /// Default impl returns `None` so non-persistent test doubles need not implement it.
    async fn default_facility(
        &self,
        _operator_id: &str,
    ) -> Result<Option<FacilitySnapshot>, DppError> {
        Ok(None)
    }

    /// The operator's **primary** economic-operator identifier (ESPR Art. 13)
    /// as a `(scheme, value)` pair — e.g. `("vat", "DE811234567")` — or `None`
    /// if none is configured.
    ///
    /// The scheme travels with the value because the value alone does not say
    /// what it is, and the EU registry requires the scheme to be stated. A
    /// caller holding only the value has to guess, and a wrong guess is a false
    /// statement the registry cannot detect.
    ///
    /// Default impl returns `None` so non-persistent test doubles need not implement it.
    async fn primary_operator_identifier(
        &self,
        _operator_id: &str,
    ) -> Result<Option<(String, String)>, DppError> {
        Ok(None)
    }
}

#[cfg(test)]
mod responsibility_tests {
    //! The statement an operator makes about who is answerable, and the one rule
    //! it is held to before the node will sign it.

    use serde_json::json;

    use super::*;

    fn stating(role: OperatorRole, basis: ResponsibilityBasis) -> OperatorResponsibility {
        OperatorResponsibility { role, basis }
    }

    fn other_union_law() -> ResponsibilityBasis {
        ResponsibilityBasis::OtherUnionLaw {
            citation: "Article 7 of Regulation (EU) 2017/745".to_owned(),
        }
    }

    /// Art. 4(2) of Regulation (EU) 2019/1020 names four roles, and core says which.
    #[test]
    fn the_roles_art_4_names_can_hold_the_art_4_basis() {
        for role in [
            OperatorRole::Manufacturer,
            OperatorRole::Importer,
            OperatorRole::AuthorisedRepresentative,
            OperatorRole::FulfilmentServiceProvider,
        ] {
            assert_eq!(
                stating(role, ResponsibilityBasis::MarketSurveillanceArt4).check(),
                Ok(())
            );
        }
    }

    #[test]
    fn every_other_role_is_refused_under_that_basis_and_named_in_the_refusal() {
        let others: Vec<_> = OperatorRole::ALL
            .iter()
            .filter(|role| !role.can_be_art_4_operator())
            .collect();
        assert!(!others.is_empty(), "core models roles Art. 4(2) does not");
        for role in others {
            let reason = stating(role.clone(), ResponsibilityBasis::MarketSurveillanceArt4)
                .check()
                .expect_err("a role Art. 4(2) does not name cannot hold the basis");
            assert!(reason.contains(&wire_name(role)), "{reason}");
            assert!(reason.contains("marketSurveillanceArt4"), "{reason}");
        }
    }

    /// Only the Art. 4 limb has a closed set of roles. A distributor can be answerable
    /// under another Union law's similar tasks, and this must not say otherwise.
    #[test]
    fn the_other_bases_do_not_narrow_the_role() {
        for role in OperatorRole::ALL {
            for basis in [ResponsibilityBasis::GeneralProductSafety, other_union_law()] {
                assert_eq!(stating(role.clone(), basis).check(), Ok(()));
            }
        }
    }

    #[test]
    fn a_statement_is_read_and_written_in_core_s_wire_names() {
        let read: OperatorResponsibility = serde_json::from_value(json!({
            "role": "importer",
            "basis": "generalProductSafety"
        }))
        .expect("a statement reads");
        assert_eq!(
            read,
            stating(
                OperatorRole::Importer,
                ResponsibilityBasis::GeneralProductSafety
            )
        );

        let law = stating(OperatorRole::Distributor, other_union_law());
        let wire = serde_json::to_value(&law).expect("a statement writes");
        assert_eq!(
            wire,
            json!({
                "role": "distributor",
                "basis": { "otherUnionLaw": { "citation": "Article 7 of Regulation (EU) 2017/745" } }
            })
        );
    }

    /// A role without its basis states nothing, and a member this build does not
    /// know is not ignored: either would let a typo read as "not stated".
    #[test]
    fn half_a_statement_and_an_unknown_member_are_refused() {
        assert!(
            serde_json::from_value::<OperatorResponsibility>(json!({ "role": "importer" }))
                .is_err()
        );
        assert!(
            serde_json::from_value::<OperatorResponsibility>(
                json!({ "basis": "generalProductSafety" })
            )
            .is_err()
        );
        assert!(
            serde_json::from_value::<OperatorResponsibility>(json!({
                "role": "importer",
                "basis": "generalProductSafety",
                "rol": "importer"
            }))
            .is_err()
        );
    }

    fn nothing() -> UpdateOperatorConfig {
        serde_json::from_value(json!({})).expect("an empty patch reads")
    }

    #[test]
    fn a_patch_with_a_role_the_basis_cannot_name_is_refused_before_it_is_applied() {
        let patch = UpdateOperatorConfig {
            responsibility: Some(stating(
                OperatorRole::Recycler,
                ResponsibilityBasis::MarketSurveillanceArt4,
            )),
            ..nothing()
        };
        let reason = patch
            .validate()
            .expect_err("a recycler is not an Art. 4 operator");
        assert!(reason.starts_with("responsibility: "), "{reason}");
    }

    #[test]
    fn a_patch_sets_the_statement_and_one_without_it_leaves_it_alone() {
        let mut config = OperatorConfig::empty(STANDALONE_OPERATOR_ID);
        assert_eq!(config.responsibility, None, "not stated until it is");

        let stated = stating(
            OperatorRole::Manufacturer,
            ResponsibilityBasis::MarketSurveillanceArt4,
        );
        UpdateOperatorConfig {
            responsibility: Some(stated.clone()),
            ..nothing()
        }
        .apply(&mut config);
        assert_eq!(config.responsibility, Some(stated.clone()));

        UpdateOperatorConfig {
            trade_name: Some("Acme".into()),
            ..nothing()
        }
        .apply(&mut config);
        assert_eq!(
            config.responsibility,
            Some(stated),
            "an edit that does not carry it must not unstate it"
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The operator is the node's, and what the statement says of it wins.
    #[test]
    fn a_statement_gives_the_operator_its_own_role() {
        let operator = ResponsibleOperator {
            did: "did:web:acme.example".into(),
            name: "Acme GmbH".into(),
            role: OperatorRole::Manufacturer,
            eu_operator_id: None,
            eu_operator_id_scheme: None,
            identifier: None,
            country: "DE".into(),
            registered_trade_name: None,
            postal_address: None,
            electronic_address: None,
        };
        let statement = OperatorResponsibility {
            role: OperatorRole::Importer,
            basis: ResponsibilityBasis::MarketSurveillanceArt4,
        };
        let stated = statement.of(operator);
        assert_eq!(stated.operator.role, OperatorRole::Importer);
        assert_eq!(stated.operator.did, "did:web:acme.example");
        assert_eq!(stated.basis, ResponsibilityBasis::MarketSurveillanceArt4);
    }

    #[test]
    fn empty_operator_is_incomplete_with_all_fields_missing() {
        let cfg = OperatorConfig::empty(STANDALONE_OPERATOR_ID);
        assert!(!cfg.is_complete());
        assert_eq!(
            cfg.missing_fields(),
            vec!["legalName", "address", "country", "contactEmail"]
        );
    }

    /// What a fresh node starts from passes its own checks, and a config that leaves the two
    /// out reads as the same.
    #[test]
    fn a_fresh_node_keeps_data_in_the_union_for_the_shortest_allowed_time() {
        let fresh = OperatorConfig::empty(STANDALONE_OPERATOR_ID);
        assert_eq!(fresh.data_residency, "EU");
        assert_eq!(fresh.retention_policy_days, MIN_RETENTION_DAYS);

        let mut sent = serde_json::to_value(&fresh).unwrap();
        for left_out in ["dataResidency", "retentionPolicyDays"] {
            sent.as_object_mut().unwrap().remove(left_out).unwrap();
        }
        let read: OperatorConfig = serde_json::from_value(sent).unwrap();
        assert_eq!(read.data_residency, "EU");
        assert_eq!(read.retention_policy_days, MIN_RETENTION_DAYS);
    }

    #[test]
    fn operator_with_required_identity_is_complete() {
        let mut cfg = OperatorConfig::empty(STANDALONE_OPERATOR_ID);
        cfg.legal_name = "Acme GmbH".into();
        cfg.address = "1 Allee, Berlin".into();
        cfg.country = "DE".into();
        cfg.contact_email = "ops@acme.example".into();
        assert!(cfg.is_complete());
        assert!(cfg.missing_fields().is_empty());
    }

    #[test]
    fn whitespace_only_fields_count_as_missing() {
        let mut cfg = OperatorConfig::empty(STANDALONE_OPERATOR_ID);
        cfg.legal_name = "Acme GmbH".into();
        cfg.address = "   ".into();
        cfg.country = "DE".into();
        cfg.contact_email = "ops@acme.example".into();
        assert!(!cfg.is_complete());
        assert_eq!(cfg.missing_fields(), vec!["address"]);
    }

    fn patch_with_retention(days: Option<i64>) -> UpdateOperatorConfig {
        UpdateOperatorConfig {
            legal_name: None,
            trade_name: None,
            address: None,
            country: None,
            contact_email: None,
            did_web_url: None,
            product_categories: None,
            brand_primary: None,
            brand_secondary: None,
            brand_logo_url: None,
            custom_domain: None,
            data_residency: None,
            retention_policy_days: days,
            feature_flags: None,
            registry_verified_at: None,
            enterprise_size: None,
            responsibility: None,
        }
    }

    #[test]
    fn validate_rejects_retention_below_minimum() {
        assert!(patch_with_retention(Some(-1)).validate().is_err());
        assert!(patch_with_retention(Some(0)).validate().is_err());
        assert!(
            patch_with_retention(Some(MIN_RETENTION_DAYS - 1))
                .validate()
                .is_err()
        );
    }

    #[test]
    fn validate_accepts_retention_at_or_above_minimum_and_absent() {
        assert!(
            patch_with_retention(Some(MIN_RETENTION_DAYS))
                .validate()
                .is_ok()
        );
        assert!(patch_with_retention(Some(5475)).validate().is_ok()); // ~15y
        assert!(patch_with_retention(None).validate().is_ok());
    }

    /// The column is an `INTEGER`: a larger number would wrap on narrowing, so it
    /// is refused where the request is read and not where the row is written.
    #[test]
    fn validate_rejects_retention_the_column_cannot_hold() {
        assert!(
            patch_with_retention(Some(MAX_RETENTION_DAYS))
                .validate()
                .is_ok()
        );
        assert!(
            patch_with_retention(Some(MAX_RETENTION_DAYS + 1))
                .validate()
                .is_err()
        );
        assert!(
            patch_with_retention(Some(5_502_218_502_133))
                .validate()
                .is_err()
        );
    }

    fn patch_with(set: impl FnOnce(&mut UpdateOperatorConfig)) -> UpdateOperatorConfig {
        let mut patch = patch_with_retention(None);
        set(&mut patch);
        patch
    }

    #[test]
    fn a_country_is_two_capital_letters() {
        for bad in ["", "D", "DEU", "de", "d!", "D E", "\u{1f1e9}\u{1f1ea}"] {
            let patch = patch_with(|p| p.country = Some(bad.into()));
            assert!(patch.validate().is_err(), "{bad:?} was accepted");
        }
        let patch = patch_with(|p| p.country = Some("DE".into()));
        assert!(patch.validate().is_ok());
    }

    const BAD_EMAILS: &[&str] = &[
        "",
        "not-an-email",
        "@example.eu",
        "a@",
        "a@b@c",
        "a b@example.eu",
        "a@ex\u{0}ample.eu",
        "a<b@example.com",
        "a..b@example.eu",
        ".a@example.eu",
        "a.@example.eu",
        "\"a b\"@example.eu",
        "caf\u{e9}@example.eu",
        "a@-acme.example",
        "a@acme-.example",
        "a@acme..example",
        "a@acme.example.",
        "a@[192.0.2.1]",
        "a@acme_corp.example",
    ];

    const GOOD_EMAILS: &[&str] = &[
        "ops@acme.example",
        "ops+tag@example.com",
        "o'neil.ops@x-y.example",
        "a!#$%&'*+-/=?^_`{|}~b@localhost",
        "0@0",
    ];

    const BAD_URLS: &[&str] = &[
        "",
        "%%%",
        "no scheme",
        "acme.example",
        "ftp://acme.example",
        "https://",
        "https:///x",
        "https://a b.example",
        "https://}8x.example",
        "http://a%zz.example",
        "http://a.example/%2",
        "https://caf\u{e9}.example",
        "http://[]",
        "http://a[b].example",
        "hTTp://q)%0fYZ%Baa%E0%D0%2ED%28U[",
        "https://a.example/[x]",
        "https://[xyz]/",
        "HTTP://[0]",
        "http://[1:2:3]/",
        "https://a.example:port/",
        "HTtPs://%9a%fa%F6%4ff%83:%AD",
        "http://a:80:81/",
        "https://[::1",
        "https://[::1]x",
        "http://user@/",
        "https://example.com/#a#b",
        "https://example.com/?q#a#",
        "https://[2001:db8::1]:8443/",
        "http://user:pw@[::1]/",
    ];

    const GOOD_URLS: &[&str] = &[
        "https://acme.example",
        "http://localhost:8001",
        "HTTPS://Acme.example/logo.png?v=1",
        "HTTP://0",
        "https://a.example/p%20q?x=1&y=(2)#frag",
        "http://a.example:8080/x",
        "http://a.example:/",
        "http://u:p@acme.example:8443/p?q=1&r=%7E#f",
        "https://example.com/#a%23b",
        "https://example.com/p?q=a?b#f/g?h:@",
        "http://192.0.2.1:8080/",
        "https://acme.example#",
    ];

    /// URLs an `http(s)` field takes and a did:web cannot be: plain `http`, an IP
    /// address in each form a URL parser reads as one, a user, a query, a
    /// fragment, an empty port, and host names no DNS label allows.
    const BAD_DID_WEB_URLS: &[&str] = &[
        "http://acme.example",
        "https://192.0.2.1/",
        "https://192.0.2.1:8443/did.json",
        "https://127.1",
        "https://0x7f.1/",
        "https://acme.123",
        "https://acme.example/did.json?v=1",
        "https://acme.example/#key-1",
        "https://acme.example#",
        "https://ops@acme.example/",
        "https://acme.example:",
        "https://acme.example:/did.json",
        "https://acme.example.",
        "https://-acme.example",
        "https://acme-.example",
        "https://acme_corp.example",
        "https://acme..example",
        "https://[2001:db8::1]/",
    ];

    const GOOD_DID_WEB_URLS: &[&str] = &[
        "https://acme.example",
        "https://acme.example/.well-known/did.json",
        "HTTPS://Acme.Example:8443/user/alice/did.json",
        "https://localhost:8443",
        "https://xn--p1ai.example/p%20q/did.json",
        "https://1password.example/a:b@c/",
        "https://a.b-c.d.example/",
    ];

    #[test]
    fn a_contact_email_is_a_dot_string_at_a_host_name() {
        for bad in BAD_EMAILS {
            let patch = patch_with(|p| p.contact_email = Some((*bad).into()));
            assert!(patch.validate().is_err(), "{bad:?} was accepted");
        }
        for good in GOOD_EMAILS {
            let patch = patch_with(|p| p.contact_email = Some((*good).into()));
            assert!(patch.validate().is_ok(), "{good:?} was refused");
        }
    }

    #[test]
    fn the_brand_logo_url_is_an_http_or_https_url_with_a_host_name() {
        for bad in BAD_URLS {
            let patch = patch_with(|p| p.brand_logo_url = Some((*bad).into()));
            assert!(patch.validate().is_err(), "{bad:?} was accepted");
        }
        for good in GOOD_URLS {
            let patch = patch_with(|p| p.brand_logo_url = Some((*good).into()));
            assert!(patch.validate().is_ok(), "{good:?} was refused");
        }
    }

    /// The did:web method forbids an IP address and resolves over `https` to a
    /// host and a path, so the field that names the operator's did:web holds that
    /// and no more, where the logo field takes any `http(s)` URL with a host name.
    #[test]
    fn the_did_web_url_is_https_on_a_domain_name_as_did_web_has_it() {
        for bad in [BAD_URLS, BAD_DID_WEB_URLS].concat() {
            let patch = patch_with(|p| p.did_web_url = Some(bad.into()));
            assert!(patch.validate().is_err(), "{bad:?} was accepted");
        }
        for good in GOOD_DID_WEB_URLS {
            let patch = patch_with(|p| p.did_web_url = Some((*good).into()));
            assert!(patch.validate().is_ok(), "{good:?} was refused");
        }
    }

    /// The published description, as the node serves it.
    fn bundle() -> serde_json::Value {
        serde_json::from_str(include_str!("../../../api/openapi.bundled.json"))
            .expect("the bundled description is JSON")
    }

    /// The request schema states the limits `validate` enforces, value for value:
    /// a client that checks a patch against the schema is never refused by the
    /// node, and a generated request the schema calls malformed is never stored.
    /// The two are written separately, a Rust predicate and a pattern, and agreed
    /// only by hand until this test: the pattern once refused IPv6 hosts the node
    /// accepted.
    #[test]
    fn the_request_schema_accepts_exactly_what_validate_accepts() {
        let bundle = bundle();
        let properties = &bundle["components"]["schemas"]["UpdateOperatorConfig"]["properties"];
        type Set = fn(&mut UpdateOperatorConfig, String);
        let emails = [BAD_EMAILS, GOOD_EMAILS].concat();
        let urls = [BAD_URLS, GOOD_URLS, BAD_DID_WEB_URLS, GOOD_DID_WEB_URLS].concat();
        let fields: [(&str, &[&str], Set); 3] = [
            ("contactEmail", &emails, |p, v| p.contact_email = Some(v)),
            ("didWebUrl", &urls, |p, v| p.did_web_url = Some(v)),
            ("brandLogoUrl", &urls, |p, v| p.brand_logo_url = Some(v)),
        ];
        for (field, values, set) in fields {
            let schema = jsonschema::validator_for(&properties[field])
                .unwrap_or_else(|e| panic!("{field}'s schema compiles: {e}"));
            for value in values {
                let by_schema = schema.is_valid(&serde_json::json!(value));
                let by_node = patch_with(|p| set(p, (*value).into())).validate().is_ok();
                assert_eq!(
                    by_schema, by_node,
                    "{field} {value:?}: the schema says {by_schema}, the node says {by_node}"
                );
            }
        }
    }

    /// A fresh node answers `GET /operator` with the empty config, and its empty
    /// `contactEmail` is what the response schema allows there, with `format:
    /// email` asserted as a client that checks formats asserts it. A malformed
    /// address still fails it.
    #[test]
    fn a_fresh_nodes_empty_contact_email_is_what_the_response_schema_allows() {
        let bundle = bundle();
        let schema =
            &bundle["components"]["schemas"]["OperatorConfig"]["properties"]["contactEmail"];
        let validator = jsonschema::options()
            .should_validate_formats(true)
            .build(schema)
            .expect("contactEmail's response schema compiles");

        let fresh = OperatorConfig::empty("self_hosted").contact_email;
        assert!(validator.is_valid(&serde_json::json!(fresh)), "{fresh:?}");
        assert!(validator.is_valid(&serde_json::json!("ops@acme.example")));
        assert!(!validator.is_valid(&serde_json::json!("not-an-email")));
    }

    /// `operator_config.data_residency` has a `CHECK` for these two values, and the
    /// database's refusal of any other is a `500`. Case counts: it is compared as
    /// stored.
    #[test]
    fn data_residency_is_one_of_the_two_the_column_allows() {
        for bad in ["", "eu", "Global", "UK", "EU "] {
            let patch = patch_with(|p| p.data_residency = Some(bad.into()));
            assert!(patch.validate().is_err(), "{bad:?} was accepted");
        }
        for good in ["EU", "GLOBAL"] {
            let patch = patch_with(|p| p.data_residency = Some(good.into()));
            assert!(patch.validate().is_ok(), "{good:?} was refused");
        }
    }

    /// A NUL byte is what turned these into a `500`: it reaches a text column or
    /// a `jsonb` document, and PostgreSQL refuses both.
    #[test]
    fn control_characters_are_refused_in_free_text_and_feature_flags() {
        let patch = patch_with(|p| p.legal_name = Some("Acme\0 GmbH".into()));
        assert!(patch.validate().is_err());
        let patch = patch_with(|p| p.address = Some("Hauptstr. 1\u{202e}".into()));
        assert!(patch.validate().is_err());
        let patch =
            patch_with(|p| p.product_categories = Some(vec!["batteries".into(), "a\0b".into()]));
        assert!(patch.validate().is_err());
        let patch = patch_with(|p| {
            p.feature_flags = Some(serde_json::json!({ "outer": [{ "k\0": true }] }));
        });
        assert!(patch.validate().is_err());
        let patch = patch_with(|p| {
            p.feature_flags = Some(serde_json::json!({ "outer": ["nul\0inside"] }));
        });
        assert!(patch.validate().is_err());

        // What an address legitimately holds survives: a newline is not a control
        // character here, as in a passport's free text.
        let patch = patch_with(|p| p.address = Some("Hauptstr. 1\n10115 Berlin".into()));
        assert!(patch.validate().is_ok());
        let patch = patch_with(|p| p.feature_flags = Some(serde_json::json!({ "beta": true })));
        assert!(patch.validate().is_ok());
    }
}

#[cfg(test)]
mod verification_tests {
    use super::*;

    fn config_verified(at: Option<DateTime<Utc>>) -> OperatorConfig {
        OperatorConfig {
            registry_verified_at: at,
            ..OperatorConfig::empty("op")
        }
    }

    /// Never verified is not "verified long ago" — there is no expiry to report,
    /// and the operator cannot register.
    #[test]
    fn a_never_verified_operator_has_no_expiry_and_cannot_register() {
        let cfg = config_verified(None);
        assert!(cfg.registry_verification_expires_at().is_none());
        assert!(!cfg.registry_verification_is_current(Utc::now()));
    }

    /// The regulation caps verified status at three years from verification.
    #[test]
    fn verification_expires_three_years_after_it_was_granted() {
        let verified_at = Utc::now() - chrono::Duration::days(365);
        let cfg = config_verified(Some(verified_at));
        let expiry = cfg.registry_verification_expires_at().expect("has expiry");
        assert_eq!(expiry, verified_at + chrono::Duration::days(365 * 3));
        assert!(cfg.registry_verification_is_current(Utc::now()));
    }

    /// A day past the cap and registration is closed until re-verification.
    #[test]
    fn verification_lapses_once_the_cap_passes() {
        let cfg = config_verified(Some(Utc::now() - chrono::Duration::days(365 * 3 + 1)));
        assert!(!cfg.registry_verification_is_current(Utc::now()));
    }

    /// The boundary belongs to the expired side: at the instant of expiry the
    /// status is no longer current.
    #[test]
    fn the_expiry_instant_is_not_current() {
        let verified_at = Utc::now() - chrono::Duration::days(365 * 3);
        let cfg = config_verified(Some(verified_at));
        let expiry = cfg.registry_verification_expires_at().unwrap();
        assert!(!cfg.registry_verification_is_current(expiry));
        assert!(cfg.registry_verification_is_current(expiry - chrono::Duration::seconds(1)));
    }
}

#[cfg(test)]
mod registry_verification_patch_tests {
    use super::*;

    fn patch_verified_at(at: Option<DateTime<Utc>>) -> UpdateOperatorConfig {
        UpdateOperatorConfig {
            registry_verified_at: at,
            ..patch_none()
        }
    }

    fn patch_none() -> UpdateOperatorConfig {
        UpdateOperatorConfig {
            legal_name: None,
            trade_name: None,
            address: None,
            country: None,
            contact_email: None,
            did_web_url: None,
            product_categories: None,
            brand_primary: None,
            brand_secondary: None,
            brand_logo_url: None,
            custom_domain: None,
            data_residency: None,
            retention_policy_days: None,
            feature_flags: None,
            registry_verified_at: None,
            enterprise_size: None,
            responsibility: None,
        }
    }

    /// Recording the verification date is what lets a node start registering:
    /// without it the drain holds every submission.
    #[test]
    fn setting_the_verification_date_makes_the_operator_current() {
        let mut cfg = OperatorConfig::empty("op");
        assert!(
            !cfg.registry_verification_is_current(Utc::now()),
            "a fresh node is not verified"
        );

        patch_verified_at(Some(Utc::now() - chrono::Duration::days(1))).apply(&mut cfg);

        assert!(
            cfg.registry_verification_is_current(Utc::now()),
            "recording the date must unblock registration"
        );
    }

    /// Verification is an event that already happened. A future date would
    /// silently extend the three-year window derived from it — the one thing an
    /// operator must not be able to grant themselves.
    #[test]
    fn a_future_verification_date_is_refused() {
        let err = patch_verified_at(Some(Utc::now() + chrono::Duration::days(1)))
            .validate()
            .expect_err("a future date must be refused");
        assert!(err.contains("registryVerifiedAt"), "got: {err}");
    }

    /// Set-only, like every other field on this patch: omitting it must not
    /// erase a recorded date and silently stop registration.
    #[test]
    fn omitting_the_date_leaves_an_existing_one_untouched() {
        let verified = Utc::now() - chrono::Duration::days(10);
        let mut cfg = OperatorConfig {
            registry_verified_at: Some(verified),
            ..OperatorConfig::empty("op")
        };

        // A patch that changes something else entirely.
        UpdateOperatorConfig {
            brand_primary: Some("#000000".into()),
            ..patch_none()
        }
        .apply(&mut cfg);

        assert_eq!(cfg.registry_verified_at, Some(verified));
    }
}
