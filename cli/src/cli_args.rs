//! Argument parsing: the `Cli` entrypoint and every `clap` subcommand tree.

use clap::{Parser, Subcommand};

/// A count as the node takes it: digits only, and no more than its store can hold.
fn parse_delivery_count(value: &str) -> Result<u64, String> {
    value
        .bytes()
        .all(|byte| byte.is_ascii_digit())
        .then(|| value.parse::<u64>().ok())
        .flatten()
        .filter(|count| i64::try_from(*count).is_ok())
        .ok_or_else(|| format!("must be a whole number from 0 to {}", i64::MAX))
}

/// Odal Node — self-hosted installation manager
#[derive(Parser)]
#[command(name = "odal", version, about, long_about = None)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Option<Commands>,
    /// Operate against a named profile (dev / prod / …). Overrides $ODAL_PROFILE
    /// and the saved current profile. See `odal profile --help`.
    #[arg(long, global = true)]
    pub profile: Option<String>,
    /// Make this invocation safe to re-run. Sent as `Idempotency-Key` on the
    /// commands that create something; re-running with the same key returns the
    /// first outcome instead of creating a second resource.
    ///
    /// Intended for scripts: on a network error you cannot tell whether the
    /// write landed, and re-running blind is how duplicates happen. Pass the
    /// same value on the retry — and only on a retry of the *same* command, as
    /// a changed argument is a different request and is refused.
    ///
    /// Ignored by commands that create nothing; those are already safe to
    /// repeat.
    #[arg(long, global = true, value_name = "KEY")]
    pub idempotency_key: Option<String>,
    /// Re-run guided setup (connect · start · onboard). Bypasses the TTY guard.
    #[arg(long)]
    pub reconfigure: bool,
}

#[derive(Subcommand)]
pub enum Commands {
    // ── Infrastructure ───────────────────────────────────────────────────────
    /// Save connection config and scaffold docker/docker-compose.yml (for scripting/CI).
    /// Interactive operators: just run `odal` with no arguments.
    Init {
        /// Node origin, e.g. https://node.example.com. Sets both the vault and
        /// identity URLs, which the single-binary node serves on one origin.
        #[arg(long, conflicts_with = "vault_url")]
        node_url: Option<String>,
        /// Vault URL to save (default: http://localhost:8001/vault)
        #[arg(long)]
        vault_url: Option<String>,
        /// Resolver URL, e.g. https://dpp.example.com. Deployed separately from
        /// the node, so --node-url cannot derive it.
        #[arg(long)]
        resolver_url: Option<String>,
        /// API key to save to config
        #[arg(long)]
        api_key: Option<String>,
    },
    /// Start all services with Docker Compose
    Up,
    /// Stop all services
    Down,
    /// Show health status of all services
    Status,
    /// Report what the configured API key actually is (identity and scope)
    Whoami,
    /// Update the node: rebuild it from source inside a clone of the engine,
    /// otherwise pull the images for `ODAL_VERSION` (`latest` when unset)
    Update,
    // ── Onboarding & auth ────────────────────────────────────────────────────
    /// Onboard the operator and mint the first API key
    Bootstrap {
        #[arg(long)]
        legal_name: Option<String>,
        #[arg(long)]
        country: Option<String>,
        #[arg(long)]
        address: Option<String>,
        #[arg(long)]
        contact_email: Option<String>,
        #[arg(long)]
        did_web_url: Option<String>,
        #[arg(long)]
        admin_user: Option<String>,
        /// Admin password. Pass `-` to read it from stdin, or set
        /// `ADMIN_PASSWORD`. A literal value here lands in shell history and is
        /// readable by other local users via `ps`/`/proc/<pid>/cmdline` for the
        /// process lifetime, so it warns. `bootstrap` is the scripting/CI
        /// entrypoint (no interactive prompt); interactive operators should run
        /// `odal` instead.
        #[arg(long)]
        admin_pass: Option<String>,
        /// Mint an additional key, named cli-bootstrap-<suffix>, even if the node
        /// is already bootstrapped. Existing keys stay active
        #[arg(long)]
        force: bool,
    },
    /// View or update the operator configuration
    Operator {
        #[command(subcommand)]
        command: OperatorCommands,
    },
    /// Manage API keys, and rotate the node's signing key
    Key {
        #[command(subcommand)]
        command: KeyCommands,
    },
    // ── Registry identity ────────────────────────────────────────────────────
    /// Manage facilities (ESPR Annex III) stamped onto new passports
    Facility {
        #[command(subcommand)]
        command: FacilityCommands,
    },
    /// Manage economic-operator identifiers (ESPR Art. 13)
    #[command(name = "operator-id")]
    OperatorId {
        #[command(subcommand)]
        command: OperatorIdCommands,
    },
    /// Issue DPP access credentials for parties with a legitimate interest
    Credential {
        #[command(subcommand)]
        command: CredentialCommands,
    },
    /// Hold personal data outside a passport, where it can be erased (GDPR Art. 17)
    #[command(name = "personal-data")]
    PersonalData {
        #[command(subcommand)]
        command: PersonalDataCommands,
    },
    /// Record the ESPR Art. 24 and Art. 25 discards of unsold consumer products,
    /// and the documents that stand behind them.
    ///
    /// Not a passport: Art. 24's subject is an operator over a financial year,
    /// so these records belong to the operator and not to any product.
    #[command(name = "unsold-goods")]
    UnsoldGoods {
        #[command(subcommand)]
        command: UnsoldGoodsCommands,
    },
    /// Manage signed outbound webhooks (delivery of passport events)
    Webhook {
        #[command(subcommand)]
        command: WebhookCommands,
    },
    /// Install signed product group plugins (verified, persisted, hot-swapped)
    Plugin {
        #[command(subcommand)]
        command: PluginCommands,
    },
    /// Manage the signed compliance-ruleset channel (Compliance Current)
    Ruleset {
        #[command(subcommand)]
        command: RulesetCommands,
    },
    // ── Profiles / environments ──────────────────────────────────────────────
    /// Manage named connection profiles (dev / prod / …)
    Profile {
        #[command(subcommand)]
        command: ProfileCommands,
    },
    // ── Passport lifecycle ───────────────────────────────────────────────────
    /// Digital product passport commands (import, validate, publish, lifecycle, export)
    Passport {
        #[command(subcommand)]
        command: PassportCommands,
    },
    // ── Schema ───────────────────────────────────────────────────────────────
    /// Schema management commands
    Schema {
        #[command(subcommand)]
        command: SchemaCommands,
    },
    // ── Evidence verification ────────────────────────────────────────────────
    /// Verify an evidence dossier against the node, or locally with --offline
    /// (see `odal passport evidence` to generate one)
    ///
    /// VERIFIED means that nothing changed since the dossier was signed, and that
    /// the issuer publishes the key that signed it. The node looks the issuer up.
    /// With --offline, --did-file or --did-url says where the issuer's key is.
    /// Without either the answer is INTACT, SIGNER NOT CONFIRMED: anybody can put
    /// a key of their own into a dossier and sign it again.
    ///
    /// Exit 0 verified, 1 a check failed, 2 the dossier or the file given with
    /// --did-file could not be read, 3 nothing failed and a check could not be
    /// settled: the signer, the seal's certificate or the component tree.
    Verify {
        /// Stored dossier id, or path to a file holding a dossier or the record
        /// `odal passport evidence -o` wrote
        target: String,
        /// Verify a dossier file without contacting the node
        #[arg(long)]
        offline: bool,
        /// The issuer's DID document in a file, got from the issuer and not
        /// together with the dossier
        #[arg(
            long,
            value_name = "FILE",
            requires = "offline",
            conflicts_with = "did_url"
        )]
        did_file: Option<String>,
        /// Fetch the issuer's DID document from this address
        #[arg(long, value_name = "URL", requires = "offline")]
        did_url: Option<String>,
    },
    // ── Continuity snapshots ─────────────────────────────────────────────────
    /// Continuity-snapshot inspection — the static tier a passport is served
    /// from when the node is not there
    Snapshot {
        #[command(subcommand)]
        command: SnapshotCommands,
    },
    // ── Qualified seals ──────────────────────────────────────────────────────
    /// eIDAS qualified seal inspection
    Seal {
        #[command(subcommand)]
        command: SealCommands,
    },
    // ── Regulatory catalog ───────────────────────────────────────────────────
    /// Which product groups need a passport, from when, and under which acts
    #[command(name = "product-group")]
    ProductGroup {
        #[command(subcommand)]
        command: ProductGroupCommands,
    },
    /// Which dated obligations are coming, and the act behind each
    Obligations {
        /// First day to look at, as YYYY-MM-DD (today if omitted)
        #[arg(long)]
        from: Option<chrono::NaiveDate>,
        /// Last day to look at, as YYYY-MM-DD (five years on if omitted)
        #[arg(long)]
        to: Option<chrono::NaiveDate>,
        /// Output raw JSON, with every notice, instead of a list
        #[arg(long)]
        json: bool,
    },
    /// Download the CSV import template for a product group (the header row
    /// `odal passport import` expects; import it with `--product-group`)
    Template {
        /// Template key: the product group, or for a battery the group and its
        /// category (`battery-ev`). A key this node does not serve is refused
        /// with the list of keys it does.
        product_group: String,
        /// Output file (stdout if omitted)
        #[arg(short, long)]
        output: Option<String>,
    },
    // ── EU registry ──────────────────────────────────────────────────────────
    /// EU registry sync status — the rollup, or one passport's record
    /// (`odal registry handle` records a submission's correlation identifier
    /// for a registration waiting for a person)
    #[command(args_conflicts_with_subcommands = true)]
    Registry {
        /// Passport ID (operator-wide rollup if omitted)
        id: Option<String>,
        /// Output raw JSON instead of a summary
        #[arg(long)]
        json: bool,
        #[command(subcommand)]
        command: Option<RegistryCommands>,
    },
    // ── Insight ──────────────────────────────────────────────────────────────
    /// Operator-wide scan telemetry — how often your passports were resolved
    /// (per-passport detail: `odal passport stats <id>`)
    Stats {
        /// Trailing window in days (default 30)
        #[arg(long, default_value = "30")]
        days: u32,
        /// Output raw JSON instead of a summary
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand)]
pub enum PassportCommands {
    /// List or search passports (id, name, status) — no ID needed
    List {
        /// Filter by status (draft, active, suspended, superseded, retired,
        /// deactivated)
        #[arg(long)]
        status: Option<String>,
        /// Free-text search across product name, batch, and manufacturer
        #[arg(long)]
        q: Option<String>,
        /// Filter to passports stamped with this exact facility identifier
        /// (see `odal facility list`)
        #[arg(long = "facility-id")]
        facility_id: Option<String>,
        /// Maximum results (server caps at 100)
        #[arg(long, default_value = "50")]
        limit: u32,
        /// Output raw JSON instead of a table
        #[arg(long)]
        json: bool,
    },
    /// Show one passport
    Show {
        /// Passport ID
        id: String,
        /// Output the whole passport as JSON instead of a summary
        #[arg(long)]
        json: bool,
    },
    /// Change a draft. A published passport is corrected with `amend` instead.
    Update {
        /// Passport ID of the draft
        id: String,
        /// Path to a JSON file holding the change: productName, co2ePerUnit,
        /// repairabilityScore, productGroupData, componentRefs or personalData.
        /// Each one replaces the stored one as a whole, so give a
        /// `productGroupData` complete (`odal passport show <id> --json` prints it)
        #[arg(long)]
        patch: String,
    },
    /// List the earlier versions of a passport: how it stood before each change
    Versions {
        /// Passport ID
        id: String,
        /// Only the version that was current at this instant, for example
        /// 2027-02-18T09:00:00Z
        #[arg(long = "as-of", value_name = "INSTANT")]
        as_of: Option<String>,
        /// Output the versions whole, as JSON, instead of a table
        #[arg(long)]
        json: bool,
    },
    /// Import passports from a CSV/TSV or JSON file (created as drafts)
    Import {
        /// Path to the CSV/TSV/JSON file
        file: String,
        /// The product group a CSV file is imported under, as `odal
        /// product-group list` prints it (`battery` for every `battery-*`
        /// template). Needed for a file with no `productGroup` column, which is
        /// what `odal template` writes. A JSON file states its own.
        #[arg(long = "product-group")]
        product_group: Option<String>,
    },
    /// Validate draft passports, or dry-run a passport body from a file
    Validate {
        /// Path to a passport JSON body to dry-run against the node. Nothing is
        /// created. Omit to validate the passports already stored as drafts.
        file: Option<String>,
    },
    /// Sign and publish draft passports (all drafts, or a specific ID)
    ///
    /// Given the ID of a suspended passport, it publishes that passport again.
    /// Do not use this alone to reinstate one flagged in a key-compromise
    /// inventory; its successor must be verified before public access resumes.
    Publish {
        /// Specific passport ID to publish: a draft, or a suspended passport to
        /// publish again (publishes all drafts if omitted)
        id: Option<String>,
    },
    /// Suspend a published passport (serves 410 Gone)
    Suspend {
        /// Passport ID
        id: String,
    },
    /// Retire a passport (terminal state)
    ///
    /// Refused until the product group's retention period, counted from
    /// publication, has passed; the refusal names the date. The operator's
    /// `--retention-policy-days` setting does not change it.
    Retire {
        /// Passport ID
        id: String,
    },
    /// Show a passport's audit trail
    History {
        /// Passport ID
        id: String,
    },
    /// Show a passport's scan telemetry — resolutions and QR renders (aggregate)
    Stats {
        /// Passport ID
        id: String,
        /// Trailing window in days (default 30)
        #[arg(long, default_value = "30")]
        days: u32,
        /// Output raw JSON instead of a summary
        #[arg(long)]
        json: bool,
    },
    /// Generate and store a signed evidence dossier (`odal verify` checks
    /// it) — proof + audit chain + transfer chain in one document.
    Evidence {
        /// Passport ID
        id: String,
        /// Output file (stdout if omitted)
        #[arg(short, long)]
        output: Option<String>,
    },
    /// Export passports to JSON or CSV
    Export {
        /// Output format
        #[arg(long, default_value = "json")]
        format: String,
        /// Filter by status (draft, active, suspended, superseded, retired,
        /// deactivated)
        #[arg(long)]
        status: Option<String>,
        /// Output file (stdout if omitted)
        #[arg(short, long)]
        output: Option<String>,
    },
    /// Correct a published passport by issuing a successor. The passport in the
    /// path moves to the terminal `superseded` state and the new record is
    /// returned — a different ID from the one you passed.
    Amend {
        /// Passport ID to correct
        id: String,
        /// Path to a JSON file holding the correction. Only the patchable
        /// content fields take effect (productName, co2ePerUnit,
        /// repairabilityScore, productGroupData, componentRefs); the product
        /// group, schema version, manufacturer and lineage are fixed at
        /// issuance.
        #[arg(long)]
        patch: String,
        /// Why the passport is being corrected — recorded on the superseded
        /// record's audit entry beside the successor's id
        #[arg(long)]
        reason: Option<String>,
        /// Output raw JSON instead of a summary
        #[arg(long)]
        json: bool,
    },
    /// Supersede a published passport with one that already exists.
    ///
    /// The successor must already be published and must already carry
    /// `supersedesId` pointing back at this passport — that link is declared
    /// when the successor is created and is only checked here. Use `amend`
    /// instead when the replacement is a correction of this record rather than
    /// a passport created independently.
    Supersede {
        /// Passport ID to supersede
        id: String,
        /// The successor's passport ID
        #[arg(long = "superseded-by")]
        superseded_by: String,
        /// Why the passport is being superseded
        #[arg(long)]
        reason: Option<String>,
        /// Output raw JSON instead of a summary
        #[arg(long)]
        json: bool,
    },
    /// Re-run the plausibility lint pack and store the refreshed findings.
    /// Findings are advisory — they never gate publish.
    Lint {
        /// Passport ID
        id: String,
        /// Output raw JSON instead of a summary
        #[arg(long)]
        json: bool,
    },
    /// Declare a passport end-of-life (terminal). The record is retained,
    /// never deleted — the passport outlives the product.
    Eol {
        /// Passport ID
        id: String,
        /// Why the product reached end-of-life
        #[arg(long, value_parser = ["recycled", "destroyed", "exported", "lost"])]
        reason: String,
        /// The derogation a destruction relies on: a point of Art. 2 of
        /// Delegated Regulation (EU) 2026/296 by its name, such as
        /// `damagedOrContaminated`. The node asks for one only where the
        /// ESPR Art. 25(1) ban reaches the product
        #[arg(long)]
        derogation: Option<String>,
        /// Whether the product was an unsold consumer product — required for
        /// `--reason destroyed`, since a passport does not record it
        #[arg(long, value_name = "true|false")]
        unsold: Option<bool>,
        /// Free-text note recorded with the declaration
        #[arg(long)]
        notes: Option<String>,
        /// The discard record that documents this destruction, by its id. Only
        /// with `--reason destroyed`. The record must cite the same derogation
        /// point as `--derogation`, or both must cite none
        #[arg(long = "discard-record", value_name = "RECORD_ID")]
        discard_record: Option<String>,
    },
    /// Walk and verify the component (BOM) tree — checks each node's signed
    /// public view against the hash pinned by its parent, and its signature
    Tree {
        /// Passport ID of the tree root
        id: String,
        /// Output raw JSON instead of a summary
        #[arg(long)]
        json: bool,
    },
    /// Find a passport by its business identity rather than its ID
    Find {
        /// Product group key (battery, textile, …)
        #[arg(long = "product-group")]
        product_group: String,
        /// Product identifier: the GTIN-14 for a GS1 identifier, else the
        /// identification link or DID
        #[arg(long)]
        identifier: String,
        /// Batch identifier
        #[arg(long)]
        batch: Option<String>,
        /// Output raw JSON instead of a summary
        #[arg(long)]
        json: bool,
    },
    /// Transfer responsibility for a passport to another economic operator
    Transfer {
        #[command(subcommand)]
        command: TransferCommands,
    },
}

#[derive(Subcommand)]
pub enum TransferCommands {
    /// Sign a pending handover onto the passport's transfer chain. Only a
    /// published passport can be transferred.
    //
    // Boxed, and its eleven arguments held in their own struct: two full
    // economic operators inline would make every variant of this enum — and
    // so every variant of `Commands` above it — as large as this one. A `//`
    // comment, not `///`: clap prints a variant's doc comment as its help.
    Initiate(Box<TransferInitiateArgs>),
    /// Countersign a pending handover and complete it
    Accept {
        /// Passport ID
        id: String,
    },
    /// End a pending handover as refused (terminal — frees the chain)
    Reject {
        /// Passport ID
        id: String,
    },
    /// End a pending handover as withdrawn (terminal — frees the chain)
    Cancel {
        /// Passport ID
        id: String,
    },
}

/// Both sides of a handover: who is giving responsibility up and who is taking
/// it on. The API needs a complete `ResponsibleOperator` for each, so all four
/// fields of each are required.
#[derive(clap::Args)]
pub struct TransferInitiateArgs {
    /// Passport ID
    pub id: String,
    /// DID of the outgoing operator — must match the chain head
    #[arg(long = "from-did")]
    pub from_did: String,
    /// Legal name of the outgoing operator
    #[arg(long = "from-name")]
    pub from_name: String,
    /// Supply-chain role of the outgoing operator
    #[arg(long = "from-role", value_parser = operator_role_values())]
    pub from_role: String,
    /// ISO 3166-1 alpha-2 country of the outgoing operator
    #[arg(long = "from-country")]
    pub from_country: String,
    /// DID of the incoming operator
    #[arg(long = "to-did")]
    pub to_did: String,
    /// Legal name of the incoming operator
    #[arg(long = "to-name")]
    pub to_name: String,
    /// Supply-chain role of the incoming operator
    #[arg(long = "to-role", value_parser = operator_role_values())]
    pub to_role: String,
    /// ISO 3166-1 alpha-2 country of the incoming operator
    #[arg(long = "to-country")]
    pub to_country: String,
    /// Why responsibility is moving
    #[arg(long, value_parser = transfer_reason_values())]
    pub reason: String,
    /// Free-text note recorded on the transfer
    #[arg(long)]
    pub notes: Option<String>,
}

/// Serialize core enums for clap's value parser using the API's wire spelling.
fn enum_values<T: serde::Serialize>(values: &[T]) -> clap::builder::PossibleValuesParser {
    let values: Vec<String> = values
        .iter()
        .map(|value| {
            serde_json::to_value(value)
                .expect("core enum serializes")
                .as_str()
                .expect("core enum serializes as a string")
                .to_owned()
        })
        .collect();

    clap::builder::PossibleValuesParser::new(values)
}

fn operator_role_values() -> clap::builder::PossibleValuesParser {
    enum_values(dpp_domain::OperatorRole::ALL)
}

fn transfer_reason_values() -> clap::builder::PossibleValuesParser {
    enum_values(dpp_domain::transfer::TransferReason::ALL)
}

fn lawful_basis_values() -> clap::builder::PossibleValuesParser {
    enum_values(&crate::commands::personal_data::LAWFUL_BASES)
}

#[derive(Subcommand)]
pub enum ProductGroupCommands {
    /// List every product group this node knows of, with whether a passport is
    /// required and from when
    List {
        /// Show only groups a passport is already required for
        #[arg(long)]
        required: bool,
        /// Output raw JSON instead of a table
        #[arg(long)]
        json: bool,
    },
    /// Show one product group's obligation in full, including the acts behind it
    Show {
        /// Product group key (battery, textile, toy, …)
        product_group: String,
        /// Output raw JSON instead of a summary
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand)]
pub enum SchemaCommands {
    /// Check if a schema update is available
    Check,
    /// List every product group with a schema, and the version this node serves
    List {
        /// Output raw JSON instead of a table
        #[arg(long)]
        json: bool,
    },
    /// Print a product group's JSON Schema
    Show {
        /// Product group key (battery, textile, …)
        product_group: String,
        /// Schema version (the node's current one if omitted)
        version: Option<String>,
        /// Output file (stdout if omitted)
        #[arg(short, long)]
        output: Option<String>,
    },
}

// `Set` is one `Option<String>` per field it can change, parsed once at start-up and
// matched once: boxing it would add an allocation and a deref to say nothing.
#[allow(clippy::large_enum_variant)]
#[derive(Subcommand)]
pub enum OperatorCommands {
    /// Print the current operator configuration
    Show,
    /// Update operator fields (pass one or more)
    Set {
        #[arg(long)]
        legal_name: Option<String>,
        #[arg(long)]
        trade_name: Option<String>,
        #[arg(long)]
        address: Option<String>,
        #[arg(long)]
        country: Option<String>,
        #[arg(long)]
        contact_email: Option<String>,
        #[arg(long)]
        did_web_url: Option<String>,
        #[arg(long)]
        retention_policy_days: Option<i64>,
        /// The role you answer in for ESPR Annex III point (k), as the node spells
        /// it: manufacturer, importer, authorisedRepresentative,
        /// fulfilmentServiceProvider, … Stated with the law that makes you
        /// answerable, and never defaulted.
        #[arg(long, requires = "responsible_law_group")]
        responsible_role: Option<String>,
        /// The law that makes you answerable: marketSurveillanceArt4 or
        /// generalProductSafety. For any other Union law, use --responsible-law.
        #[arg(long, group = "responsible_law_group", requires = "responsible_role")]
        responsible_basis: Option<String>,
        /// The other Union law that makes you answerable, cited as it would be:
        /// "Article 7 of Regulation (EU) 2017/745". Instead of --responsible-basis.
        #[arg(long, group = "responsible_law_group", requires = "responsible_role")]
        responsible_law: Option<String>,
    },
}

#[derive(Subcommand)]
pub enum ProfileCommands {
    /// List all profiles (the active one is marked with `*`)
    List,
    /// Show one profile's settings (active profile if no name given)
    Show {
        /// Profile name (defaults to the active profile)
        name: Option<String>,
    },
    /// Switch the active profile
    Use {
        /// Profile name
        name: String,
    },
    /// Create a new profile
    Create {
        /// Profile name
        name: String,
        /// Node origin, e.g. https://node.example.com. The single-binary node
        /// serves the vault and identity sub-routers on one origin, so this
        /// sets both. It cannot set the resolver, which deploys separately.
        #[arg(long, conflicts_with = "vault_url")]
        node_url: Option<String>,
        /// Vault URL for the new profile
        #[arg(long)]
        vault_url: Option<String>,
        /// Resolver URL, e.g. https://dpp.example.com. The resolver is a
        /// separate deployment on its own host, so it is never derived from
        /// --node-url; a prod profile that omits it keeps the localhost
        /// default and `odal status` will report the resolver unreachable.
        #[arg(long)]
        resolver_url: Option<String>,
        /// Environment kind: dev or prod (inferred from the URL if omitted)
        #[arg(long)]
        kind: Option<String>,
        /// Overwrite an existing profile of the same name. Its stored API key
        /// is kept only if the vault URL stays the same
        #[arg(long)]
        force: bool,
    },
    /// Remove a profile
    Remove {
        /// Profile name
        name: String,
    },
    /// Rename a profile
    Rename {
        /// Current name
        old: String,
        /// New name
        new: String,
    },
}

#[derive(Subcommand)]
pub enum KeyCommands {
    /// Create a new API key (prints the secret once)
    ///
    /// Without --scope the key is an admin key, which can do everything,
    /// including creating more keys. Give an integration the narrowest scope it
    /// needs.
    Create {
        /// A label for the key
        name: String,
        /// What the key may do: `read` (read only), `write` (also create and
        /// change passports) or `admin` (also manage keys, webhooks and the
        /// operator)
        #[arg(long, value_enum, default_value_t = KeyScope::Admin)]
        scope: KeyScope,
        /// Adopt the new key as this profile's active credential
        #[arg(long = "use")]
        use_key: bool,
    },
    /// List API keys (prefix only)
    List,
    /// Revoke an API key by id
    Revoke {
        /// API key id
        id: String,
    },
    /// Rotate this node's SIGNING key (not an API key)
    ///
    /// Replaces the key the node signs passports and credentials with. API keys
    /// are not touched and keep working. By default the old key is archived, not
    /// revoked, so earlier signatures still verify. Use --compromised to revoke
    /// the old key as part of the rotation; earlier signatures then fail against
    /// the current DID document.
    ///
    /// Choosing es256, es384 or es512 is one-way for this release. Once the key
    /// store holds an EC key, even an archived one, the node cannot be rolled back
    /// to a build from before dpp-core 0.25.0, because that build refuses the store.
    /// Back up the key store first. Rotating back to eddsa does not undo it.
    ///
    /// es256 is the algorithm every verifier is expected to support. es512 (P-521)
    /// is not verified everywhere, so choose it only when a deployment policy
    /// requires it.
    ///
    /// Needs an admin key. A retry after a lost answer rotates again unless the
    /// invocation carries --idempotency-key.
    Rotate {
        /// The algorithm of the new key. Without it, the new key keeps the
        /// algorithm of the key it replaces
        #[arg(long, value_parser = ["eddsa", "es256", "es384", "es512"])]
        algorithm: Option<String>,
        /// Revoke the replaced key atomically with rotation after a compromise.
        /// Keeps the current algorithm; cannot be combined with --algorithm.
        #[arg(long, conflicts_with = "algorithm")]
        compromised: bool,
    },
    /// Adopt an existing API key secret as this profile's active credential.
    ///
    /// Prefer `-` (read from stdin), the `ODAL_API_SECRET` environment
    /// variable, or the interactive prompt (omit the argument) so the secret
    /// does not land in shell history or `ps`/`/proc/<pid>/cmdline`.
    Use {
        /// The `odal_sk_…` secret to save. Pass `-` to read it from stdin. If
        /// omitted, it is read from `ODAL_API_SECRET` or prompted for without
        /// echoing to the terminal. A literal value warns, because it is
        /// visible in shell history and the process table.
        secret: Option<String>,
    },
}

/// The scope an API key is created with. Spelled as the node spells it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, clap::ValueEnum)]
pub enum KeyScope {
    Read,
    Write,
    Admin,
}

impl KeyScope {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Read => "read",
            Self::Write => "write",
            Self::Admin => "admin",
        }
    }
}

#[derive(Subcommand)]
pub enum FacilityCommands {
    /// List configured facilities (the default is marked with `*`)
    List,
    /// Add a facility (e.g. a GLN). Use --default to make it the default.
    Add {
        /// Human-readable facility name
        #[arg(long)]
        name: String,
        /// Identifier scheme (e.g. `gln`, `national`)
        #[arg(long, default_value = "gln")]
        scheme: String,
        /// Identifier value (e.g. the 13-digit GLN)
        #[arg(long)]
        value: String,
        /// ISO 3166-1 alpha-2 country code
        #[arg(long)]
        country: String,
        /// Optional street address
        #[arg(long)]
        address: Option<String>,
        /// Make this the default facility (stamped on new passports)
        #[arg(long)]
        default: bool,
    },
    /// Make a facility the default (stamped on new passports)
    SetDefault {
        /// Facility id
        id: String,
    },
    /// Remove a facility by id
    Remove {
        /// Facility id
        id: String,
    },
    /// Show a facility's append-only provenance trail (retire, restore,
    /// default changes)
    Audit {
        /// Facility id
        id: String,
    },
}

#[derive(Subcommand)]
pub enum OperatorIdCommands {
    /// List configured operator identifiers (the primary is marked with `*`)
    List,
    /// Add an operator identifier. Use --primary to make it the primary.
    Add {
        /// Identifier scheme (e.g. `vat`, `lei`, `eori`, `duns`)
        #[arg(long)]
        scheme: String,
        /// Identifier value (e.g. the VAT or LEI string)
        #[arg(long)]
        value: String,
        /// Optional human-readable label
        #[arg(long)]
        label: Option<String>,
        /// Make this the primary identifier (stamped on new passports)
        #[arg(long)]
        primary: bool,
    },
    /// Make an operator identifier the primary (stamped on new passports)
    SetPrimary {
        /// Operator identifier id
        id: String,
    },
    /// Remove an operator identifier by id
    Remove {
        /// Operator identifier id
        id: String,
    },
    /// Show an identifier's append-only provenance trail (retire, restore,
    /// primary changes)
    Audit {
        /// Operator identifier id
        id: String,
    },
}

#[derive(Subcommand)]
pub enum PluginCommands {
    /// Install a signed product group plugin. Uploads the `.wasm` and its sibling
    /// `<file>.sig`; the node verifies the signature against its pinned publisher
    /// key, gates the ABI, persists it, and hot-swaps it into service — no restart.
    Install {
        /// Path to the `.wasm` plugin file (its detached signature must sit
        /// alongside it as `<file>.sig`)
        file: String,
    },
}

#[derive(Subcommand)]
pub enum RulesetCommands {
    /// Re-read the signed ruleset channel now and hot-swap a verified bundle.
    /// The node verifies the manifest against its pinned publisher key, refuses
    /// a bundle that is not yet effective or older than the one in force, and
    /// swaps atomically — no restart. The node also polls on its own; this is
    /// how you say "take it now".
    Reload,
}

#[derive(Subcommand)]
pub enum CredentialCommands {
    /// Issue an access credential for a repairer, recycler or other holder of a
    /// legitimate interest.
    ///
    /// The node signs with its own key, so the credential says "this operator
    /// attests that this party holds this role" — a claim the operator is
    /// uniquely placed to make about its own network. Authority roles
    /// (market surveillance, customs, notified body) are refused: that standing
    /// is conferred by a member state, not asserted by an operator.
    ///
    /// Nothing can withdraw a credential once issued — this node publishes no
    /// revocation status list — so the lifetime is the only control and is
    /// capped at 90 days.
    Issue {
        /// DID of the party being vouched for, e.g. did:web:repairs.example
        holder_did: String,
        /// Legal name of the holder
        #[arg(long)]
        name: String,
        /// Role granted: authorised_repairer, recycler, remanufacturer,
        /// preparer_for_reuse, distributor, or any other label for a custom role
        #[arg(long, default_value = "authorised_repairer")]
        role: String,
        /// ISO 3166-1 alpha-2 country of the holder's registration
        #[arg(long)]
        country: String,
        /// Product groups the credential covers. Omit to cover all of them.
        #[arg(long, value_delimiter = ',')]
        product_groups: Vec<String>,
        /// Product categories the credential covers within those groups, e.g.
        /// ev,lmt. Omit to cover all of them. Needs --product-groups; the node
        /// refuses a category no named group's passports can state.
        #[arg(long, value_delimiter = ',')]
        product_categories: Vec<String>,
        /// Lifetime in days (1-90)
        #[arg(long)]
        valid_for_days: Option<i64>,
    },
}

#[derive(Subcommand)]
pub enum PersonalDataCommands {
    /// Hold personal data for one field of a draft, and say so in the draft
    ///
    /// A published passport is signed and copied, so nothing can be taken out of it.
    /// Data that may have to be erased is held outside it, in a record the passport
    /// names. No command gives the content out again.
    Add {
        /// Passport ID of the draft
        id: String,
        /// The field it is about, as the product group's schema names it, for
        /// example repairHistoryUrl or usageHistory.negativeEvents. The node
        /// lists the fields it accepts when it refuses one
        #[arg(long)]
        field: String,
        /// The lawful basis of GDPR Art. 6(1) for holding it
        #[arg(long, value_parser = lawful_basis_values())]
        basis: String,
        /// A file holding the content as JSON, or `-` to read it from stdin
        #[arg(long)]
        file: String,
    },
    /// List the records held for a passport, never their content
    List {
        /// Passport ID
        id: String,
        /// Output raw JSON instead of a table
        #[arg(long)]
        json: bool,
    },
    /// Erase a record's content for good, as a withdrawn consent requires
    Erase {
        /// The record, as `list` prints it
        record: String,
    },
}

#[derive(Subcommand)]
pub enum UnsoldGoodsCommands {
    /// Record one discard of unsold consumer products from a JSON file.
    ///
    /// The file holds the record as dpp-core's discard-record schema describes
    /// it. The node checks it against that schema as sent and answers what is
    /// wrong, so the shape is not restated here.
    Record {
        /// The JSON file holding the discard record
        file: std::path::PathBuf,
        /// A passport of a unit this discard discards. Repeat for each one.
        #[arg(long = "passport")]
        passports: Vec<String>,
    },
    /// List the discard records of a financial year, earliest discard first
    List {
        /// First day of the financial year, as YYYY-MM-DD
        #[arg(long)]
        start: String,
        /// Last day of the financial year, as YYYY-MM-DD
        #[arg(long)]
        end: String,
        /// Output raw JSON instead of a table
        #[arg(long)]
        json: bool,
    },
    /// Export discard records and their evidence files for an inclusive date range
    Export {
        /// First discard date to include, as YYYY-MM-DD
        #[arg(long)]
        from: String,
        /// Last discard date to include, as YYYY-MM-DD
        #[arg(long)]
        to: String,
        /// Destination ZIP file
        #[arg(long)]
        out: std::path::PathBuf,
    },
    /// List evidence files whose bytes have passed their retention period
    Erasable,
    /// Erase evidence files that `erasable` lists; requires --yes
    Erase {
        /// The files, by the hashes `erasable` prints
        #[arg(required = true)]
        sha256: Vec<String>,
        /// Confirm that the bytes of these files are erased for good
        #[arg(long)]
        yes: bool,
    },
    /// Attach a document to a discard record under an evidence kind
    Attach {
        /// The discard record's id
        record: String,
        /// The evidence kind, as dpp-core names it, for example deliveryDocumentation
        #[arg(long)]
        kind: String,
        /// The document to attach
        #[arg(long)]
        file: std::path::PathBuf,
        /// Delivery count stated by the document
        #[arg(long, value_name = "COUNT", value_parser = parse_delivery_count)]
        units: Option<u64>,
        /// Delivery mass stated by the document, in grams
        #[arg(long, value_name = "GRAMS", value_parser = parse_delivery_count)]
        grams: Option<u64>,
    },
    /// Show the evidence a discard record still lacks
    Missing {
        /// The discard record's id
        record: String,
    },
    /// Draft a financial year's unsold-goods disclosure
    Disclosure {
        #[command(subcommand)]
        command: UnsoldGoodsDisclosureCommands,
    },
}

#[derive(Subcommand)]
pub enum UnsoldGoodsDisclosureCommands {
    /// Compute a draft from the operator's discard records without storing it
    Draft {
        /// First day of the financial year, as YYYY-MM-DD
        #[arg(long)]
        financial_year_start: String,
        /// Last day of the financial year, as YYYY-MM-DD
        #[arg(long)]
        financial_year_end: String,
        /// JSON file holding entity, lineDescriptions and the measures
        #[arg(long)]
        input: std::path::PathBuf,
        /// Output the full draft as JSON
        #[arg(long)]
        json: bool,
    },
    /// Publish the next immutable version of a financial year's disclosure
    Publish {
        /// First day of the financial year, as YYYY-MM-DD
        #[arg(long)]
        financial_year_start: String,
        /// Last day of the financial year, as YYYY-MM-DD
        #[arg(long)]
        financial_year_end: String,
        /// JSON file holding entity, lineDescriptions and the two measures
        #[arg(long)]
        input: Option<std::path::PathBuf>,
        /// Link to the sustainability report instead of publishing a computed report
        #[arg(long, requires = "published_on")]
        sustainability_report_url: Option<String>,
        /// Publication date of the linked sustainability report
        #[arg(long, requires = "sustainability_report_url")]
        published_on: Option<String>,
        /// The latest stored version being corrected
        #[arg(long)]
        supersedes: Option<String>,
    },
    /// List every published disclosure version
    List {
        /// Output raw JSON instead of a table
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand)]
pub enum WebhookCommands {
    /// List configured webhook subscriptions
    List,
    /// Add a subscription. Omit --events to receive all events.
    Add {
        /// Receiver URL (must be https)
        url: String,
        /// Event filter — comma-separated subjects, e.g.
        /// `dpp.passport.published,dpp.passport.suspended`. Omit for all events.
        #[arg(long, value_delimiter = ',')]
        events: Vec<String>,
        /// Optional human-readable label
        #[arg(long)]
        description: Option<String>,
    },
    /// Send a test delivery to a subscription
    Test {
        /// Webhook subscription id
        id: String,
    },
    /// Deactivate a subscription by id
    ///
    /// Nothing more is sent to it, neither new events nor deliveries already
    /// queued. It stays in `webhook list` as inactive.
    Remove {
        /// Webhook subscription id
        id: String,
    },
}

#[derive(Subcommand)]
pub enum SnapshotCommands {
    /// Check a continuity snapshot's signed freshness bound.
    ///
    /// Answers one question about a copy served off the static tier: is the
    /// `validUntil` on it proven, and has it passed? The key is supplied rather
    /// than discovered, because this command exists for the case where the node
    /// is unreachable — and on a single-binary deployment the node is also what
    /// serves the DID document, so there is no key to discover.
    ///
    /// Verifies the **outer** snapshot proof only. A consumer serving passport
    /// content still needs the publish-time `publicJwsSignature`, which is a
    /// separate check with a separate answer.
    #[command(group(
        clap::ArgGroup::new("trust").required(true).args(["key", "did_url"])
    ))]
    Verify {
        /// Path to a snapshot JSON file, or an http(s) URL to fetch one from
        target: String,
        /// The operator's public key: base64url Ed25519, or a JWK carrying its curve
        //
        // 🚨 `allow_hyphen_values`: the key is **base64url**, whose alphabet
        // includes `-`. Roughly one key in sixty-four begins with one, and
        // without this clap reads `--key -Sxy…` as an unknown flag and exits 2.
        // Intermittent by construction — it depends on the operator's key, not
        // on anything they typed.
        #[arg(long, value_name = "KEY", allow_hyphen_values = true)]
        key: Option<String>,
        /// Fetch the key from a `did:web` document at this URL instead. Only
        /// useful when the DID document is served from somewhere the node's
        /// outage does not take down with it.
        #[arg(long, value_name = "URL")]
        did_url: Option<String>,
        /// Output the verdict as JSON instead of a summary
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand)]
pub enum RegistryCommands {
    /// Record the registry's correlation identifier for a submission this node
    /// lost the handle of — what a registration says it is waiting for a person
    /// to do. The node reads the submission back from the registry and refuses
    /// unless it reports this passport's identifier, so a typo is not recorded.
    /// Requires an admin credential
    Handle {
        /// Passport ID
        id: String,
        /// The submission's correlation identifier, as the registry's own
        /// interface lists it
        correlation_id: String,
        /// Output the raw route response instead of a summary
        #[arg(long)]
        json: bool,
    },
    /// Give up on a registration the registry never accepted, once the node has
    /// read the registry's task list and found nothing for the passport. Only
    /// after an attempt has failed; a registration the registry holds is never
    /// abandoned from here. The passport stays published. Requires an admin
    /// credential
    Abandon {
        /// Passport ID
        id: String,
        /// Why the registration is being given up on (kept in the audit trail)
        #[arg(long)]
        reason: String,
        /// Output the raw route response instead of a summary
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand)]
pub enum SealCommands {
    /// Show sealing state. With no ID: how many published passports are
    /// unsealed, operator-wide. With an ID: that passport's seal, its signing
    /// certificate, and whether it still covers the current signature
    Status {
        /// Passport ID. Omit for the operator-wide summary.
        id: Option<String>,
        /// Output the raw route response instead of a summary
        #[arg(long)]
        json: bool,
    },
    /// Queue a replacement seal for a passport whose stored seal does not
    /// verify. Costs a seal: the node re-arms a row it already paid for, which
    /// is justified only because what it holds is worthless. Refused unless the
    /// seal is demonstrably broken, checked at the moment you ask
    Repair {
        /// Passport ID
        id: String,
        /// Output the raw route response instead of a summary
        #[arg(long)]
        json: bool,
    },
}

#[cfg(test)]
mod tests {
    use clap::Parser as _;

    use super::{Cli, Commands, UnsoldGoodsCommands};

    #[test]
    fn attach_accepts_delivery_figure_counts() {
        let cli = Cli::try_parse_from([
            "odal",
            "unsold-goods",
            "attach",
            "record-id",
            "--kind",
            "deliveryDocumentation",
            "--file",
            "delivery-note.pdf",
            "--units",
            "12",
            "--grams",
            "8600",
        ])
        .expect("valid delivery counts");

        match cli.command.expect("a command") {
            Commands::UnsoldGoods {
                command:
                    UnsoldGoodsCommands::Attach {
                        units: Some(12),
                        grams: Some(8600),
                        ..
                    },
            } => {}
            _ => panic!("the delivery counts reach the attach command"),
        }
    }

    #[test]
    fn attach_refuses_delivery_counts_outside_bigint() {
        for value in ["", "-1", "+1", "9223372036854775808", "1.5"] {
            let result = Cli::try_parse_from([
                "odal",
                "unsold-goods",
                "attach",
                "record-id",
                "--kind",
                "deliveryDocumentation",
                "--file",
                "delivery-note.pdf",
                "--units",
                value,
            ]);
            assert!(result.is_err(), "`{value}` is not a valid delivery count");
        }
    }
}
