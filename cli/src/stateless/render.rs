//! Presentation-free outcome types are rendered here.  Every public function
//! in this module accepts a typed outcome from `core/` and writes to stdout
//! (or a file for export).  No business logic lives here — callers decide
//! whether to bail based on the same outcome value.

use std::io::Write as _;

use anyhow::Result;
use console::style;
use dpp_types::evidence::{CheckStatus, ISSUER_KEY_CHECK, VerificationReport};
use dpp_vc::SnapshotBound;

use crate::config::{Config, EnvKind};
use crate::core::types::{
    ApiKeyEntry, DryRunVerdict, ExportResult, ImportSummary, KeyCreateResult, NodeState,
    PassportAuditEntry, PassportPage, PublishSummary, SchemaCheckResult, ServiceStatus,
    SigningKeyRotation, StatusReport, ValidationReport, WhoAmI,
};

// ── Helpers ──────────────────────────────────────────────────────────────────

/// Re-indent every line after the first by `prefix`.
///
/// `describe_error` can return several lines — one per rejected field — and
/// most call sites drop its result into the middle of a wider line. Without
/// this the second line starts at column zero and the list stops reading as
/// one message.
pub(crate) fn indent_continuation(s: &str, prefix: &str) -> String {
    s.replace('\n', &format!("\n{prefix}"))
}

/// Truncate to at most `max` characters (not bytes), appending `…` when cut.
///
/// Counts and slices by `char` so a multi-byte UTF-8 sequence landing on the
/// cutoff can never panic the CLI (the byte-index `&s[..n]` form does).
pub(crate) fn truncate(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_owned()
    } else {
        let head: String = s.chars().take(max.saturating_sub(1)).collect();
        format!("{head}…")
    }
}

// ── Environment banner ─────────────────────────────────────────────────────────

/// Print the active profile + environment kind so the operator always knows
/// which node they are pointed at. Prod is rendered loudly (red); dev quietly.
pub fn render_profile_banner(cfg: &Config) {
    match cfg.kind {
        EnvKind::Prod => println!(
            "  {} {}  {}",
            style("●").red().bold(),
            style(format!("{} · prod", cfg.name)).red().bold(),
            style(&cfg.vault_url).dim(),
        ),
        EnvKind::Dev => println!(
            "  {} {}  {}",
            style("○").green(),
            style(format!("{} · dev", cfg.name)).green(),
            style(&cfg.vault_url).dim(),
        ),
    }
}

// ── Infrastructure ───────────────────────────────────────────────────────────

/// Render what `odal status` found.
///
/// Three sections, because they answer three different questions: is the node
/// serving, are the local containers up, and what does the node's trust
/// actually rest on. The first two were one table, which gave a container an
/// empty latency cell and implied it had been probed over HTTP.
pub fn render_status(report: &StatusReport) {
    println!("{:<12} {:<38} {:<8} LATENCY", "SERVICE", "URL", "STATUS");
    println!("{}", "─".repeat(72));
    for svc in &report.probes {
        // The reason a probe failed goes after the latency, not into the status
        // column — it is free text and long enough to break every row below it.
        let (label, reason) = match &svc.status {
            ServiceStatus::Ok => ("OK".to_owned(), String::new()),
            ServiceStatus::HttpError(code) => (format!("HTTP {code}"), String::new()),
            ServiceStatus::Failed(reason) => ("FAIL".to_owned(), format!("  {reason}")),
        };
        println!(
            "{:<12} {:<38} {:<8} {}ms{}",
            svc.name,
            truncate(&svc.url, 38),
            label,
            svc.latency_ms,
            reason
        );
    }

    if !report.containers.is_empty() {
        println!();
        println!("{:<12} {:<38} STATE", "CONTAINER", "NAME");
        println!("{}", "─".repeat(72));
        for c in &report.containers {
            let state = match &c.status {
                ServiceStatus::Ok => "OK".to_owned(),
                ServiceStatus::HttpError(code) => format!("HTTP {code}"),
                ServiceStatus::Failed(reason) => reason.clone(),
            };
            println!(
                "{:<12} {:<38} {}",
                c.service,
                truncate(&c.container, 38),
                state
            );
        }
    }

    if let Some(node) = &report.node {
        render_trust_posture(node);
    }
}

/// The node's trust posture, when it reported one.
///
/// A node that resolves no trust ports says nothing here rather than reporting
/// an empty posture, because "not reported" and "nothing is a ghost" are
/// different claims and only one of them is safe to make.
fn render_trust_posture(node: &NodeState) {
    if !node.has_trust_posture() {
        return;
    }
    // Port names vary in length (`seal` to `credential_issuers`), so the label
    // column is measured rather than guessed.
    let width = node
        .trust_mode
        .keys()
        .map(String::len)
        .chain(["profile".len(), "ruleset".len()])
        .max()
        .unwrap_or(8);

    println!();
    println!("TRUST");
    println!("{}", "─".repeat(72));
    if let Some(profile) = &node.profile {
        println!("{:<width$}  {}", "profile", profile);
    }
    for (port, mode) in &node.trust_mode {
        let rendered = if mode == "ghost" {
            style(mode).yellow().to_string()
        } else {
            mode.clone()
        };
        println!("{port:<width$}  {rendered}");
    }
    if let Some(version) = &node.ruleset_version {
        println!("{:<width$}  {}", "ruleset", version);
    }

    let ghosts = node.ghost_ports();
    if !ghosts.is_empty() {
        // Deliberately not "carries no legal weight". That is exactly right for
        // `seal`, whose whole purpose is an eIDAS qualified seal, and wrong for
        // a port like `backup`, which underwrites a durability obligation
        // rather than producing anything that bears legal weight itself. One
        // sentence has to hold for every port, so it says what is true of all
        // of them: the service is simulated, so its output is not usable.
        println!(
            "\n{} Running on a stand-in: {}.",
            style("!").yellow().bold(),
            ghosts.join(", ")
        );
        println!("  Simulated, not the real service — nothing this node produces");
        println!("  is fit for compliance use.");
    }
}

/// `odal whoami` — what the presented credential actually is.
pub fn render_whoami(who: &WhoAmI) {
    println!("user  : {}", who.user_id);
    println!("scope : {}", who.scope);
    match &who.key_id {
        Some(id) => println!("key   : {id}"),
        // Local-admin Basic auth has no key row. Saying so beats printing a
        // blank that reads like a missing value.
        None => println!("key   : (local admin — no API key row)"),
    }
}

/// `odal validate <file>` — the dry-run verdict.
///
/// Both verdicts are always shown. Create is lenient about a product group with no
/// resolvable schema and publish fails closed on it, so a body can be
/// creatable and not yet publishable — collapsing the two into one line would
/// hide that gap until the operator tried to publish.
pub fn render_dry_run(verdict: &DryRunVerdict) {
    let mark = |ok: bool| {
        if ok {
            style("✓").green().to_string()
        } else {
            style("✗").red().to_string()
        }
    };
    println!(
        "{} create   {}",
        mark(verdict.create_valid),
        if verdict.create_valid {
            "would be accepted"
        } else {
            "would be refused"
        }
    );
    // Deliberately not "would be accepted". The node's publish verdict is its
    // product group-data schema gate alone; publish additionally requires registry
    // identity, and category-mandatory content for some product categories,
    // neither of which this preview runs. Reporting a pass here as acceptance
    // would promise more than the node checked.
    println!(
        "{} product_group   {}",
        mark(verdict.product_group_data_valid),
        if verdict.product_group_data_valid {
            "clears the publish-time schema gate"
        } else {
            "would be refused at publish"
        }
    );
    if let Some(detail) = &verdict.detail {
        println!("\n{detail}");
    }
    if verdict.create_valid && verdict.product_group_data_valid {
        println!(
            "\n{}",
            style(
                "Publish applies further checks this preview does not run \
                 (registry identity, category-mandatory content)."
            )
            .dim()
        );
    }
}

// ── Passports ────────────────────────────────────────────────────────────────

pub fn render_passport_list(page: &PassportPage) {
    if page.rows.is_empty() {
        println!("No passports found.");
        return;
    }
    // "GROUP", not "SECTOR": the field this column renders was renamed to
    // `productGroup` and the header was left behind by the rename.
    println!(
        "{:<10} {:<32} {:<9} {:<18} UPDATED",
        "STATUS", "PRODUCT", "GROUP", "BATCH/REF"
    );
    println!("{}", "─".repeat(86));
    for r in &page.rows {
        // A forged row is the worst case in a table: the columns line up, so a
        // fabricated line is indistinguishable from a real passport.
        println!(
            "{:<10} {:<32} {:<9} {:<18} {}",
            plain(&r.status),
            plain(&truncate(&r.product_name, 32)),
            plain(&r.product_group),
            plain(r.batch.as_deref().unwrap_or("—")),
            plain(&r.updated)
        );
    }
    print!("\n{} shown", page.rows.len());
    if page.has_more {
        print!(" — more available (raise --limit, or use the console's Browse to page)");
    }
    println!(".");
}

/// Formatted detail block for a single passport doc (used by the console
/// browser's "View details"). Shows the full ID and QR link.
pub fn render_passport_details(doc: &serde_json::Value) {
    let s = |k: &str| doc.get(k).and_then(|v| v.as_str());
    // Sanitised here rather than at each call site: every value below is a
    // product document's own text — a manufacturer name, a batch reference, a
    // facility label — which arrives from an import, an API caller or a
    // supply-chain peer. Guarding the one place they are all printed means a
    // field added later cannot miss it.
    let line = |label: &str, val: &str| {
        println!("  {:<14}{}", format!("{label}:"), plain(val));
    };

    line("Product", s("productName").unwrap_or("—"));
    line("Status", s("status").unwrap_or("—"));
    line("ProductGroup", s("productGroup").unwrap_or("—"));
    line("Batch / ref", s("batchId").unwrap_or("—"));
    if let Some(name) = doc
        .get("manufacturer")
        .and_then(|m| m.get("name"))
        .and_then(|v| v.as_str())
    {
        line("Manufacturer", name);
    }
    // Registry identity stamped on create (ESPR Annex III facility / Art. 13 operator id).
    // The facility is a self-contained snapshot { scheme, value, name, country, address };
    // show "name (value)" when both are present, else whichever exists.
    if let Some(facility) = doc.get("facility").filter(|v| v.is_object()) {
        let fs = |k: &str| facility.get(k).and_then(|v| v.as_str());
        let display = match (fs("name"), fs("value")) {
            (Some(name), Some(value)) => format!("{name} ({value})"),
            (Some(name), None) => name.to_owned(),
            (None, Some(value)) => value.to_owned(),
            (None, None) => String::new(),
        };
        if !display.is_empty() {
            line("Facility", &display);
        }
    }
    if let Some(o) = s("operatorIdentifier") {
        line("Operator ID", o);
    }
    line("ID", s("id").unwrap_or("—"));
    if let Some(qr) = s("qrCodeUrl") {
        line("QR / link", qr);
    }
    if let Some(p) = s("publishedAt") {
        line("Published", p);
    }
    if let Some(r) = s("retentionUntil") {
        line("Retention to", r);
    }
}

pub fn render_import_result(summary: &ImportSummary, file: &str) {
    if summary.created == 0 && summary.failed == 0 {
        println!("No DPP records found in {file}");
        return;
    }
    println!(
        "Import complete: {} created, {} failed",
        summary.created, summary.failed
    );
    for err in &summary.errors {
        eprintln!("  ✗ {err}");
    }
}

pub fn render_validation_report(report: &ValidationReport) {
    if report.records.is_empty() {
        println!("No draft DPPs found.");
        return;
    }
    println!("{:<36} {:<30} ISSUES", "DPP ID", "PRODUCT NAME");
    println!("{}", "─".repeat(90));
    for rec in &report.records {
        let issues_str = if rec.issues.is_empty() {
            "OK".to_owned()
        } else {
            rec.issues.join(", ")
        };
        println!(
            "{:<36} {:<30} {}",
            plain(&rec.id),
            plain(&rec.product_name),
            plain(&issues_str)
        );
    }
    if report.records.iter().all(|r| r.issues.is_empty()) {
        println!("\nAll draft DPPs pass validation.");
    }
}

/// Render an evidence dossier verification report (`odal verify`).
pub fn render_verification_report(report: &VerificationReport, target: &str) {
    // Every field here came from a dossier or a remote node, and a dossier can name
    // anything (its issuer, a failure reason) — so each one passes through `plain`.
    println!("Verifying: {}", plain(target));
    println!("Trust anchor: {}\n", plain(&report.trust_anchor_note));
    for check in &report.checks {
        let name = plain(&check.name);
        match &check.status {
            CheckStatus::Pass => println!("  [PASS] {name}"),
            CheckStatus::Fail(reason) => println!("  [FAIL] {name} — {}", plain(reason)),
            CheckStatus::Absent(reason) => println!("  [N/A ] {name} — {}", plain(reason)),
            CheckStatus::Unconfirmed(reason) => println!("  [ ?? ] {name} — {}", plain(reason)),
        }
    }
    println!();
    println!("{}", verification_verdict(report));
}

/// The closing line of `odal verify`.
fn verification_verdict(report: &VerificationReport) -> &'static str {
    if report.all_verified() {
        "VERIFIED — every check passed."
    } else if !report.any_failed() {
        let signer_unconfirmed = report
            .checks
            .iter()
            .any(|c| c.name == ISSUER_KEY_CHECK && c.status.is_unconfirmed());
        if signer_unconfirmed {
            "INTACT, SIGNER NOT CONFIRMED — nothing changed since it was signed, and nobody \
             confirms who signed it. See the ?? lines above."
        } else {
            "INTACT, NOT FULLY VERIFIED — no check failed, and not every check could be \
             settled. See the ?? lines above."
        }
    } else {
        "TAMPER DETECTED — one or more checks failed. See FAIL lines above."
    }
}

/// Render a continuity-snapshot freshness verdict (`odal snapshot verify`).
///
/// The three failing outcomes share an exit code and are written out as three
/// different things on purpose. "Expired" sends a reader to the drain; "the
/// proof is gone" sends them to whoever can write to the bucket; "the claim
/// does not hold" sends them to the bytes. Collapsing them into one line would
/// point all three at the wrong place.
pub fn render_snapshot_bound(bound: &SnapshotBound, target: &str) {
    let rfc3339 =
        |t: &chrono::DateTime<chrono::Utc>| t.to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
    println!("Snapshot: {target}\n");

    match bound {
        SnapshotBound::Current { as_of, valid_until } => {
            println!(
                "  {} — the freshness bound is proven and has not passed.",
                style("CURRENT").green().bold()
            );
            println!("    Taken:      {}", rfc3339(as_of));
            println!("    Good until: {}", rfc3339(valid_until));
        }
        SnapshotBound::Expired { as_of, valid_until } => {
            println!(
                "  {} — the bound is proven and has passed. This copy is intact and stale.",
                style("EXPIRED").yellow().bold()
            );
            println!("    Taken:      {}", rfc3339(as_of));
            println!("    Expired:    {}", rfc3339(valid_until));
        }
        SnapshotBound::Absent => {
            println!(
                "  {} — this copy carries no snapshot proof.",
                style("UNVERIFIABLE").red().bold()
            );
            println!(
                "    A static-tier copy with no proof has had its bound stripped: the asOf\n    \
                 and validUntil on it are text anyone could have written. (A live read\n    \
                 legitimately carries no bound — this is not that.)"
            );
        }
        SnapshotBound::Unproven(reason) => {
            println!(
                "  {} — a bound is claimed and the claim does not hold.",
                style("UNVERIFIABLE").red().bold()
            );
            println!("    {reason}");
        }
        // `SnapshotBound` is `#[non_exhaustive]`; a newer core can add an
        // outcome this build has never seen. Say so rather than guessing.
        _ => {
            println!(
                "  {} — this build does not recognise the outcome, so it is not vouched for.",
                style("UNRECOGNISED").red().bold()
            );
        }
    }

    println!(
        "\nChecks the outer snapshot proof only. A consumer serving this content still\n\
         owes the publish-time publicJwsSignature check, which is a separate answer."
    );
}

/// Render the result of a publish run.
/// `single` is true when a specific passport ID was targeted (vs. publish-all).
pub fn render_publish_summary(summary: &PublishSummary, single: bool) {
    if summary.items.is_empty() && !single {
        println!("No draft passports found. Nothing to publish.");
        return;
    }
    for item in &summary.items {
        let name = plain(&item.name);
        if item.success {
            if single {
                println!("Published: {name}");
                if let Some(qr) = &item.qr_url {
                    println!("  QR URL: {}", plain(qr));
                }
                println!("  ID:     {}", plain(&item.id));
            } else {
                println!("  OK    {name}");
                if let Some(qr) = &item.qr_url {
                    println!("        {}", plain(qr));
                }
            }
        } else if !single {
            println!(
                "  FAIL  {name}\n        {}",
                indent_continuation(item.error.as_deref().unwrap_or("-"), "        ")
            );
        }
    }
    if !single && (summary.published > 0 || summary.failed > 0) {
        println!(
            "\nDone: {} published, {} failed.",
            summary.published, summary.failed
        );
    }
    // Only when `single`. The item loop above already printed every failure
    // for a batch, and printing this block as well rendered the whole failure
    // list twice — which reads as the node having said everything twice.
    // A single publish takes the other branch, where the item loop prints
    // nothing on failure, so this is that case's only output.
    if single && !summary.errors.is_empty() {
        println!("\nErrors:");
        for err in &summary.errors {
            eprintln!("  - {}", indent_continuation(err, "    "));
        }
    }
}

pub fn render_history(entries: &[PassportAuditEntry], id: &str) {
    if entries.is_empty() {
        println!("No audit entries for {id}.");
        return;
    }
    println!("{:<26}  {:<12}  ACTOR", "TIMESTAMP", "ACTION");
    for e in entries {
        // `actor` is whatever authenticated — a user id this node was handed,
        // not one it chose.
        println!(
            "{:<26}  {:<12}  {}",
            e.timestamp,
            plain(&e.action),
            plain(&e.actor)
        );
    }
}

/// Read an integer field from a stats response, defaulting to 0.
fn stat_i64(v: &serde_json::Value, key: &str) -> i64 {
    v.get(key).and_then(serde_json::Value::as_i64).unwrap_or(0)
}

/// The "Time trust" lines for a seal's `timestampAuthority`.
///
/// Empty for `null` (not read) and for `noAttestedTime`, which the line above it
/// already says in its own words. Everything else says in one line whether the
/// time is believed, and why not when it is not.
///
/// 🚨 The authority name is a distinguished name read out of a certificate inside
/// a timestamp token inside a seal — as far from node-chosen as any string this
/// module prints — so it is read through [`field`], which sanitises. Returned as
/// lines rather than printed so that a test can see that it does.
fn time_trust_lines(authority: &serde_json::Value) -> Vec<String> {
    if authority.is_null() {
        return Vec::new();
    }
    let who = field(authority, "authority")
        .or_else(|| field(authority, "subject"))
        .unwrap_or_else(|| "-".to_owned());
    let standing = field(authority, "standing").unwrap_or_else(|| "-".to_owned());

    match standing.as_str() {
        "noAttestedTime" => Vec::new(),
        "qualifiedAtStamping" => vec![format!(
            "  Time trust    : qualified timestamp authority when it stamped  {who}"
        )],
        "selfIssued" => vec![
            format!(
                "  Time trust    : {}  {who}",
                style("SELF-ISSUED").yellow().bold()
            ),
            "                  nobody issued the authority's certificate — the time is the \
             signer's own word,"
                .to_owned(),
            "                  so it is shown but not counted as a proof of existence".to_owned(),
        ],
        // Every other standing is some form of "not established", and the one
        // thing worth saying at a glance is that the time is not counted. The
        // tag is printed so the operator can look it up rather than being told a
        // simplification of it.
        other => vec![format!(
            "  Time trust    : not established ({other})  {who} — the time is shown but not \
             counted as a proof of existence"
        )],
    }
}

/// Read a string field from a node response, sanitised.
///
/// The safe path made the **short** path, which is the only version of this
/// rule that survives the next person adding a field. Reading with
/// `get(..).as_str()` and printing the result is one line shorter than reading
/// it and remembering [`plain`]; making the sanitised form the convenient one
/// removes the choice rather than documenting it.
fn field(value: &serde_json::Value, key: &str) -> Option<String> {
    value
        .get(key)
        .and_then(serde_json::Value::as_str)
        .map(plain)
}

/// Strip control characters from a node-supplied string before it is printed.
///
/// `lastIngestAt` below is echoed straight from the node's response into a
/// terminal. The node is not a trusted peer here — it is whichever host the
/// active profile points at, including one that has been replaced — and a
/// timestamp carrying ANSI escapes can repaint the surrounding output, erase
/// the lines above it or move the cursor, so what the operator reads afterwards
/// is no longer what this module wrote.
///
/// Removing the control bytes rather than escaping them leaves a legitimate
/// timestamp byte-identical and a tampered one visibly wrong, which is the
/// right outcome for a field whose only job is to be read at a glance.
///
/// Scope: **every** node-supplied string this module prints, now. It began as a
/// guard on one field, with the passport-document strings left for their own
/// change — this is that change. Where a renderer reads or prints through a
/// shared helper, the helper sanitises, so a field added later inherits it
/// instead of needing to remember.
pub(crate) fn plain(s: &str) -> String {
    s.chars().filter(|c| !c.is_control()).collect()
}

/// Say whether the zero above is a measurement or the absence of one.
///
/// The node grew an `ingesting` flag precisely because `totalScans: 0` meant two
/// different things — nobody scanned, and nothing is counting — and the second
/// is the shipped default, since the resolver's `SCAN_INGEST_URL` is unset
/// unless an operator configures it. Printing the counters without the flag
/// hands the operator back the ambiguity the flag was added to remove, which is
/// worse here than on the API: a number on a terminal reads as a fact.
///
/// Absent from an older node's response, which is treated as "cannot say"
/// rather than as `false` — reporting a node that never had the flag as not
/// ingesting would be a claim this cannot support.
fn render_telemetry_state(stats: &serde_json::Value, label_width: usize) {
    let label = format!("{:<label_width$}", "Telemetry");
    let indent = " ".repeat(label_width + 4);
    match stats.get("ingesting").and_then(serde_json::Value::as_bool) {
        Some(true) => {
            let last = stats
                .get("lastIngestAt")
                .and_then(serde_json::Value::as_str)
                .map_or_else(|| "just now".to_owned(), plain);
            println!("  {label}: arriving (last flush {last})");
        }
        Some(false) => {
            println!("  {label}: NOT arriving — the counts above are unmeasured, not zero.");
            println!("{indent}Set SCAN_INGEST_URL on the resolver to start counting.");
        }
        None => println!("  {label}: not reported by this node (older version)"),
    }
}

/// Print one passport's scan telemetry.
///
/// Resolutions and QR renders are printed on separate lines and are never
/// summed: a QR render is label production, an operator generating a print run,
/// while a resolution is somebody in the field actually reading the passport.
/// Adding them would inflate the number that means "this product was looked at"
/// with one that means "we printed labels".
pub fn render_passport_stats(stats: &serde_json::Value, id: &str) {
    let window = stat_i64(stats, "windowDays");
    println!("Scan telemetry for {id} — last {window} days");
    println!(
        "  Resolutions : {} total   ({} page, {} data)",
        stat_i64(stats, "totalScans"),
        stat_i64(stats, "scansHtml"),
        stat_i64(stats, "scansJson"),
    );
    println!(
        "  QR renders  : {}   (label production — never counted as a resolution)",
        stat_i64(stats, "qrRenders"),
    );
    render_telemetry_state(stats, 12);
    if let Some(daily) = stats.get("daily").and_then(serde_json::Value::as_array) {
        let daily: Vec<&serde_json::Value> =
            daily.iter().filter(|d| stat_i64(d, "count") > 0).collect();
        if !daily.is_empty() {
            println!("  By day:");
            for d in daily {
                let day = d
                    .get("day")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("-");
                println!("    {day}   {}", stat_i64(d, "count"));
            }
        }
    }
}

/// Print the operator-wide scan telemetry rollup.
///
/// Same counters as [`render_passport_stats`] across every passport, plus
/// `distinctPassportsScanned` — which is the one that answers "is anything
/// being read at all", since a single heavily-scanned product can carry the
/// total on its own and make a silent catalogue look healthy.
pub fn render_operator_stats(stats: &serde_json::Value) {
    let window = stat_i64(stats, "windowDays");
    println!("Scan telemetry — all passports, last {window} days");
    println!("  Resolutions       : {}", stat_i64(stats, "totalScans"));
    println!(
        "  QR renders        : {}",
        stat_i64(stats, "totalQrRenders")
    );
    println!(
        "  Passports scanned : {}",
        stat_i64(stats, "distinctPassportsScanned")
    );
    render_telemetry_state(stats, 18);
}

pub fn render_export(result: &ExportResult, output: Option<&str>) -> Result<()> {
    match output {
        Some(path) => {
            let target = crate::config::export_target(path)?;
            // An export holds nonpublic passport data, so it is written owner-only
            // from the moment it exists, whatever the process umask says.
            crate::credentials::write_private(&target, result.data.as_bytes())
                .map_err(|e| anyhow::anyhow!("Failed to write to {}: {e}", target.display()))?;
            println!("Exported to {}", target.display());
        }
        None => {
            std::io::stdout().lock().write_all(result.data.as_bytes())?;
        }
    }
    Ok(())
}

// ── Onboarding ───────────────────────────────────────────────────────────────

pub fn render_operator(v: &serde_json::Value) -> Result<()> {
    println!("{}", serde_json::to_string_pretty(v)?);
    Ok(())
}

pub fn render_key_create(result: &KeyCreateResult) {
    println!(
        "API key '{}' created with {} scope (shown once):",
        result.name, result.scope
    );
    println!("  {}", result.secret);
}

/// What a signing-key rotation did, and what it cost.
///
/// `odal key` is otherwise about API keys, so the first line says which kind this
/// was and that no API key was touched.
pub fn render_signing_key_rotated(rotated: &SigningKeyRotation) {
    println!(
        "Rotated this node's signing key, the one it signs passports with. API keys are unchanged."
    );
    println!("  new key:   {} ({})", rotated.key_id, rotated.algorithm);
    println!(
        "  replaced:  {} ({})",
        rotated.previous_key_id, rotated.previous_algorithm
    );
    if rotated.compromised {
        println!(
            "The replaced key was revoked and removed from the current DID document. Its \
             signatures fail against that document, and so do evidence files signed with it. \
             Whoever checks them offline needs the current document."
        );
    } else {
        println!(
            "The replaced key stays in the node's DID document, so passports signed before this \
             still verify."
        );
    }
    if rotated.key_store_holds_ec_key {
        println!();
        println!(
            "The node's key store now holds an EC key (P-256, P-384 or P-521). This node cannot \
             be rolled back to a build from before dpp-core 0.25.0, which refuses such a key \
             store. Keep a backup of the key store."
        );
    }
}

pub fn render_key_list(keys: &[ApiKeyEntry]) {
    if keys.is_empty() {
        println!("No API keys.");
        return;
    }
    println!("{:<38}  {:<20}  {:<12}  ACTIVE", "ID", "NAME", "PREFIX");
    for k in keys {
        println!(
            "{:<38}  {:<20}  {:<12}  {}",
            plain(&k.id),
            plain(&k.name),
            plain(&k.prefix),
            k.is_active
        );
    }
}

/// What a bootstrap did. The key it minted is in the credentials file and is not printed:
/// a terminal keeps what it shows, and so does the log of a script.
pub fn render_bootstrap_result(
    legal_name: Option<&str>,
    country: Option<&str>,
    operator_complete: bool,
) {
    match (legal_name, country) {
        (Some(name), Some(c)) => println!("\nOperator configured: {name} ({c})"),
        (Some(name), None) => println!("\nOperator configured: {name}"),
        _ => {}
    }
    println!("\nAPI key minted and saved to ~/.config/odal/credentials.toml.");
    println!("  `odal` uses it from there. For another machine or a script, make one");
    println!("  with: odal key create <name>\n");
    if !operator_complete {
        println!(
            "{}",
            style(
                "⚠ Operator identity is incomplete — set it before publishing:\n  \
                 odal operator set --legal-name … --country … --address … --contact-email …"
            )
            .yellow()
        );
        println!();
    }
    println!("Next steps:");
    println!("  odal passport import <file>   — load products");
    println!("  odal passport validate        — check drafts");
    println!("  odal passport publish         — issue passports");
}

// ── Schema ───────────────────────────────────────────────────────────────────

/// Report the versions that decide which rules a node applies.
///
/// Anything that could not be read says so, rather than printing `unknown` —
/// which the previous version used both for "the node did not report it" and
/// for "we never asked", making a dead command indistinguishable from a live
/// one returning nothing.
pub fn render_schema_check(result: &SchemaCheckResult) {
    let line = |label: &str, value: &Option<String>, absent: &str| {
        println!("{label:<9}: {}", value.as_deref().unwrap_or(absent));
    };
    line("node", &result.node_version, "(node did not answer)");
    line("core", &result.core_version, "(node did not answer)");
    // Without a credential the ruleset is unreadable — but so is everything
    // else if the node never answered, and blaming the key then would send the
    // reader after the wrong problem.
    let ruleset_absent = if result.node_version.is_some() {
        "(needs an API key to read)"
    } else {
        "(node did not answer)"
    };
    line("ruleset", &result.ruleset_version, ruleset_absent);
}

/// Render a passport's qualified-seal status.
///
/// Two things this deliberately does not do. It does not say "valid": the node
/// did not validate the CAdES and the route says so, so printing a verdict here
/// would invent one the API refused to give. And it does not collapse
/// `coverage` into a pass/fail — `superseded` is not a failure, it means the
/// passport was re-published after sealing and the seal still covers the
/// signature it was bought for.
pub fn render_seal_status(seal: &serde_json::Value, id: &str) {
    let s = |key: &str| field(seal, key).unwrap_or_else(|| "-".to_owned());
    let placeholder = seal
        .get("placeholder")
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false);

    println!("Seal for {id}");

    if placeholder {
        println!(
            "  {}  no QTSP is configured, so this is a ghost placeholder with no legal weight",
            style("PLACEHOLDER").yellow().bold()
        );
    }

    println!("  Format        : {}", s("format"));

    // Both levels, and loudly when they differ. A seal below the level it was
    // bought at is correct in every record this node keeps and stops verifying
    // when its certificate expires — on a passport that cannot be re-sealed.
    let asked = s("conformanceLevel");
    let evidenced = s("evidencedLevel");
    if evidenced == "-" {
        println!("  Level         : {asked} requested; the bytes could not be read");
    } else if asked == "-" || asked == evidenced {
        println!("  Level         : {evidenced}");
    } else {
        println!(
            "  Level         : {}  requested {asked}, the bytes carry {evidenced}",
            style("DOWNGRADED").red().bold()
        );
        println!("                  this seal carries less validation material than was paid for");
    }

    println!(
        "  Sealed at     : {}  (this node's clock, unattested)",
        s("sealedAt")
    );
    // A third party's statement of when, as opposed to ours. Absent below B-T,
    // and absent for a token that failed its checks — which is not the same as
    // a seal made at an unknown time, but is the same answer: we cannot say.
    match field(seal, "attestedSealedAt") {
        Some(at) => {
            println!("  Attested at   : {at}  by the timestamp inside the seal");
        }
        None => println!("  Attested at   : none — no timestamp token this node could check"),
    }
    // Whether anyone should believe that time. Shown beside it rather than
    // folded into it: the time is real either way, and what the standing
    // decides is whether it counts as a proof of existence.
    if let Some(authority) = seal.get("timestampAuthority") {
        for line in time_trust_lines(authority) {
            println!("{line}");
        }
    }

    // The certificate the seal names as its signer — which certificate to ask
    // about, not whether it was qualified. Absent for seals made before the
    // extraction landed, or when the CAdES could not be parsed.
    match field(seal, "signingCertRef") {
        Some(cert) => println!("  Signing cert  : {cert}"),
        None => println!("  Signing cert  : not recorded (predates extraction, or unparseable)"),
    }

    // Who issued the certificate — the question an operator asks first, and the
    // one that used to be answerable only by reading the node's configuration.
    match seal.get("origin") {
        Some(origin) if !origin.is_null() => {
            let self_issued = origin
                .get("selfIssued")
                .and_then(serde_json::Value::as_bool)
                .unwrap_or(false);
            // Sanitised, and this is the sharpest case in the file: the issuer
            // is a distinguished name read out of a certificate **inside a
            // seal**. A provider's certificate, or a seal handed to this node,
            // is not something this node chose the bytes of — so a name
            // carrying ANSI escapes or newlines could repaint the lines around
            // it and forge output under the CLI's own labels.
            let issuer = field(origin, "issuer").unwrap_or_else(|| "-".to_owned());
            if self_issued {
                println!(
                    "  Issued by     : {}  {issuer}",
                    style("SELF-SIGNED").yellow().bold()
                );
                println!(
                    "                  nobody issued this certificate — it attests that a key \
                     this node holds"
                );
                println!("                  signed a digest, and carries no legal weight");
            } else {
                println!("  Issued by     : {issuer}");
            }
            let device = match origin
                .get("creationDevice")
                .and_then(serde_json::Value::as_str)
            {
                Some("declaresQualifiedDevice") => {
                    "declares a qualified creation device (Annex III(j))"
                }
                Some("noQualifiedDevice") => {
                    "a qualified certificate, but its key is not in a qualified device"
                }
                Some("notAQualifiedCertificate") => {
                    "not presenting as a qualified certificate at all"
                }
                _ => "-",
            };
            println!("  Key device    : {device}");
        }
        _ => println!(
            "  Issued by     : not read (placeholder, unparsed format, or unreadable bytes)"
        ),
    }

    // Whether the seal's own bytes cover this passport. Distinct from Coverage
    // below, which answers from this node's records.
    let binding = seal.get("binding");
    let result = binding
        .and_then(|b| b.get("result"))
        .and_then(serde_json::Value::as_str)
        .unwrap_or("unknown");
    match result {
        "coversThisSignature" => {
            println!(
                "  Binding       : {}  the seal's own signed attributes cover this passport's",
                style("PROVEN").green().bold()
            );
            println!("                  current signature, and the signature over them verifies");
        }
        "coversAnotherDigest" => {
            let covered = binding
                .and_then(|b| field(b, "covered"))
                .unwrap_or_else(|| "-".to_owned());
            println!(
                "  Binding       : {}  the seal covers {covered},",
                style("OTHER DIGEST").yellow().bold()
            );
            println!("                  not this passport's current signature");
        }
        "notIntact" => {
            println!(
                "  Binding       : {}  the signature over the seal's attributes does not",
                style("BROKEN").red().bold()
            );
            println!("                  verify, so nothing it says about what it covers holds");
        }
        _ => println!("  Binding       : not read — no digest recoverable from the envelope"),
    }

    // Whether the certificate itself stood up when the seal was made — the
    // second limb of Art. 32(1)(b), and the question a reader asks immediately
    // after "does the seal cover this passport".
    if let Some(cert) = seal.get("certificate").filter(|c| !c.is_null()) {
        let attested = cert
            .get("judgedAt")
            .and_then(|j| j.get("attested"))
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(false);
        // The qualifier is the whole point: the same observation is a finding
        // against a proven sealing time and an open question against a guess.
        let basis = if attested {
            "at the time the seal's time stamp states"
        } else {
            "as of now — nothing attests when this seal was made"
        };
        match cert
            .get("validity")
            .and_then(|v| v.get("standing"))
            .and_then(serde_json::Value::as_str)
        {
            Some("inside") => println!("  Certificate   : within its validity window {basis}"),
            Some("expired") => println!(
                "  Certificate   : {}  outside its validity window {basis}",
                style("EXPIRED").red().bold()
            ),
            Some("notYetValid") => println!(
                "  Certificate   : {}  not yet valid {basis}",
                style("NOT YET VALID").red().bold()
            ),
            _ => {}
        }
        match cert
            .get("revocation")
            .and_then(|r| r.get("status"))
            .and_then(serde_json::Value::as_str)
        {
            Some("revoked") => println!(
                "  Revocation    : {}  the issuer's own list names this certificate",
                style("REVOKED").red().bold()
            ),
            Some("notRevoked") => {
                let as_of = cert
                    .get("revocation")
                    .and_then(|r| field(r, "asOf"))
                    .unwrap_or_else(|| "-".to_owned());
                println!("  Revocation    : not listed, as of {as_of}");
            }
            // Said plainly rather than left blank: "no CRL travelled with this
            // seal" and "the certificate is fine" are different facts.
            Some("notAvailable") => {
                println!("  Revocation    : not asked — the seal carries no revocation material")
            }
            Some("unusable") => {
                let reason = cert
                    .get("revocation")
                    .and_then(|r| field(r, "reason"))
                    .unwrap_or_default();
                println!("  Revocation    : {}  {reason}", style("UNUSABLE").yellow());
            }
            _ => {}
        }
    }

    // The same reading in the standard's words, because that is the vocabulary
    // an auditor's own tooling reports in — and because `PROVEN` above is the
    // line most likely to be read as "validated", which it is not.
    if let Some(validation) = seal.get("validation") {
        let indication = field(validation, "indication").unwrap_or_default();
        let sub = field(validation, "subIndication");
        match (indication.as_str(), sub.as_deref()) {
            ("totalFailed", Some(sub)) => {
                println!("  EN 319 102-1  : TOTAL-FAILED / {}", sub.to_uppercase());
            }
            ("totalFailed", None) => println!("  EN 319 102-1  : TOTAL-FAILED"),
            ("indeterminate", Some(sub)) => {
                println!("  EN 319 102-1  : INDETERMINATE / {}", sub.to_uppercase());
            }
            ("indeterminate", None) => {
                println!("  EN 319 102-1  : INDETERMINATE — nothing has failed, and the chain");
                println!("                  is not validated to a trust anchor, so nothing has");
                println!("                  passed either");
            }
            _ => {}
        }
    }

    // Whether the long-term protection is still live. Silent for a seal that
    // was never archived: `B-LT` was not promised it, and a line about renewal
    // would imply an obligation nobody took on.
    match seal
        .get("archival")
        .and_then(|a| a.get("state"))
        .and_then(serde_json::Value::as_str)
    {
        Some("current") => {
            let by = seal
                .get("archival")
                .and_then(|a| field(a, "expires"))
                .unwrap_or_else(|| "-".to_owned());
            println!("  Archival      : live until {by} — re-timestamp before then");
        }
        Some("lapsed") => {
            let at = seal
                .get("archival")
                .and_then(|a| field(a, "expires"))
                .unwrap_or_else(|| "-".to_owned());
            println!(
                "  Archival      : {}  expired {at}; the long-term protection is gone",
                style("LAPSED").red().bold()
            );
            println!("                  the level still reads LTA, which is how this goes unseen");
        }
        Some("unknown") => {
            println!("  Archival      : present but unreadable — treated as not fresh")
        }
        _ => {}
    }

    let coverage = s("coverage");
    let note = match coverage.as_str() {
        "current" => "covers the passport's current signature".to_owned(),
        "superseded" => "the passport was re-published after sealing — the seal still covers the \
             signature it was bought for, and a seal over the new one has not landed yet"
            .to_owned(),
        "unknown" => "this node has no record of what was sealed — restored from a backup, \
                      or produced elsewhere"
            .to_owned(),
        other => format!("unrecognised coverage value `{other}`"),
    };
    println!("  Coverage      : {coverage} — {note}");

    println!("  Current hash  : {}", s("currentPayloadHash"));
    println!(
        "  Sealed hash   : {}",
        seal.get("sealedPayloadHash")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("(no record)")
    );

    println!("\n  Verification  : {}", s("verification"));
}

/// Render the "this passport has no seal" case.
///
/// Its own function rather than a branch inside [`render_seal_status`], because
/// there is no seal document to render and the useful content is entirely
/// different: why there might not be one yet.
pub fn render_seal_absent(id: &str) {
    println!("Seal for {id}");
    println!("  None. The passport may be unpublished, or its seal may still be queued.");
    println!("  Sealing runs off a drain after publish — it is not part of the publish call.");
}

/// Render what a repair queued.
///
/// Says that a seal is being bought, because it is: this is the one command
/// here that spends. The node's own note travels with the response and is
/// printed rather than paraphrased — it is written where the rule lives.
pub fn render_seal_repair(repair: &serde_json::Value, id: &str) {
    let action = field(repair, "action").unwrap_or_else(|| "queued".to_owned());
    println!("Repair queued for {}", plain(id));
    match action.as_str() {
        // The distinction the response draws, and the one an operator paying
        // for seals cares about.
        "rearmed" => println!(
            "  {}  the broken seal's row was re-armed — a replacement will be bought",
            style("REARMED").yellow().bold()
        ),
        _ => println!(
            "  {}  this signature had never been sealed, so nothing is bought twice",
            style("QUEUED").green().bold()
        ),
    }
    if let Some(hash) = field(repair, "payloadHash") {
        println!("  Covers: {hash}");
    }
    if let Some(note) = field(repair, "note") {
        println!("  {note}");
    }
    println!("  The node's drain buys it; watch `odal seal status {id}`.");
}

/// Render what recording a registry handle by hand did.
///
/// Says what the registry reported when the node checked the handle, because that
/// is the part an operator cannot see until the drain's next pass otherwise, and
/// says plainly that the ruling has not been applied: the handle is recorded and
/// nothing else. The node's own note travels with the response and is printed
/// rather than paraphrased.
pub fn render_registry_handle(recorded: &serde_json::Value, id: &str) {
    let handle = field(recorded, "correlationId").unwrap_or_default();
    let written = recorded
        .get("recorded")
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false);
    if !written {
        println!(
            "{} already holds {handle}; nothing was checked or written",
            plain(id)
        );
        return;
    }
    println!("Recorded the registry's handle for {}", plain(id));
    println!("  Handle:   {handle}");
    if let Some(registry) = recorded.get("registry") {
        let outcome = field(registry, "outcome").unwrap_or_default();
        let said = match outcome.as_str() {
            "registered" => format!(
                "registered as {}",
                field(registry, "registrationId").unwrap_or_default()
            ),
            "refused" => format!("refused: {}", field(registry, "reason").unwrap_or_default()),
            "unrecognised" => format!(
                "in a state this node has no name for: {}",
                field(registry, "state").unwrap_or_default()
            ),
            _ => "not finished checking it".to_owned(),
        };
        println!("  Registry: {said}");
    }
    if let Some(note) = field(recorded, "note") {
        println!("  {note}");
    }
    println!("  Watch `odal registry {id}`.");
}

/// Render what giving up on a registration did.
///
/// Says what was *not* done as plainly as what was: the registry was checked and
/// holds nothing, the queue row is ended, and the passport itself is still
/// published. The node's own note travels with the response and is printed
/// rather than paraphrased.
pub fn render_registry_abandon(abandoned: &serde_json::Value, id: &str) {
    let already = abandoned
        .get("alreadyAbandoned")
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false);
    if already {
        println!(
            "{} was already abandoned; nothing was checked or written",
            plain(id)
        );
        return;
    }
    println!("Abandoned the registration of {}", plain(id));
    println!("  The registry's task list was read and holds nothing for this passport.");
    if let Some(note) = field(abandoned, "note") {
        println!("  {note}");
    }
    println!("  Watch `odal registry`: it is counted as abandoned, not as owed.");
}

/// Render the operator-wide sealing summary.
///
/// Leads with the passport count, not the row counts. An operator asking about
/// sealing is asking whether a published passport is missing its seal; the
/// outbox totals are how that came about, which is the second question.
pub fn render_seal_summary(summary: &serde_json::Value) {
    let n = |key: &str| {
        summary
            .get(key)
            .and_then(serde_json::Value::as_i64)
            .unwrap_or(0)
    };

    if !summary
        .get("sealingConfigured")
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false)
    {
        println!("Sealing is not configured on this node.");
        println!("  No seal provider is selected, so nothing is queued and nothing is sealed.");
        println!("  Set SEAL_PROVIDER to enable it.");
        return;
    }

    match summary.get("trustMode").and_then(serde_json::Value::as_str) {
        Some("live") => println!("Sealing tier: {}", style("live").green()),
        Some("sandbox") => println!(
            "Sealing tier: {}  a real provider, on its test certificate",
            style("sandbox").yellow()
        ),
        Some("ghost") => println!(
            "Sealing tier: {}  these seals carry no legal weight whatsoever",
            style("ghost").red().bold()
        ),
        // Not the same as `ghost`: a port nobody resolved versus one that landed
        // on a placeholder. Only the second blocks a production boot.
        _ => println!("Sealing tier: not reported by this node"),
    }

    // What the last completed pass over every stored seal found. Absent is not
    // zero: a pass walks the estate over several minutes and starts over, so a
    // node that has just restarted has genuinely not looked yet.
    match summary.get("audit").filter(|a| !a.is_null()) {
        None => {
            println!("Stored seals: not audited yet — no pass over them has completed");
            println!("              this is not the same as 'none broken': a pass walks the");
            println!("              whole estate, and until one finishes nothing has looked");
        }
        Some(audit) => {
            let a = |k: &str| {
                audit
                    .get(k)
                    .and_then(serde_json::Value::as_i64)
                    .unwrap_or(0)
            };
            let at = field(audit, "completedAt").unwrap_or_else(|| "-".to_owned());
            // Reported on its own line rather than folded into the broken count:
            // the two need different responses, and repair refuses this one.
            if a("certificateFailed") > 0 {
                println!(
                    "Stored seals: {}  {} were made under a certificate that was not valid",
                    style("CERTIFICATE").red().bold(),
                    a("certificateFailed")
                );
                println!(
                    "              at the time — re-sealing does not help, since the replacement"
                );
                println!("              would come from the same certificate");
            }
            if a("certificateUnconfirmed") > 0 {
                println!(
                    "Stored seals: {}  {} have a certificate that is revoked or out of date,",
                    style("UNCONFIRMED").yellow().bold(),
                    a("certificateUnconfirmed")
                );
                println!(
                    "              and nothing shows that the seal was made while it was good"
                );
            }
            if a("broken") == 0 {
                // "all signatures verify", not "all verify": the certificate
                // line above may have just reported that some of them were made
                // under a certificate that was not valid. Those seals verify and
                // are worth nothing, and one line must not unsay the other.
                println!(
                    "Stored seals: {} checked, all signatures verify (as of {at})",
                    a("checked")
                );
            } else {
                println!(
                    "Stored seals: {}  {} of {} do not verify (as of {at})",
                    style("BROKEN").red().bold(),
                    a("broken"),
                    a("checked")
                );
                println!(
                    "              those passports are published and, in substance, unsealed —"
                );
                println!(
                    "              and invisible to the count below, which asks only whether a"
                );
                println!("              seal is present");
                for id in audit
                    .get("brokenPassports")
                    .and_then(serde_json::Value::as_array)
                    .map(Vec::as_slice)
                    .unwrap_or_default()
                {
                    if let Some(id) = id.as_str() {
                        println!("                {}", plain(id));
                    }
                }
                if audit
                    .get("truncated")
                    .and_then(serde_json::Value::as_bool)
                    .unwrap_or(false)
                {
                    println!("                … list truncated; see `broken` for the total");
                }
                // The finding is only useful beside what to do about it, and the
                // route re-checks before acting — so a name from a report that
                // has since been repaired costs nothing but a refusal.
                println!("              repair one with: odal seal repair <id>");
            }
        }
    }

    let unsealed = n("unsealedPublished");
    // Absent from an older node's response, which is treated as "cannot say"
    // rather than as `0`. Such a node counts its retired passports in
    // `unsealedPublished`, so the headline must not call that number live
    // there, and a zero printed for the missing count would hide them.
    let terminal = summary
        .get("unsealedTerminal")
        .and_then(serde_json::Value::as_i64);
    println!("Sealing");
    // "Live", because a retired passport is published too: the node reports
    // those apart, and saying "every published passport" beside a non-zero
    // terminal count would be false.
    let live = if terminal.is_some() { "live " } else { "" };
    if unsealed == 0 {
        println!(
            "  {}  every {live}published passport carries a seal",
            style("OK").green().bold()
        );
    } else {
        println!(
            "  {}  {unsealed} {live}published passport(s) carry no seal",
            style("UNSEALED").red().bold()
        );
    }
    match terminal {
        Some(terminal) if terminal > 0 => println!(
            "  {terminal} retired, superseded or deactivated passport(s) carry no seal either;\n  \
             the repair sweep seals those too, so this normally falls on its own. If it\n  \
             does not, sealing is failing: see the exhausted count below."
        ),
        Some(_) => {}
        None => println!(
            "  This node does not report retired passports apart (older version), so the\n  \
             count above includes them."
        ),
    }
    let terminal = terminal.unwrap_or(0);
    println!(
        "  Outbox: {} pending, {} sealed, {} exhausted",
        n("pending"),
        n("sealed"),
        n("exhausted")
    );

    // Worth saying out loud: these two can disagree, and the direction of the
    // disagreement is the diagnosis.
    if unsealed + terminal > 0 && n("pending") == 0 && n("exhausted") == 0 {
        println!(
            "\n  Unsealed with an empty outbox — those passports have no row at all, so no\n  \
             drain will pick them up. The repair sweep queues them on its next pass."
        );
    }
}

#[cfg(test)]
mod node_supplied_text {
    use super::{plain, time_trust_lines};

    /// **The timestamp authority's name is the least node-chosen string on the
    /// line, and it reaches the terminal sanitised.**
    ///
    /// It is a distinguished name from a certificate inside a timestamp token
    /// inside a seal, so whoever produced the seal chose its bytes. Printed
    /// verbatim, an escape sequence in it could repaint the "Time trust" line into
    /// `qualified` — the one outcome this line exists to prevent.
    #[test]
    fn a_forged_authority_name_cannot_repaint_the_time_trust_line() {
        let forged = serde_json::json!({
            "standing": "selfIssued",
            "subject": "CN=Honest\u{1b}[2K\r  Time trust    : qualified timestamp authority",
        });
        let lines = time_trust_lines(&forged);

        assert!(!lines.is_empty());
        for line in &lines {
            assert!(!line.contains('\u{1b}'), "escape survived: {line:?}");
            assert!(!line.contains('\r'), "carriage return survived: {line:?}");
        }
    }

    /// Nothing is said when there is nothing to say — `null` is "not read" and
    /// `noAttestedTime` is already stated by the "Attested at" line above.
    #[test]
    fn an_unread_or_untimestamped_seal_adds_no_time_trust_line() {
        assert!(time_trust_lines(&serde_json::Value::Null).is_empty());
        assert!(time_trust_lines(&serde_json::json!({ "standing": "noAttestedTime" })).is_empty());
    }

    /// Only the qualified standing reads as believed; every other one says the
    /// time is not counted.
    #[test]
    fn only_a_qualified_authority_reads_as_believed() {
        let qualified = time_trust_lines(&serde_json::json!({
            "standing": "qualifiedAtStamping",
            "authority": "CN=Unit",
        }));
        assert!(qualified[0].contains("qualified timestamp authority"));

        for standing in [
            "selfIssued",
            "notListed",
            "chainIncomplete",
            "signatureNotFromListedAuthority",
            "pathUnverifiable",
            "notQualifiedAtStamping",
        ] {
            let text = time_trust_lines(&serde_json::json!({
                "standing": standing,
                "authority": "CN=Unit",
                "subject": "CN=Unit",
            }))
            .join(" ");
            assert!(
                text.contains("not counted as a proof of existence"),
                "{standing} must say the time is not counted: {text}"
            );
        }
    }

    /// The overwhelmingly common case must be byte-identical, or the guard is
    /// paying for itself in mangled timestamps.
    #[test]
    fn a_real_timestamp_passes_through_unchanged() {
        assert_eq!(plain("2026-09-10T01:46:06Z"), "2026-09-10T01:46:06Z");
    }

    /// The escape byte is what makes the rest of the sequence act on the
    /// terminal. With it gone the remainder is inert text the reader can see,
    /// which is the point — the tampering stays visible.
    #[test]
    fn an_ansi_sequence_loses_the_byte_that_makes_it_an_escape() {
        let out = plain("2026-09-10\u{1b}[2J\u{1b}[H");
        assert!(!out.contains('\u{1b}'), "escape survived: {out:?}");
        assert_eq!(out, "2026-09-10[2J[H");
    }

    /// A distinguished name is the sharpest case, and it is now rendered.
    ///
    /// `render_seal_status` prints the issuer read out of a certificate **inside
    /// a seal**. That is the least node-chosen string this module displays — a
    /// provider's certificate, or a seal handed to this node from elsewhere — so
    /// it is exactly the field an attacker would put escapes in.
    #[test]
    fn a_distinguished_name_carrying_escapes_is_defanged() {
        let out = plain("CN=Acme\u{1b}[2K\rO=Qualified CA");
        assert!(!out.contains('\u{1b}'), "escape survived: {out:?}");
        assert!(!out.contains('\r'), "carriage return survived: {out:?}");
        assert!(
            out.contains("CN=Acme"),
            "the readable part must survive: {out:?}"
        );
    }

    /// The table renderers are the worst case, so the sweep reached them.
    ///
    /// A forged row in `odal list` lines up with the real ones: the columns are
    /// padded, so a fabricated passport is indistinguishable from a genuine one
    /// at a glance. That is a different failure from a mangled field, and it is
    /// why this went past the field that started it.
    #[test]
    fn a_product_name_cannot_forge_a_table_row() {
        let forged = plain("Widget\nfake-row    Totally Real Product");
        assert!(
            !forged.contains('\n'),
            "a newline would open a second line under the table's own columns: {forged:?}"
        );
        assert!(
            forged.contains("Widget"),
            "the readable part survives: {forged:?}"
        );
    }

    /// The reading helper sanitises, so a field added later inherits it.
    ///
    /// This is the part meant to outlast the sweep. Auditing every call site
    /// once fixes today; making the short way the safe way is what stops the
    /// next field being added unguarded.
    #[test]
    fn reading_a_field_sanitises_it() {
        let v = serde_json::json!({ "issuer": "CN=Acme\u{1b}[2Kfake" });
        let read = super::field(&v, "issuer").expect("present");
        assert!(!read.contains('\u{1b}'), "escape survived: {read:?}");
        assert_eq!(super::field(&v, "absent"), None);
    }

    /// A newline in the field would let a node forge extra CLI output lines
    /// under this command's own labels.
    #[test]
    fn newlines_cannot_forge_further_output_lines() {
        assert_eq!(
            plain("2026-09-10\r\n  Telemetry: NOT arriving"),
            "2026-09-10  Telemetry: NOT arriving"
        );
    }

    /// C1 controls are control characters too, and a terminal that decodes
    /// them treats U+009B as a control sequence introducer in its own right.
    #[test]
    fn c1_controls_are_removed_as_well() {
        assert_eq!(plain("2026\u{9b}31m"), "202631m");
    }

    /// Ordinary non-ASCII text is not a control character and must survive.
    #[test]
    fn non_ascii_text_is_not_stripped() {
        assert_eq!(plain("2026-09-10 — flushed"), "2026-09-10 — flushed");
    }
}

#[cfg(test)]
mod verification_verdict_line {
    use super::{CheckStatus, VerificationReport, verification_verdict};
    use dpp_types::evidence::{CheckResult, ISSUER_KEY_CHECK};

    fn unconfirmed(name: &str) -> VerificationReport {
        VerificationReport {
            trust_anchor_note: String::new(),
            checks: vec![CheckResult {
                name: name.into(),
                status: CheckStatus::Unconfirmed("why".into()),
            }],
        }
    }

    #[test]
    fn an_unsettled_check_is_not_reported_as_an_unconfirmed_signer() {
        let seal = verification_verdict(&unconfirmed("qualified_seal"));
        assert!(seal.starts_with("INTACT, NOT FULLY VERIFIED"), "{seal}");
        let signer = verification_verdict(&unconfirmed(ISSUER_KEY_CHECK));
        assert!(
            signer.starts_with("INTACT, SIGNER NOT CONFIRMED"),
            "{signer}"
        );
    }
}
