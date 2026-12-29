//! The verification engine: runs every check independently against a
//! [`DossierV1`] and produces a [`VerificationReport`] — a single tamper
//! flips exactly one named check, never cascades into unrelated failures.

use dpp_domain::transfer::{ChainReadError, TransferChain, TransferError};
use dpp_types::audit::verify_audit_chain;
use dpp_types::evidence::{
    CheckResult, CheckStatus, DossierV1, ISSUER_KEY_CHECK, VerificationReport,
    compute_content_hashes, content_hash,
};
use serde::Deserialize;

use super::jws::{resolve_public_key, verify_jws_content};
use super::transfer_chain::verify_transfer_chain;
use super::tree::SignatureStatus;

/// A dossier that could not even be parsed — distinct from a dossier that
/// parsed fine but failed one or more checks (that's a [`VerificationReport`]
/// with `all_verified() == false`, exit code 1). This is exit code 2: the
/// input is not a dossier this verifier understands at all, including an
/// unrecognised field (`deny_unknown_fields`) — which may mean the dossier
/// was produced by a newer format version than this verifier knows.
#[derive(Debug, thiserror::Error)]
pub enum DossierParseError {
    #[error("not a valid dossier — malformed JSON or an unrecognised field: {0}")]
    Json(#[from] serde_json::Error),
}

/// The issuer's DID document, obtained without the dossier.
///
/// A dossier carries the documents its signatures are checked with, so whoever
/// changes a dossier can put a key of their own there and sign everything again.
/// Only a document from somewhere else tells that apart from the real one.
#[derive(Debug, Clone, Copy)]
pub enum IssuerDocument<'a> {
    Known {
        document: &'a serde_json::Value,
        /// Where it came from, for the report.
        source: &'a str,
    },
    /// None to be had, and why.
    Unknown(&'a str),
}

/// Run every check against `dossier` and produce a full report.
///
/// For typed callers that already hold a `DossierV1`. Byte-level consumers
/// (the verify endpoints) should use [`verify_dossier_json`] instead — it
/// additionally runs the `input_fidelity` check, which needs the original
/// raw bytes.
pub fn verify_dossier(
    dossier: &DossierV1,
    issuer: IssuerDocument<'_>,
    seals: Option<&dyn dpp_types::SealInspector>,
) -> VerificationReport {
    verify_members(dossier, None, issuer, seals)
}

/// The members of a dossier that hold transfer chains.
const CHAIN_MEMBERS: [&str; 2] = ["earlierTransferChains", "transferChain"];

/// The members with a chain that dpp-core refuses to read, so a dossier could not
/// hold them as typed chains.
struct RefusedChains {
    /// Each of those members, as the document carries it.
    members: Vec<(&'static str, serde_json::Value)>,
    /// Core's structured refusals, each naming the passport and record it cited.
    refusals: Vec<TransferError>,
}

/// [`verify_dossier`], for a dossier read without the chain members that dpp-core
/// refuses (`refused`).
///
/// Those are checked as the document carries them: their hashes are compared with
/// the ones the manifest commits to, and the transfer-chain check fails with core's
/// refusals. Every other check reads the rest of the dossier as usual.
fn verify_members(
    dossier: &DossierV1,
    refused: Option<&RefusedChains>,
    issuer: IssuerDocument<'_>,
    seals: Option<&dyn dpp_types::SealInspector>,
) -> VerificationReport {
    let mut checks = Vec::new();

    let issuer_doc = dossier.did_documents.get(&dossier.manifest.issuer_did);
    let issuer_key = issuer_doc.and_then(|doc| resolve_public_key(&dossier.manifest_jws, doc));

    // 1. Manifest authenticity.
    checks.push(CheckResult {
        name: "manifest_signature".into(),
        status: match &issuer_key {
            None => CheckStatus::Fail(format!(
                "no DID document available for issuer {}",
                dossier.manifest.issuer_did
            )),
            Some(key) => {
                let manifest_value = serde_json::to_value(&dossier.manifest)
                    .expect("DossierManifest serialises");
                match verify_jws_content(&dossier.manifest_jws, key, &manifest_value) {
                    Ok(true) => CheckStatus::Pass,
                    Ok(false) => CheckStatus::Fail(
                        "manifest signature invalid, or covers different content than this manifest".into(),
                    ),
                    Err(e) => CheckStatus::Fail(format!("malformed manifest signature: {e}")),
                }
            }
        },
    });

    // 2. Content integrity — every member hashes to what the signed
    //    manifest commits to.
    checks.push(CheckResult {
        name: "content_integrity".into(),
        status: match compute_content_hashes(dossier).and_then(|mut hashes| {
            for (name, raw) in refused.iter().flat_map(|refused| &refused.members) {
                hashes.insert((*name).to_owned(), content_hash(raw)?);
            }
            Ok(hashes)
        }) {
            // A dossier whose members cannot be canonicalised cannot be
            // attested at all — fail the check rather than abort the verifier.
            Err(e) => CheckStatus::Fail(format!("cannot canonicalise dossier members: {e}")),
            Ok(recomputed) if recomputed == dossier.manifest.content_hashes => CheckStatus::Pass,
            Ok(recomputed) => {
                let mismatched: Vec<&String> = recomputed
                    .keys()
                    .filter(|k| recomputed.get(*k) != dossier.manifest.content_hashes.get(*k))
                    .collect();
                CheckStatus::Fail(format!(
                    "content hash mismatch for: {}",
                    mismatched
                        .iter()
                        .map(|s| s.as_str())
                        .collect::<Vec<_>>()
                        .join(", ")
                ))
            }
        },
    });

    // 3. Full-view passport JWS.
    checks.push(layer_check(
        "full_view_signature",
        issuer_doc,
        &dossier.manifest.issuer_did,
        &dossier.full_view.jws,
        &dossier.full_view.payload,
    ));

    // 4. Public-view passport JWS.
    checks.push(layer_check(
        "public_view_signature",
        issuer_doc,
        &dossier.manifest.issuer_did,
        &dossier.public_view.jws,
        &dossier.public_view.payload,
    ));

    // 5. Audit chain.
    checks.push(CheckResult {
        name: "audit_chain".into(),
        status: match verify_audit_chain(&dossier.audit_entries) {
            Ok(()) => CheckStatus::Pass,
            Err(brk) => CheckStatus::Fail(format!("broken at entry {}: {}", brk.index, brk.reason)),
        },
    });

    // 6. Transfer chain, and those of the passports this one replaced.
    checks.push(CheckResult {
        name: "transfer_chain".into(),
        status: match refused {
            Some(refused) => CheckStatus::Fail(format!(
                "the transfer chain is refused by dpp-core: {}",
                refused
                    .refusals
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join("; ")
            )),
            None => transfer_chains_status(dossier),
        },
    });

    // 7. Checkpoint — always absent in v1, said honestly, never a failure.
    checks.push(CheckResult {
        name: "checkpoint".into(),
        status: match &dossier.checkpoint {
            None => CheckStatus::Absent(
                "checkpoint layer not yet implemented — audit chain integrity is checked, \
                 but nothing pins the chain head against third-party re-hash"
                    .into(),
            ),
            Some(_) => CheckStatus::Fail(
                "checkpoint present but this verifier build does not yet check it".into(),
            ),
        },
    });

    // 8. Calc receipts — always absent in v1, said honestly, never a failure.
    checks.push(CheckResult {
        name: "calc_receipts".into(),
        status: if dossier.calc_receipts.is_empty() {
            CheckStatus::Absent(
                "no calculation receipts — dpp-calc invocation is not yet wired (licensed \
                 factor data pending)"
                    .into(),
            )
        } else {
            CheckStatus::Fail(
                "calc receipts present but this verifier build does not yet check them".into(),
            )
        },
    });

    // 9. Component graph (BOM) — the embedded recursive tree-verification report.
    //    Tamper-evidence for the report itself comes from `content_integrity`
    //    above; this check grades its verdict, distinguishing a real integrity
    //    violation (Fail) from a walk that stopped at a limit (Unconfirmed) and
    //    a node that couldn't be reached at snapshot time (Absent).
    checks.push(CheckResult {
        name: "component_graph".into(),
        status: match &dossier.component_graph {
            None => CheckStatus::Absent("no component graph on this passport".into()),
            Some(report) => component_graph_status(report),
        },
    });

    // 8. The seal covers the signature served beside it.
    //
    // A dossier is self-contained by design: it carries the CAdES *and* the
    // compact JWS it should be checked against, so this needs no database, no
    // node and no network — which is the point, since whoever opens the file is
    // typically neither of the first two.
    //
    // Note what is **not** trusted: the dossier's own `payloadHash`, nor the
    // `binding` the generator wrote into it. Both are recomputed here from
    // `signedOverJws`. The generator's claim is evidence of what it believed;
    // this check exists to say whether it was right.
    checks.push(CheckResult {
        name: "qualified_seal".into(),
        status: qualified_seal_status(dossier, seals),
    });

    // The signing key is the issuer's. Every check above reads the key from the
    // dossier, so together they show one consistent file and not who made it.
    checks.push(CheckResult {
        name: ISSUER_KEY_CHECK.into(),
        status: issuer_key_status(dossier, issuer),
    });

    VerificationReport {
        trust_anchor_note: match issuer {
            IssuerDocument::Known { source, .. } => {
                format!("the issuer's key was compared with {source}")
            }
            IssuerDocument::Unknown(_) => format!(
                "none outside the dossier; its own DID-document snapshot is dated {}",
                dossier.manifest.created_at
            ),
        },
        checks,
    }
}

/// Whether the keys this dossier's signatures were checked with are keys its
/// issuer publishes, by a document that does not come from the dossier.
///
/// The three signatures cover the whole dossier: the manifest commits to every
/// other member, and the views are signed on their own.
fn issuer_key_status(dossier: &DossierV1, issuer: IssuerDocument<'_>) -> CheckStatus {
    let did = &dossier.manifest.issuer_did;
    let (document, source) = match issuer {
        IssuerDocument::Known { document, source } => (document, source),
        IssuerDocument::Unknown(reason) => {
            return CheckStatus::Unconfirmed(format!(
                "nothing outside this dossier says that {did} signed it: {reason}"
            ));
        }
    };
    if document.get("id").and_then(serde_json::Value::as_str) != Some(did) {
        return CheckStatus::Fail(format!("{source} is not the DID document of {did}"));
    }
    let embedded = dossier.did_documents.get(did);
    for (part, jws) in [
        ("manifest", &dossier.manifest_jws),
        ("full view", &dossier.full_view.jws),
        ("public view", &dossier.public_view.jws),
    ] {
        let published = resolve_public_key(jws, document);
        let used = embedded.and_then(|doc| resolve_public_key(jws, doc));
        if published.is_none() || published != used {
            return CheckStatus::Fail(format!(
                "the key that signed the {part} is not one {did} publishes, by {source}: \
                 somebody else signed it, or the key was revoked"
            ));
        }
    }
    CheckStatus::Pass
}

/// Whether the dossier's seal covers the signature the dossier serves with it.
///
/// `Absent` rather than `Fail` wherever the question could not be put: a
/// passport with no seal, a caller that supplied no inspector, or bytes this
/// build cannot read. None of those is a finding about the seal, and a dossier
/// marked failed because nobody looked would be worse than one marked unchecked.
///
/// `Unconfirmed` where the certificate is revoked or outside its window and
/// nothing shows that the seal was made while it was good.
fn qualified_seal_status(
    dossier: &DossierV1,
    seals: Option<&dyn dpp_types::SealInspector>,
) -> CheckStatus {
    let Some(section) = &dossier.qualified_seal else {
        return CheckStatus::Absent("this passport carries no qualified seal".into());
    };
    let Some(seals) = seals else {
        return CheckStatus::Absent(
            "no seal reader was supplied, so the seal was not opened".into(),
        );
    };

    let envelope: dpp_domain::seal::SealedEnvelope =
        match serde_json::from_value(section.get("seal").cloned().unwrap_or_default()) {
            Ok(e) => e,
            Err(e) => return CheckStatus::Fail(format!("the seal member is malformed: {e}")),
        };
    let Some(jws) = section.get("signedOverJws").and_then(|v| v.as_str()) else {
        return CheckStatus::Fail(
            "the seal is served without the signature it should cover".into(),
        );
    };

    // The seal section names a signature of its own, and that name is only as
    // trustworthy as the dossier that carries it. The seal must cover the full
    // view this dossier verifies, so the digest is taken from that view and the
    // section's name for it is checked against it.
    if jws != dossier.full_view.jws {
        return CheckStatus::Fail(
            "the seal covers a signature other than the full view this dossier carries".into(),
        );
    }
    // Recomputed, never read off the dossier: a `payloadHash` taken on trust
    // would let an edited one make a mismatched seal look sound.
    let expected = dpp_types::digest_for_jws(&dossier.full_view.jws);

    match seals.binding(&envelope, &expected) {
        dpp_types::SealBinding::CoversThisSignature => {
            // The signature holds. Whether the certificate behind it did is a
            // separate question, and passing without asking it would put a
            // `Pass` on a dossier whose seal was made under a certificate its CA
            // had already revoked — the one reader of this file who cannot
            // check that for themselves is the one it is written for.
            //
            // Recomputed from the envelope rather than read from the dossier's
            // own `certificate` member: a stored finding is the generator's
            // word, and this check exists to be independent of it.
            let certificate = seals.certificate_standing(&envelope, chrono::Utc::now());
            let status = dpp_types::SealValidationStatus::of(
                &dpp_types::SealBinding::CoversThisSignature,
                certificate.as_ref(),
            );
            use dpp_types::ValidationSubIndication as Sub;
            match status.indication {
                dpp_types::ValidationIndication::TotalFailed => CheckStatus::Fail(format!(
                    "the seal covers this signature, and its certificate was not valid when the                      seal was made ({:?}) — ETSI EN 319 102-1 reports this as TOTAL-FAILED, and                      re-sealing would not help: the replacement would come from the same                      certificate",
                    status.sub_indication
                )),
                dpp_types::ValidationIndication::Indeterminate => match status.sub_indication {
                    Some(Sub::RevokedNoPoe) => CheckStatus::Unconfirmed(
                        "the seal covers this signature, but its certificate has been revoked, \
                         and nothing shows that the seal was made before that"
                            .into(),
                    ),
                    Some(Sub::OutOfBoundsNoPoe) => CheckStatus::Unconfirmed(
                        "the seal covers this signature, but its certificate is outside its \
                         validity period, and nothing shows that the seal was made within it"
                            .into(),
                    ),
                    // Nothing this node checks failed. Not a statement that the
                    // seal is qualified: no chain was validated to a trust
                    // anchor, which is what `TOTAL-PASSED` would need.
                    _ => CheckStatus::Pass,
                },
            }
        }
        dpp_types::SealBinding::CoversAnotherDigest { covered } => CheckStatus::Fail(format!(
            "the seal covers {covered}, not the signature served with it ({expected}) — the \
             passport was most likely re-published after sealing"
        )),
        dpp_types::SealBinding::NotIntact => CheckStatus::Fail(
            "the signature over the seal's own attributes does not verify, so nothing it says \
             about what it covers can be relied on"
                .into(),
        ),
        dpp_types::SealBinding::Unknown => CheckStatus::Absent(
            "the seal could not be read — a placeholder, or a format this build does not parse"
                .into(),
        ),
    }
}

/// Grade an embedded component-tree report. A real integrity violation
/// (tamper / cycle / malformed ref) **fails**, with the path to the break. A
/// walk that stopped at its depth or size limit is **unconfirmed**: part of the
/// tree was never looked at. A node that was only unreachable or not yet
/// published at snapshot time is reported as **incomplete** (Absent), so a
/// dossier is not invalidated merely because a component was offline when it
/// was assembled.
fn component_graph_status(report: &serde_json::Value) -> CheckStatus {
    const TAMPER: [&str; 3] = ["hashMismatch", "cycle", "malformedRef"];
    const LIMIT: [&str; 2] = ["depthExceeded", "nodeCapExceeded"];

    let nodes = report
        .get("nodes")
        .and_then(serde_json::Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or_default();
    let unverified: Vec<&serde_json::Value> = nodes
        .iter()
        .filter(|n| n.get("verified").and_then(serde_json::Value::as_bool) == Some(false))
        .collect();
    // A report written before signatures were checked states none.
    let signed = |wanted: SignatureStatus| {
        nodes.iter().find(|n| {
            n.get("signature")
                .and_then(|v| SignatureStatus::deserialize(v).ok())
                == Some(wanted)
        })
    };
    let path = |node: &serde_json::Value| {
        node.get("path")
            .map(ToString::to_string)
            .unwrap_or_else(|| "unknown".into())
    };

    if let Some(bad) = unverified.iter().find(|n| {
        n.get("reason")
            .and_then(serde_json::Value::as_str)
            .is_some_and(|r| TAMPER.contains(&r))
    }) {
        return CheckStatus::Fail(format!(
            "component tree integrity violation at {}",
            path(bad)
        ));
    }
    if let Some(bad) = signed(SignatureStatus::Invalid) {
        return CheckStatus::Fail(format!(
            "component signature does not verify at {}, although it names {}",
            path(bad),
            bad.get("signedBy")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("unknown")
        ));
    }
    if unverified.iter().any(|n| {
        n.get("reason")
            .and_then(serde_json::Value::as_str)
            .is_some_and(|r| LIMIT.contains(&r))
    }) {
        return CheckStatus::Unconfirmed(
            "the component walk stopped at a limit, so there may be more components than the \
             report lists"
                .into(),
        );
    }
    if let Some(open) = signed(SignatureStatus::Unconfirmed) {
        return CheckStatus::Unconfirmed(format!(
            "the signature of a component could not be confirmed, first at {}",
            path(open)
        ));
    }
    if unverified.is_empty() {
        return CheckStatus::Pass;
    }
    CheckStatus::Absent(format!(
        "{} component(s) could not be verified at snapshot time (unreachable or not published)",
        unverified.len()
    ))
}

/// Parse raw dossier bytes and verify them — the entry point the verify
/// endpoints use.
///
/// Two distinct failure modes:
/// - Malformed JSON, a missing required field, or an unrecognised field
///   anywhere in a strict (`deny_unknown_fields`) type — returns `Err`
///   before any check runs (exit 2). An unrecognised field is treated the
///   same as malformed input on purpose: it may mean this dossier was
///   produced by a newer format version this verifier doesn't know about,
///   and silently ignoring unknown content is exactly what a verifier must
///   never do.
/// - A recognised, well-formed dossier that fails one or more checks —
///   returns `Ok(report)` with `report.all_verified() == false` (exit 1),
///   including a possible `input_fidelity` failure: an unknown field nested
///   inside a *tolerant* type (e.g. a `TransferRecord`, a core `dpp-domain`
///   type this module doesn't make strict) parses fine but is silently
///   dropped by serde — `deny_unknown_fields` on our own types can't catch
///   that, so `input_fidelity` recomputes the canonical bytes of what was
///   *actually parsed* and compares them against the canonical bytes of what
///   was *received*. Any content lost in between fails this check.
///
/// - A `transferChain` member that dpp-core refuses to read (a record for
///   another passport, a broken operator sequence, a completion without both
///   signatures, ...) is neither of the above: it returns `Ok(report)` with the
///   `transfer_chain` check failed, naming the passport and the record core
///   cited, and every other check run on the rest of the dossier. The member is
///   hashed as the document carries it, so `content_integrity` still attests it
///   against the manifest, and `input_fidelity` covers the rest of the
///   document. A document that fails to parse for any other reason keeps its
///   error, whether or not its chain is refused.
///
/// # Errors
/// [`DossierParseError`] — see above.
pub fn verify_dossier_json(
    bytes: &[u8],
    issuer: IssuerDocument<'_>,
    seals: Option<&dyn dpp_types::SealInspector>,
) -> Result<VerificationReport, DossierParseError> {
    Ok(UploadedDossier::read(bytes)?.verify(issuer, seals))
}

/// A document that reads as a dossier, before any check of it.
///
/// [`verify_dossier_json`] in two steps, for a caller that has to look the issuer
/// up in between: a document that is not a dossier is refused before anybody is
/// asked about it.
pub struct UploadedDossier {
    /// The document as received, without the members in `refused`.
    raw: serde_json::Value,
    dossier: DossierV1,
    refused: Option<RefusedChains>,
}

impl UploadedDossier {
    /// # Errors
    /// [`DossierParseError`], as [`verify_dossier_json`] says.
    pub fn read(bytes: &[u8]) -> Result<Self, DossierParseError> {
        let mut raw: serde_json::Value = serde_json::from_slice(bytes)?;
        let (dossier, refused) = match read_with_refused_chain(bytes, &mut raw)? {
            Some((dossier, refused)) => (dossier, Some(refused)),
            // Parsed a second time directly from `bytes` rather than `raw.clone()` —
            // cheaper than deep-cloning an already-parsed `Value` tree, and this
            // function runs on every dossier verify (both stored and uploaded).
            None => (serde_json::from_slice(bytes)?, None),
        };
        Ok(Self {
            raw,
            dossier,
            refused,
        })
    }

    /// The DID the dossier says signed it.
    #[must_use]
    pub fn issuer_did(&self) -> &str {
        &self.dossier.manifest.issuer_did
    }

    #[must_use]
    pub fn verify(
        &self,
        issuer: IssuerDocument<'_>,
        seals: Option<&dyn dpp_types::SealInspector>,
    ) -> VerificationReport {
        let mut report = verify_members(&self.dossier, self.refused.as_ref(), issuer, seals);
        report
            .checks
            .push(input_fidelity_check(&self.raw, &self.dossier));
        report
    }
}

/// Read a dossier in which only transfer chains are refused by dpp-core.
///
/// The chains are read before the whole dossier is deserialized, so no
/// `serde_json::Error` from `DossierV1` needs to be classified. The document is
/// still refused if any object in `bytes` holds a key twice, if a chain is malformed
/// and not refused, or if the dossier without the refused members is malformed. `raw`
/// is taken apart rather than copied.
fn read_with_refused_chain(
    bytes: &[u8],
    raw: &mut serde_json::Value,
) -> Result<Option<(DossierV1, RefusedChains)>, DossierParseError> {
    let mut names = Vec::new();
    let mut refusals = Vec::new();
    for name in CHAIN_MEMBERS {
        let chains = match (name, raw.get(name)) {
            ("transferChain", Some(chain)) => std::slice::from_ref(chain),
            (_, Some(serde_json::Value::Array(chains))) => chains.as_slice(),
            _ => &[],
        };
        let before = refusals.len();
        for chain in chains {
            match TransferChain::from_value(chain) {
                Ok(_) => {}
                Err(ChainReadError::Refused(refusal)) => refusals.push(refusal),
                // Malformed, or absent as `null`. Reading the whole dossier says which.
                Err(_) => {
                    refusals.truncate(before);
                    break;
                }
            }
        }
        if refusals.len() > before {
            names.push(name);
        }
    }
    if names.is_empty() {
        return Ok(None);
    }
    // Parsing into `Value` keeps the last of any two duplicate keys. Check the
    // original bytes before using that parsed value.
    serde_json::from_slice::<UniqueKeys>(bytes)?;
    let mut members = Vec::new();
    if let Some(all) = raw.as_object_mut() {
        for name in names {
            members.extend(all.remove(name).map(|member| (name, member)));
        }
    }
    let dossier = DossierV1::deserialize(&*raw)?;

    Ok(Some((dossier, RefusedChains { members, refusals })))
}

/// A JSON document in which no object holds the same key twice, at any depth.
/// Only that is read: the values are discarded.
struct UniqueKeys;

impl<'de> Deserialize<'de> for UniqueKeys {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_any(UniqueKeysVisitor)
    }
}

struct UniqueKeysVisitor;

impl<'de> serde::de::Visitor<'de> for UniqueKeysVisitor {
    type Value = UniqueKeys;

    fn expecting(&self, formatter: &mut std::fmt::Formatter) -> std::fmt::Result {
        formatter.write_str("a JSON value")
    }

    fn visit_bool<E: serde::de::Error>(self, _: bool) -> Result<UniqueKeys, E> {
        Ok(UniqueKeys)
    }

    fn visit_i64<E: serde::de::Error>(self, _: i64) -> Result<UniqueKeys, E> {
        Ok(UniqueKeys)
    }

    fn visit_u64<E: serde::de::Error>(self, _: u64) -> Result<UniqueKeys, E> {
        Ok(UniqueKeys)
    }

    fn visit_f64<E: serde::de::Error>(self, _: f64) -> Result<UniqueKeys, E> {
        Ok(UniqueKeys)
    }

    fn visit_str<E: serde::de::Error>(self, _: &str) -> Result<UniqueKeys, E> {
        Ok(UniqueKeys)
    }

    fn visit_unit<E: serde::de::Error>(self) -> Result<UniqueKeys, E> {
        Ok(UniqueKeys)
    }

    fn visit_seq<A: serde::de::SeqAccess<'de>>(self, mut seq: A) -> Result<UniqueKeys, A::Error> {
        while seq.next_element::<UniqueKeys>()?.is_some() {}
        Ok(UniqueKeys)
    }

    fn visit_map<A: serde::de::MapAccess<'de>>(self, mut map: A) -> Result<UniqueKeys, A::Error> {
        let mut seen = std::collections::HashSet::new();
        while let Some(key) = map.next_key::<String>()? {
            if seen.contains(&key) {
                return Err(serde::de::Error::custom(format!("duplicate key `{key}`")));
            }
            map.next_value::<UniqueKeys>()?;
            seen.insert(key);
        }
        Ok(UniqueKeys)
    }
}

/// `JCS(raw) == JCS(reserialize(parse(raw)))` — catches content silently
/// dropped anywhere in the tree, including inside tolerant nested types
/// `deny_unknown_fields` doesn't reach. See `verify_dossier_json`'s doc for
/// the full rationale.
fn input_fidelity_check(raw: &serde_json::Value, parsed: &DossierV1) -> CheckResult {
    let status = (|| -> Result<CheckStatus, String> {
        let raw_bytes =
            dpp_crypto::jws::canonicalize(raw).map_err(|e| format!("canonicalising input: {e}"))?;
        let reparsed_value = serde_json::to_value(parsed)
            .map_err(|e| format!("reserialising parsed dossier: {e}"))?;
        let reparsed_bytes = dpp_crypto::jws::canonicalize(&reparsed_value)
            .map_err(|e| format!("canonicalising reserialised dossier: {e}"))?;
        if reparsed_bytes == raw_bytes {
            Ok(CheckStatus::Pass)
        } else {
            Ok(CheckStatus::Fail(
                "dossier content changed after parsing — a field was likely dropped silently \
                 (e.g. an unknown field nested inside a tolerant type such as a transfer record)"
                    .into(),
            ))
        }
    })()
    .unwrap_or_else(CheckStatus::Fail);

    CheckResult {
        name: "input_fidelity".into(),
        status,
    }
}

fn transfer_chains_status(dossier: &DossierV1) -> CheckStatus {
    let mut chains = dossier
        .earlier_transfer_chains
        .iter()
        .chain(&dossier.transfer_chain)
        .peekable();
    if chains.peek().is_none() {
        return CheckStatus::Absent("no transfer chain on this passport".into());
    }
    for chain in chains {
        if let Err(brk) =
            verify_transfer_chain(chain, &dossier.did_documents, &dossier.manifest.issuer_did)
        {
            return CheckStatus::Fail(format!(
                "broken at transfer {} of passport {}: {:?}",
                brk.index,
                chain.passport_id(),
                brk.issue
            ));
        }
    }
    CheckStatus::Pass
}

fn layer_check(
    name: &'static str,
    issuer_doc: Option<&serde_json::Value>,
    issuer_did: &str,
    jws: &str,
    payload: &serde_json::Value,
) -> CheckResult {
    let status = match issuer_doc {
        None => CheckStatus::Fail(format!("no DID document available for issuer {issuer_did}")),
        // The key this signature names, not the manifest's. The manifest is signed at
        // export and the views were signed at publish, and a key rotation may lie
        // between the two.
        Some(doc) => match resolve_public_key(jws, doc) {
            None => CheckStatus::Fail(format!(
                "the signature names a key that the DID document of {issuer_did} does not list"
            )),
            Some(key) => match verify_jws_content(jws, &key, payload) {
                Ok(true) => CheckStatus::Pass,
                Ok(false) => CheckStatus::Fail(
                    "signature invalid, or covers different content than this payload".into(),
                ),
                Err(e) => CheckStatus::Fail(format!("malformed signature: {e}")),
            },
        },
    };
    CheckResult {
        name: name.into(),
        status,
    }
}

#[cfg(test)]
mod tests {
    use super::super::transfer_chain::acceptance_payload;
    use super::*;
    use base64::Engine;
    use chrono::Utc;
    use dpp_crypto::jws::canonicalize;
    use dpp_types::audit::PassportAuditEntry;
    use dpp_types::evidence::{DossierManifest, SignedLayer};
    use ed25519_dalek::{Signer, SigningKey};
    use std::collections::BTreeMap;
    use uuid::Uuid;

    /// The document `did` publishes: one method, `{did}#root`, controlled by it.
    fn did_doc_for(did: &str, signing_key: &SigningKey) -> serde_json::Value {
        let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD;
        let x = b64.encode(signing_key.verifying_key().to_bytes());
        serde_json::json!({
            "id": did,
            "verificationMethod": [{
                "id": format!("{did}#root"),
                "type": "JsonWebKey",
                "controller": did,
                "publicKeyJwk": { "kty": "OKP", "crv": "Ed25519", "x": x },
            }],
            "assertionMethod": [format!("{did}#root")],
        })
    }

    /// A signature by `did`'s key, naming it by the absolute URL of its method.
    fn sign(did: &str, signing_key: &SigningKey, payload: &serde_json::Value) -> String {
        sign_as(&format!("{did}#root"), signing_key, payload)
    }

    fn sign_as(kid: &str, signing_key: &SigningKey, payload: &serde_json::Value) -> String {
        let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD;
        let header = b64
            .encode(serde_json::to_vec(&serde_json::json!({"alg": "EdDSA", "kid": kid})).unwrap());
        let body = b64.encode(canonicalize(payload).unwrap());
        let signing_input = format!("{header}.{body}");
        let sig = signing_key.sign(signing_input.as_bytes());
        format!("{signing_input}.{}", b64.encode(sig.to_bytes()))
    }

    fn genesis_entry(action: &str) -> PassportAuditEntry {
        PassportAuditEntry {
            id: Uuid::now_v7(),
            passport_id: "p1".into(),
            actor: "actor".into(),
            action: action.into(),
            previous_status: None,
            new_status: None,
            metadata: None,
            timestamp: Utc::now(),
            request_id: None,
            prev_hash: None,
            entry_hash: None,
        }
    }

    fn chain_entries(mut entries: Vec<PassportAuditEntry>) -> Vec<PassportAuditEntry> {
        let mut prev = String::new();
        for e in &mut entries {
            let h = e.chain_hash(&prev).expect("test entry hashes");
            e.prev_hash = Some(prev.clone());
            e.entry_hash = Some(h.clone());
            prev = h;
        }
        entries
    }

    fn valid_dossier(signing_key: &SigningKey) -> DossierV1 {
        let full_payload = serde_json::json!({"passportId": "p1", "status": "active"});
        let public_payload = serde_json::json!({"passportId": "p1"});
        let audit_entries =
            chain_entries(vec![genesis_entry("created"), genesis_entry("published")]);

        let mut dossier = DossierV1 {
            manifest: DossierManifest {
                format_version: "1".into(),
                passport_id: "p1".into(),
                issuer_did: "did:web:node.example".into(),
                created_at: Utc::now(),
                node_version: "test".into(),
                core_version: "test".into(),
                ruleset_version: None,
                content_hashes: BTreeMap::new(),
            },
            manifest_jws: String::new(),
            full_view: SignedLayer {
                payload: full_payload.clone(),
                jws: sign("did:web:node.example", signing_key, &full_payload),
            },
            public_view: SignedLayer {
                payload: public_payload.clone(),
                jws: sign("did:web:node.example", signing_key, &public_payload),
            },
            did_documents: BTreeMap::from([(
                "did:web:node.example".to_string(),
                did_doc_for("did:web:node.example", signing_key),
            )]),
            audit_entries,
            transfer_chain: None,
            earlier_transfer_chains: Vec::new(),
            eol_event: None,
            checkpoint: None,
            calc_receipts: Vec::new(),
            component_graph: None,
            qualified_seal: None,
        };

        dossier.manifest.content_hashes =
            compute_content_hashes(&dossier).expect("test dossier canonicalises");
        let manifest_value = serde_json::to_value(&dossier.manifest).unwrap();
        dossier.manifest_jws = sign("did:web:node.example", signing_key, &manifest_value);
        dossier
    }

    /// For a test about another check: the issuer's document says what the
    /// dossier's own copy says, so `issuer_key` has nothing to object to.
    fn own_document(dossier: &DossierV1) -> IssuerDocument<'_> {
        IssuerDocument::Known {
            document: &dossier.did_documents[&dossier.manifest.issuer_did],
            source: "the test",
        }
    }

    const NOT_ASKED: IssuerDocument<'static> = IssuerDocument::Unknown("not asked");

    fn by_name<'a>(report: &'a VerificationReport, n: &str) -> &'a CheckStatus {
        &report.checks.iter().find(|c| c.name == n).unwrap().status
    }

    #[test]
    fn clean_dossier_verifies_fully() {
        let signing_key = SigningKey::from_bytes(&[9u8; 32]);
        let dossier = valid_dossier(&signing_key);
        let report = verify_dossier(&dossier, own_document(&dossier), None);
        assert!(report.all_verified(), "{report:?}");
        assert_eq!(report.exit_code(), 0);
    }

    /// The forgery nothing inside a dossier gives away: another key in the
    /// issuer's place, and every signature made again with it.
    #[test]
    fn a_dossier_signed_again_with_another_key_fails_on_the_issuers_key_alone() {
        const DID: &str = "did:web:node.example";
        let forged = valid_dossier(&SigningKey::from_bytes(&[66u8; 32]));
        let published = did_doc_for(DID, &SigningKey::from_bytes(&[9u8; 32]));
        let issuer = IssuerDocument::Known {
            document: &published,
            source: "the test",
        };
        let report = verify_dossier(&forged, issuer, None);
        let failed: Vec<&str> = report
            .checks
            .iter()
            .filter(|c| c.status.is_failure())
            .map(|c| c.name.as_str())
            .collect();
        assert_eq!(failed, ["issuer_key"], "{report:?}");
        assert_eq!(report.exit_code(), 1);
    }

    /// Without the issuer's document the same forgery cannot be told apart from
    /// a genuine dossier, so neither is called verified.
    #[test]
    fn without_the_issuers_document_no_dossier_is_verified() {
        for key in [9u8, 66] {
            let dossier = valid_dossier(&SigningKey::from_bytes(&[key; 32]));
            let report = verify_dossier(&dossier, NOT_ASKED, None);
            assert!(by_name(&report, "issuer_key").is_unconfirmed());
            assert!(!report.any_failed(), "{report:?}");
            assert!(!report.all_verified(), "{report:?}");
            assert_eq!(report.exit_code(), 3);
        }
    }

    #[test]
    fn the_document_of_another_issuer_confirms_nothing() {
        let key = SigningKey::from_bytes(&[9u8; 32]);
        let other = did_doc_for("did:web:other.example", &key);
        let issuer = IssuerDocument::Known {
            document: &other,
            source: "the test",
        };
        let report = verify_dossier(&valid_dossier(&key), issuer, None);
        assert!(by_name(&report, "issuer_key").is_failure(), "{report:?}");
    }

    /// The manifest is signed with a published key and a view is not: a dossier
    /// exported before `old` was revoked, checked afterwards.
    #[test]
    fn a_view_signed_with_a_key_revoked_since_the_export_fails() {
        let old = SigningKey::from_bytes(&[9u8; 32]);
        let new = SigningKey::from_bytes(&[10u8; 32]);
        let exported = dossier_across_a_rotation(&old, &new, &[("next", &new), ("root", &old)]);
        let now = dossier_across_a_rotation(&old, &new, &[("next", &new)]);
        let report = verify_dossier(&exported, own_document(&now), None);
        let CheckStatus::Fail(reason) = by_name(&report, "issuer_key") else {
            panic!("{report:?}");
        };
        assert!(reason.contains("full view"), "{reason}");
    }

    /// A dossier of a passport published under `old` and exported under `new`,
    /// whose DID document lists the keys in `listed`.
    fn dossier_across_a_rotation(
        old: &SigningKey,
        new: &SigningKey,
        listed: &[(&str, &SigningKey)],
    ) -> DossierV1 {
        const DID: &str = "did:web:node.example";
        let mut dossier = valid_dossier(old);
        let methods: Vec<serde_json::Value> = listed
            .iter()
            .map(|(name, key)| {
                let mut method = did_doc_for(DID, key)["verificationMethod"][0].clone();
                method["id"] = format!("{DID}#{name}").into();
                method
            })
            .collect();
        let ids: Vec<serde_json::Value> = methods.iter().map(|m| m["id"].clone()).collect();
        dossier.did_documents.insert(
            DID.to_owned(),
            serde_json::json!({
                "id": DID,
                "verificationMethod": methods,
                "assertionMethod": ids,
            }),
        );
        dossier.manifest.content_hashes =
            compute_content_hashes(&dossier).expect("test dossier canonicalises");
        let manifest = serde_json::to_value(&dossier.manifest).unwrap();
        dossier.manifest_jws = sign_as(&format!("{DID}#next"), new, &manifest);
        dossier
    }

    /// The manifest is signed when a dossier is exported, the views when the
    /// passport was published. After a routine rotation the document lists both
    /// keys, and each signature is checked with the one it names.
    #[test]
    fn a_dossier_exported_after_a_key_rotation_verifies() {
        let old = SigningKey::from_bytes(&[9u8; 32]);
        let new = SigningKey::from_bytes(&[10u8; 32]);
        let dossier = dossier_across_a_rotation(&old, &new, &[("next", &new), ("root", &old)]);
        let report = verify_dossier(&dossier, own_document(&dossier), None);
        assert!(report.all_verified(), "{report:?}");
        assert_eq!(
            *by_name(&report, "full_view_signature"),
            CheckStatus::Pass,
            "{report:?}"
        );
        assert_eq!(
            *by_name(&report, "public_view_signature"),
            CheckStatus::Pass,
            "{report:?}"
        );
    }

    /// A key revoked as compromised leaves the document, and nothing it signed
    /// verifies any more: not even in a dossier the new key signed.
    #[test]
    fn views_signed_with_a_revoked_key_fail() {
        let old = SigningKey::from_bytes(&[9u8; 32]);
        let new = SigningKey::from_bytes(&[10u8; 32]);
        let dossier = dossier_across_a_rotation(&old, &new, &[("next", &new)]);
        let report = verify_dossier(&dossier, own_document(&dossier), None);
        assert_eq!(*by_name(&report, "manifest_signature"), CheckStatus::Pass);
        for view in ["full_view_signature", "public_view_signature"] {
            let CheckStatus::Fail(reason) = by_name(&report, view) else {
                panic!("{view}: {report:?}");
            };
            assert!(reason.contains("does not list"), "{view}: {reason}");
        }
    }

    /// Attach an attested component-graph report and re-bind + re-sign the
    /// manifest so it is covered by `content_hashes`.
    fn with_graph(signing_key: &SigningKey, graph: serde_json::Value) -> DossierV1 {
        let mut dossier = valid_dossier(signing_key);
        dossier.component_graph = Some(graph);
        dossier.manifest.content_hashes =
            compute_content_hashes(&dossier).expect("test dossier canonicalises");
        let manifest_value = serde_json::to_value(&dossier.manifest).unwrap();
        dossier.manifest_jws = sign("did:web:node.example", signing_key, &manifest_value);
        dossier
    }

    #[test]
    fn attested_component_graph_passes_when_report_is_verified() {
        let signing_key = SigningKey::from_bytes(&[9u8; 32]);
        let dossier = with_graph(
            &signing_key,
            serde_json::json!({ "verified": true, "nodes": [] }),
        );
        let report = verify_dossier(&dossier, own_document(&dossier), None);
        assert_eq!(*by_name(&report, "component_graph"), CheckStatus::Pass);
        assert_eq!(*by_name(&report, "content_integrity"), CheckStatus::Pass);
        assert!(report.all_verified());
    }

    #[test]
    fn attested_component_graph_fails_when_report_shows_a_broken_node() {
        let signing_key = SigningKey::from_bytes(&[9u8; 32]);
        let dossier = with_graph(
            &signing_key,
            serde_json::json!({
                "verified": false,
                "nodes": [{ "path": ["u://leaf"], "verified": false, "reason": "hashMismatch" }]
            }),
        );
        let report = verify_dossier(&dossier, own_document(&dossier), None);
        assert!(matches!(
            by_name(&report, "component_graph"),
            CheckStatus::Fail(_)
        ));
        // The report honestly reports a break; the dossier member itself is intact.
        assert_eq!(*by_name(&report, "content_integrity"), CheckStatus::Pass);
    }

    #[test]
    fn unreachable_component_is_incomplete_not_a_dossier_failure() {
        let signing_key = SigningKey::from_bytes(&[9u8; 32]);
        let dossier = with_graph(
            &signing_key,
            serde_json::json!({
                "verified": false,
                "nodes": [{ "path": ["u://remote"], "verified": false, "reason": "unreachable" }]
            }),
        );
        let report = verify_dossier(&dossier, own_document(&dossier), None);
        // Unreachable-at-snapshot is incomplete, not tampered.
        assert!(matches!(
            by_name(&report, "component_graph"),
            CheckStatus::Absent(_)
        ));
        // And it must not drag the whole dossier to failed.
        assert!(report.all_verified());
    }

    #[test]
    fn tampering_the_attested_graph_flips_content_integrity() {
        let signing_key = SigningKey::from_bytes(&[9u8; 32]);
        let mut dossier = with_graph(
            &signing_key,
            serde_json::json!({ "verified": true, "nodes": [] }),
        );
        // Alter the attested report without re-signing the manifest.
        dossier.component_graph = Some(serde_json::json!({ "verified": false, "nodes": [] }));
        let report = verify_dossier(&dossier, own_document(&dossier), None);
        assert!(matches!(
            by_name(&report, "content_integrity"),
            CheckStatus::Fail(_)
        ));
    }

    /// The qualified seal is the one dossier member carrying an eIDAS Art. 35(2)
    /// presumption, so swapping it for another seal must be as detectable as
    /// swapping any other member.
    #[test]
    fn tampering_the_qualified_seal_flips_content_integrity() {
        let signing_key = SigningKey::from_bytes(&[9u8; 32]);
        let mut dossier = valid_dossier(&signing_key);
        dossier.qualified_seal = Some(serde_json::json!({
            "seal": { "format": "CADES", "sealValue": "p7s-original" },
            "signedOverJws": "a.b.c",
            "payloadHash": "ab".repeat(32),
        }));
        dossier.manifest.content_hashes =
            compute_content_hashes(&dossier).expect("test dossier canonicalises");
        let manifest_value = serde_json::to_value(&dossier.manifest).unwrap();
        dossier.manifest_jws = sign("did:web:node.example", &signing_key, &manifest_value);
        assert_eq!(
            *by_name(
                &verify_dossier(&dossier, own_document(&dossier), None),
                "content_integrity"
            ),
            CheckStatus::Pass
        );

        // Substitute a different seal without re-signing the manifest.
        dossier.qualified_seal = Some(serde_json::json!({
            "seal": { "format": "CADES", "sealValue": "p7s-substituted" },
            "signedOverJws": "a.b.c",
            "payloadHash": "ab".repeat(32),
        }));
        assert!(matches!(
            by_name(
                &verify_dossier(&dossier, own_document(&dossier), None),
                "content_integrity"
            ),
            CheckStatus::Fail(_)
        ));
    }

    /// An inspector that would accept any seal it is shown, and reports the
    /// certificate standing it is given. With it in place, the only things that
    /// can stop the seal check passing are that standing and the dossier's own
    /// claim about which signature the seal covers.
    struct AcceptingInspector(Option<dpp_types::CertificateStanding>);

    impl dpp_types::SealInspector for AcceptingInspector {
        fn origin(
            &self,
            _envelope: &dpp_domain::seal::SealedEnvelope,
        ) -> Option<dpp_types::SealOrigin> {
            None
        }
        fn binding(
            &self,
            _envelope: &dpp_domain::seal::SealedEnvelope,
            _payload_hash: &str,
        ) -> dpp_types::SealBinding {
            dpp_types::SealBinding::CoversThisSignature
        }
        fn evidenced_level(
            &self,
            _envelope: &dpp_domain::seal::SealedEnvelope,
        ) -> Option<dpp_domain::seal::SealConformanceLevel> {
            None
        }
        fn attested_sealing_time(
            &self,
            _envelope: &dpp_domain::seal::SealedEnvelope,
        ) -> Option<chrono::DateTime<Utc>> {
            None
        }
        fn archival_freshness(
            &self,
            _envelope: &dpp_domain::seal::SealedEnvelope,
            _now: chrono::DateTime<Utc>,
        ) -> dpp_types::ArchivalFreshness {
            dpp_types::ArchivalFreshness::NotArchived
        }
        fn certificate_standing(
            &self,
            _envelope: &dpp_domain::seal::SealedEnvelope,
            _now: chrono::DateTime<Utc>,
        ) -> Option<dpp_types::CertificateStanding> {
            self.0.clone()
        }
    }

    /// A dossier whose seal section names the full view it carries, bound and
    /// signed like any other member.
    fn sealed_dossier(signing_key: &SigningKey) -> DossierV1 {
        let mut dossier = valid_dossier(signing_key);
        dossier.qualified_seal = Some(serde_json::json!({
            "seal": {
                "format": "CADES",
                "sealValue": "p7s",
                "sealedAt": "2026-11-12T00:00:00Z",
                "placeholder": false,
            },
            "signedOverJws": dossier.full_view.jws,
        }));
        dossier.manifest.content_hashes =
            compute_content_hashes(&dossier).expect("test dossier canonicalises");
        let manifest_value = serde_json::to_value(&dossier.manifest).unwrap();
        dossier.manifest_jws = sign("did:web:node.example", signing_key, &manifest_value);
        dossier
    }

    /// A certificate judged now against a window it is `window` of, revoked (if
    /// at all) `revoked` days from now.
    fn certificate(
        window: dpp_types::WindowStanding,
        revoked: Option<i64>,
        attested: bool,
    ) -> dpp_types::CertificateStanding {
        let at = Utc::now();
        let day = chrono::Duration::days(1);
        dpp_types::CertificateStanding {
            validity: dpp_types::ValidityWindow {
                not_before: at - day * 400,
                not_after: at + day * 400,
                standing: window,
            },
            judged_at: dpp_types::JudgedTime { at, attested },
            revocation: match revoked {
                Some(days) => dpp_types::RevocationStanding::Revoked {
                    at: at + day * days as i32,
                },
                None => dpp_types::RevocationStanding::NotAvailable,
            },
        }
    }

    fn seal_check_reading(certificate: dpp_types::CertificateStanding) -> VerificationReport {
        let dossier = sealed_dossier(&SigningKey::from_bytes(&[9u8; 32]));
        verify_dossier(
            &dossier,
            own_document(&dossier),
            Some(&AcceptingInspector(Some(certificate))),
        )
    }

    fn assert_seal_unconfirmed(certificate: dpp_types::CertificateStanding, says: &str) {
        let report = seal_check_reading(certificate);
        assert!(
            matches!(
                by_name(&report, "qualified_seal"),
                CheckStatus::Unconfirmed(reason) if reason.contains(says)
            ),
            "{:?}",
            by_name(&report, "qualified_seal")
        );
        assert!(!report.all_verified(), "{report:?}");
        assert!(!report.any_failed(), "{report:?}");
    }

    #[test]
    fn a_seal_under_an_expired_certificate_is_unconfirmed() {
        for attested in [true, false] {
            assert_seal_unconfirmed(
                certificate(dpp_types::WindowStanding::Expired, None, attested),
                "outside its validity period",
            );
        }
    }

    #[test]
    fn a_seal_under_a_revoked_certificate_is_unconfirmed() {
        for attested in [true, false] {
            assert_seal_unconfirmed(
                certificate(dpp_types::WindowStanding::Inside, Some(-1), attested),
                "has been revoked",
            );
        }
    }

    /// The stamp shows that the seal existed before the revocation, so the
    /// revocation does not count against it. Without a stamp it does.
    #[test]
    fn a_seal_stamped_before_its_certificate_was_revoked_passes() {
        let later = |attested| certificate(dpp_types::WindowStanding::Inside, Some(1), attested);
        let report = seal_check_reading(later(true));
        assert_eq!(*by_name(&report, "qualified_seal"), CheckStatus::Pass);
        assert_seal_unconfirmed(later(false), "has been revoked");
    }

    /// Missing revocation material stays what it was: a pass.
    #[test]
    fn a_seal_carrying_no_revocation_material_passes() {
        let report = seal_check_reading(certificate(dpp_types::WindowStanding::Inside, None, true));
        assert_eq!(*by_name(&report, "qualified_seal"), CheckStatus::Pass);
    }

    fn graph_check(reasons: &[&str]) -> VerificationReport {
        let nodes: Vec<_> = reasons
            .iter()
            .map(|reason| serde_json::json!({ "path": ["u://c"], "verified": false, "reason": reason }))
            .collect();
        let dossier = with_graph(
            &SigningKey::from_bytes(&[9u8; 32]),
            serde_json::json!({ "verified": false, "nodes": nodes }),
        );
        verify_dossier(&dossier, own_document(&dossier), None)
    }

    #[test]
    fn a_component_walk_cut_short_by_a_limit_is_unconfirmed() {
        for limit in ["depthExceeded", "nodeCapExceeded"] {
            let report = graph_check(&["unreachable", limit]);
            assert!(
                matches!(
                    by_name(&report, "component_graph"),
                    CheckStatus::Unconfirmed(reason) if reason.contains("stopped at a limit")
                ),
                "{:?}",
                by_name(&report, "component_graph")
            );
            assert!(!report.all_verified());
            assert!(!report.any_failed());
        }
    }

    #[test]
    fn a_tampered_component_fails_even_when_the_walk_hit_a_limit() {
        for limit in ["depthExceeded", "nodeCapExceeded"] {
            let report = graph_check(&[limit, "hashMismatch"]);
            assert!(matches!(
                by_name(&report, "component_graph"),
                CheckStatus::Fail(_)
            ));
        }
    }

    fn graded(nodes: serde_json::Value) -> CheckStatus {
        let dossier = with_graph(
            &SigningKey::from_bytes(&[9u8; 32]),
            serde_json::json!({ "verified": false, "nodes": nodes }),
        );
        by_name(
            &verify_dossier(&dossier, own_document(&dossier), None),
            "component_graph",
        )
        .clone()
    }

    fn signed(signature: &str) -> serde_json::Value {
        serde_json::json!({
            "path": ["u://pack", "u://cell"],
            "verified": true,
            "signature": signature,
            "signedBy": "did:web:maker.example",
        })
    }

    fn broken(reason: &str) -> serde_json::Value {
        serde_json::json!({ "path": ["u://c"], "verified": false, "reason": reason })
    }

    #[test]
    fn an_invalid_component_signature_fails_and_names_the_path_and_the_signer() {
        for others in ["unreachable", "depthExceeded", "nodeCapExceeded"] {
            let status = graded(serde_json::json!([broken(others), signed("invalid")]));
            let CheckStatus::Fail(reason) = status else {
                panic!("{others}: {status:?}");
            };
            assert!(reason.contains(r#"["u://pack","u://cell"]"#), "{reason}");
            assert!(reason.contains("did:web:maker.example"), "{reason}");
        }
    }

    #[test]
    fn a_tampered_component_is_reported_before_an_invalid_signature() {
        let status = graded(serde_json::json!([
            signed("invalid"),
            broken("hashMismatch")
        ]));
        assert!(
            matches!(&status, CheckStatus::Fail(r) if r.contains("integrity violation")),
            "{status:?}"
        );
    }

    #[test]
    fn an_unconfirmed_component_signature_leaves_the_check_unconfirmed() {
        for nodes in [
            serde_json::json!([signed("unconfirmed")]),
            serde_json::json!([broken("unreachable"), signed("unconfirmed")]),
        ] {
            let status = graded(nodes);
            assert!(
                matches!(&status, CheckStatus::Unconfirmed(r) if r.contains("signature")),
                "{status:?}"
            );
        }
    }

    #[test]
    fn a_walk_limit_is_reported_before_an_unconfirmed_signature() {
        let status = graded(serde_json::json!([
            signed("unconfirmed"),
            broken("depthExceeded")
        ]));
        assert!(
            matches!(&status, CheckStatus::Unconfirmed(r) if r.contains("stopped at a limit")),
            "{status:?}"
        );
    }

    #[test]
    fn valid_signatures_change_nothing_in_the_grading() {
        assert_eq!(
            graded(serde_json::json!([signed("valid")])),
            CheckStatus::Pass
        );
        let status = graded(serde_json::json!([signed("valid"), broken("unreachable")]));
        assert!(matches!(status, CheckStatus::Absent(_)), "{status:?}");
    }

    /// A dossier stored before signatures were checked states none.
    #[test]
    fn a_report_without_signature_fields_is_graded_as_before() {
        let ok = serde_json::json!({ "path": ["u://c"], "verified": true });
        assert_eq!(graded(serde_json::json!([ok])), CheckStatus::Pass);
        let status = graded(serde_json::json!([ok, broken("unreachable")]));
        assert!(matches!(status, CheckStatus::Absent(_)), "{status:?}");
        let status = graded(serde_json::json!([ok, broken("cycle")]));
        assert!(matches!(status, CheckStatus::Fail(_)), "{status:?}");
    }

    /// A seal must cover the full view this dossier carries. The section names the
    /// signature it covers, but that name is only as good as the dossier, so a seal
    /// naming another signature fails even under an inspector that accepts it.
    #[test]
    fn a_seal_naming_a_signature_other_than_the_full_view_fails() {
        let signing_key = SigningKey::from_bytes(&[9u8; 32]);
        let mut dossier = valid_dossier(&signing_key);
        dossier.qualified_seal = Some(serde_json::json!({
            "seal": {
                "format": "CADES",
                "sealValue": "p7s",
                "sealedAt": "2026-11-12T00:00:00Z",
                "placeholder": false,
            },
            "signedOverJws": "another.signature.entirely",
            "payloadHash": "ab".repeat(32),
        }));
        assert_ne!(dossier.full_view.jws, "another.signature.entirely");
        let report = verify_dossier(
            &dossier,
            own_document(&dossier),
            Some(&AcceptingInspector(None)),
        );
        assert!(
            matches!(
                by_name(&report, "qualified_seal"),
                CheckStatus::Fail(reason) if reason.contains("other than the full view")
            ),
            "{:?}",
            by_name(&report, "qualified_seal")
        );
    }

    #[test]
    fn tampered_full_view_payload_flips_only_that_check() {
        let signing_key = SigningKey::from_bytes(&[9u8; 32]);
        let mut dossier = valid_dossier(&signing_key);
        dossier.full_view.payload["status"] = serde_json::json!("draft"); // tamper, jws not re-signed
        let report = verify_dossier(&dossier, own_document(&dossier), None);

        assert!(matches!(
            by_name(&report, "full_view_signature"),
            CheckStatus::Fail(_)
        ));
        assert!(matches!(
            by_name(&report, "content_integrity"),
            CheckStatus::Fail(_)
        ));
        // Unrelated checks stay green.
        assert_eq!(
            *by_name(&report, "public_view_signature"),
            CheckStatus::Pass
        );
        assert_eq!(*by_name(&report, "audit_chain"), CheckStatus::Pass);
    }

    #[test]
    fn tampered_jws_flips_only_that_signature_check() {
        let signing_key = SigningKey::from_bytes(&[9u8; 32]);
        let mut dossier = valid_dossier(&signing_key);
        dossier.public_view.jws = format!("{}x", dossier.public_view.jws);
        let report = verify_dossier(&dossier, own_document(&dossier), None);

        assert!(matches!(
            by_name(&report, "public_view_signature"),
            CheckStatus::Fail(_)
        ));
        assert_eq!(*by_name(&report, "full_view_signature"), CheckStatus::Pass);
    }

    #[test]
    fn tampered_audit_row_flips_only_audit_chain() {
        let signing_key = SigningKey::from_bytes(&[9u8; 32]);
        let mut dossier = valid_dossier(&signing_key);
        dossier.audit_entries[0].action = "tampered".into();
        // Re-derive content_hashes/manifest_jws to isolate the audit-chain
        // check specifically (otherwise content_integrity also flips, which
        // is correct but not what this test is isolating).
        dossier.manifest.content_hashes =
            compute_content_hashes(&dossier).expect("test dossier canonicalises");
        let manifest_value = serde_json::to_value(&dossier.manifest).unwrap();
        dossier.manifest_jws = sign("did:web:node.example", &signing_key, &manifest_value);

        let report = verify_dossier(&dossier, own_document(&dossier), None);
        assert!(matches!(
            by_name(&report, "audit_chain"),
            CheckStatus::Fail(_)
        ));
        assert_eq!(*by_name(&report, "full_view_signature"), CheckStatus::Pass);
        assert_eq!(*by_name(&report, "manifest_signature"), CheckStatus::Pass);
    }

    #[test]
    fn absent_checkpoint_and_receipts_are_informational_not_failures() {
        let signing_key = SigningKey::from_bytes(&[9u8; 32]);
        let dossier = valid_dossier(&signing_key);
        let report = verify_dossier(&dossier, own_document(&dossier), None);
        assert!(matches!(
            by_name(&report, "checkpoint"),
            CheckStatus::Absent(_)
        ));
        assert!(matches!(
            by_name(&report, "calc_receipts"),
            CheckStatus::Absent(_)
        ));
        assert!(report.all_verified());
    }

    #[test]
    fn tampered_transfer_signature_flips_only_transfer_chain() {
        use dpp_domain::operator::{OperatorRole, ResponsibleOperator};
        use dpp_domain::passport::PassportId;
        use dpp_domain::transfer::{TransferChain, TransferReason, TransferRecord};

        let signing_key = SigningKey::from_bytes(&[9u8; 32]);
        let mut dossier = valid_dossier(&signing_key);

        let operator = |did: &str| ResponsibleOperator {
            did: did.to_owned(),
            name: "Acme".into(),
            role: OperatorRole::Distributor,
            eu_operator_id: None,
            eu_operator_id_scheme: None,
            registered_trade_name: None,
            postal_address: None,
            electronic_address: None,
            country: "DE".into(),
            identifier: None,
        };
        let mut record = TransferRecord {
            transfer_id: Uuid::now_v7(),
            passport_id: PassportId::new(),
            from_operator: operator("did:web:from.example"),
            to_operator: operator("did:web:to.example"),
            reason: TransferReason::Sale,
            from_signature: None,
            node_acceptance_attestation: None,
            initiated_at: Utc::now(),
            completed_at: None,
            rejected_at: None,
            cancelled_at: None,
            notes: None,
        };
        // Both by the dossier's *issuer*, the hosting node, over two payloads:
        // the terms, and the acceptance of them.
        record.from_signature = Some(sign(
            "did:web:node.example",
            &signing_key,
            &record.signing_payload(),
        ));
        record.node_acceptance_attestation = Some(sign(
            "did:web:node.example",
            &signing_key,
            &acceptance_payload(&record),
        ));

        let mut chain = TransferChain::new(record.passport_id, operator("did:web:from.example"));
        chain
            .initiate_transfer(record)
            .expect("a completed, fully signed transfer from the original operator");
        dossier.transfer_chain = Some(chain);
        dossier.manifest.content_hashes =
            compute_content_hashes(&dossier).expect("test dossier canonicalises");
        let manifest_value = serde_json::to_value(&dossier.manifest).unwrap();
        dossier.manifest_jws = sign("did:web:node.example", &signing_key, &manifest_value);

        // Sanity: clean chain verifies before we tamper it.
        let clean_report = verify_dossier(&dossier, own_document(&dossier), None);
        assert!(clean_report.all_verified(), "{clean_report:?}");

        // Tamper the authorisation, then re-sign the manifest so only the
        // transfer-chain check (not content_integrity) is isolated. The
        // acceptance half has its own tamper test in `transfer_chain`.
        // A record in a chain cannot be edited in place, so the tamper goes
        // through the stored form, as a forged dossier would.
        if let Some(chain) = &mut dossier.transfer_chain {
            let mut stored = serde_json::to_value(&*chain).unwrap();
            let signature = &mut stored["transfers"][0]["fromSignature"];
            *signature = serde_json::json!(format!("{}x", signature.as_str().unwrap()));
            *chain = serde_json::from_value(stored).unwrap();
        }
        dossier.manifest.content_hashes =
            compute_content_hashes(&dossier).expect("test dossier canonicalises");
        let manifest_value = serde_json::to_value(&dossier.manifest).unwrap();
        dossier.manifest_jws = sign("did:web:node.example", &signing_key, &manifest_value);

        let report = verify_dossier(&dossier, own_document(&dossier), None);
        assert!(matches!(
            by_name(&report, "transfer_chain"),
            CheckStatus::Fail(_)
        ));
        assert_eq!(*by_name(&report, "full_view_signature"), CheckStatus::Pass);
        assert_eq!(*by_name(&report, "audit_chain"), CheckStatus::Pass);

        // The same broken chain as that of a passport this one replaced: it is
        // checked there too, and the answer names the passport.
        let earlier = dossier.transfer_chain.take().unwrap();
        let replaced = earlier.passport_id();
        dossier.earlier_transfer_chains = vec![earlier];
        match by_name(
            &verify_dossier(&dossier, own_document(&dossier), None),
            "transfer_chain",
        ) {
            CheckStatus::Fail(reason) => assert!(reason.contains(&replaced.to_string())),
            other => panic!("a broken earlier chain passed: {other:?}"),
        }
    }

    // ── verify_dossier_json / strictness / fidelity ────────────────────────

    fn valid_dossier_bytes() -> Vec<u8> {
        let signing_key = SigningKey::from_bytes(&[9u8; 32]);
        let dossier = valid_dossier(&signing_key);
        serde_json::to_vec(&dossier).unwrap()
    }

    #[test]
    fn clean_json_round_trips_through_verify_dossier_json() {
        let bytes = valid_dossier_bytes();
        let dossier: DossierV1 = serde_json::from_slice(&bytes).unwrap();
        let report = verify_dossier_json(&bytes, own_document(&dossier), None).expect("parses");
        assert!(report.all_verified(), "{report:?}");
        assert_eq!(*by_name(&report, "input_fidelity"), CheckStatus::Pass);
    }

    #[test]
    fn unknown_top_level_field_is_a_parse_error() {
        let bytes = valid_dossier_bytes();
        let mut value: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        value["notARealField"] = serde_json::json!("sneaky");
        let bytes = serde_json::to_vec(&value).unwrap();

        let err = verify_dossier_json(&bytes, NOT_ASKED, None)
            .expect_err("unknown field must be a hard parse error, not a report");
        assert!(matches!(err, DossierParseError::Json(_)));
    }

    #[test]
    fn unknown_field_nested_in_a_tolerant_type_fails_input_fidelity() {
        // TransferRecord (a dpp-domain type) is not `deny_unknown_fields` —
        // an unknown field inside it parses fine and is silently dropped by
        // serde. `deny_unknown_fields` on our own types can't catch this;
        // `input_fidelity` must.
        use dpp_domain::operator::{OperatorRole, ResponsibleOperator};
        use dpp_domain::passport::PassportId;
        use dpp_domain::transfer::{TransferChain, TransferReason, TransferRecord};

        let signing_key = SigningKey::from_bytes(&[9u8; 32]);
        let mut dossier = valid_dossier(&signing_key);
        let operator = |did: &str| ResponsibleOperator {
            did: did.to_owned(),
            name: "Acme".into(),
            role: OperatorRole::Distributor,
            eu_operator_id: None,
            eu_operator_id_scheme: None,
            registered_trade_name: None,
            postal_address: None,
            electronic_address: None,
            country: "DE".into(),
            identifier: None,
        };
        let record = TransferRecord {
            transfer_id: Uuid::now_v7(),
            passport_id: PassportId::new(),
            from_operator: operator("did:web:from.example"),
            to_operator: operator("did:web:to.example"),
            reason: TransferReason::Sale,
            from_signature: None,
            node_acceptance_attestation: None,
            initiated_at: Utc::now(),
            completed_at: None,
            rejected_at: None,
            cancelled_at: None,
            notes: None,
        };
        let mut chain = TransferChain::new(record.passport_id, operator("did:web:from.example"));
        chain
            .initiate_transfer(record)
            .expect("a completed, fully signed transfer from the original operator");
        dossier.transfer_chain = Some(chain);
        dossier.manifest.content_hashes =
            compute_content_hashes(&dossier).expect("test dossier canonicalises");
        let manifest_value = serde_json::to_value(&dossier.manifest).unwrap();
        dossier.manifest_jws = sign("did:web:node.example", &signing_key, &manifest_value);

        let mut value = serde_json::to_value(&dossier).unwrap();
        value["transferChain"]["transfers"][0]["certificationStatus"] =
            serde_json::json!("approved");
        let bytes = serde_json::to_vec(&value).unwrap();

        let report = verify_dossier_json(&bytes, NOT_ASKED, None)
            .expect("TransferRecord tolerates unknown fields, so this must parse");
        assert!(matches!(
            by_name(&report, "input_fidelity"),
            CheckStatus::Fail(_)
        ));
        assert!(report.any_failed());
    }

    /// A chain that dpp-core refuses to read: a record that says it completed and
    /// carries no signature.
    fn refused_chain(passport: &str, transfer: &str) -> serde_json::Value {
        let operator = |did: &str| serde_json::json!({ "did": did, "name": "Acme", "role": "distributor", "country": "DE" });
        serde_json::json!({
            "passportId": passport,
            "originalOperator": operator("did:web:from.example"),
            "transfers": [{
                "transferId": transfer,
                "passportId": passport,
                "fromOperator": operator("did:web:from.example"),
                "toOperator": operator("did:web:to.example"),
                "reason": "sale",
                "fromSignature": null,
                "nodeAcceptanceAttestation": null,
                "initiatedAt": "2026-11-01T00:00:00Z",
                "completedAt": "2026-11-02T00:00:00Z",
                "notes": null
            }]
        })
    }

    /// A dossier whose signed manifest commits to `members` as they stand here.
    fn dossier_with(members: &[(&str, serde_json::Value)]) -> serde_json::Value {
        let signing_key = SigningKey::from_bytes(&[9u8; 32]);
        let mut dossier = valid_dossier(&signing_key);
        let mut hashes = compute_content_hashes(&dossier).unwrap();
        for (name, member) in members {
            hashes.insert((*name).to_owned(), content_hash(member).unwrap());
        }
        dossier.manifest.content_hashes = hashes;
        let manifest_value = serde_json::to_value(&dossier.manifest).unwrap();
        dossier.manifest_jws = sign("did:web:node.example", &signing_key, &manifest_value);
        let mut value = serde_json::to_value(&dossier).unwrap();
        for (name, member) in members {
            value[*name] = member.clone();
        }
        value
    }

    fn dossier_bytes_with_a_refused_chain(
        tamper_after_signing: bool,
    ) -> (Vec<u8>, serde_json::Value) {
        let chain = refused_chain(
            "01990000-0000-7000-8000-000000000001",
            "01990000-0000-7000-8000-0000000000aa",
        );
        let mut value = dossier_with(&[("transferChain", chain)]);
        if tamper_after_signing {
            value["transferChain"]["transfers"][0]["notes"] =
                serde_json::json!("changed after signing");
        }
        let chain = value["transferChain"].clone();
        (serde_json::to_vec(&value).unwrap(), chain)
    }

    /// The passports it replaced have chains of their own, and one of those can be
    /// refused too, with this passport's or without it.
    #[test]
    fn a_refused_chain_of_a_replaced_passport_fails_only_the_transfer_chain_check() {
        let transfer = |n: u8| format!("01990000-0000-7000-8000-0000000000{n:02}");
        let chain = |n: u8| {
            let passport = format!("01990000-0000-7000-8000-0000000001{n:02}");
            refused_chain(&passport, &transfer(n))
        };
        let earlier = (
            "earlierTransferChains",
            serde_json::json!([chain(1), chain(2)]),
        );
        let current = ("transferChain", chain(3));
        for (members, transfers) in [
            (vec![earlier.clone()], vec![1, 2]),
            (vec![earlier, current], vec![1, 2, 3]),
        ] {
            let mut value = dossier_with(&members);
            let report = verify_dossier_json(&serde_json::to_vec(&value).unwrap(), NOT_ASKED, None)
                .expect("a refused chain is a failed check, not an unreadable dossier");
            let CheckStatus::Fail(detail) = by_name(&report, "transfer_chain") else {
                panic!("the transfer-chain check must fail: {report:?}");
            };
            for n in transfers {
                assert!(
                    detail.contains(&transfer(n)),
                    "names transfer {n}: {detail}"
                );
            }
            let failed = report.checks.iter().filter(|c| c.status.is_failure());
            assert_eq!(failed.count(), 1, "{report:?}");

            value["earlierTransferChains"][1]["transfers"][0]["notes"] =
                serde_json::json!("changed after signing");
            let report = verify_dossier_json(&serde_json::to_vec(&value).unwrap(), NOT_ASKED, None)
                .expect("still a dossier");
            assert!(
                matches!(by_name(&report, "content_integrity"), CheckStatus::Fail(d) if d.contains("earlierTransferChains")),
                "{report:?}"
            );
        }
    }

    #[test]
    fn a_malformed_chain_of_a_replaced_passport_is_a_parse_error() {
        let refused = refused_chain(
            "01990000-0000-7000-8000-000000000001",
            "01990000-0000-7000-8000-0000000000aa",
        );
        let value = dossier_with(&[("earlierTransferChains", serde_json::json!([refused, {}]))]);
        let err = verify_dossier_json(&serde_json::to_vec(&value).unwrap(), NOT_ASKED, None)
            .expect_err("a chain with no members is malformed");
        assert!(matches!(err, DossierParseError::Json(_)));
    }

    #[test]
    fn a_dossier_of_a_version_this_build_does_not_know_is_refused() {
        let mut value = dossier_with(&[]);
        value["manifest"]["formatVersion"] = serde_json::json!("3");
        let err = verify_dossier_json(&serde_json::to_vec(&value).unwrap(), NOT_ASKED, None)
            .expect_err("an unknown version is not checked in part");
        assert!(err.to_string().contains("format version \"3\""), "{err}");
    }

    #[test]
    fn a_chain_core_refuses_fails_only_the_transfer_chain_check() {
        let (bytes, _) = dossier_bytes_with_a_refused_chain(false);

        let report = verify_dossier_json(&bytes, NOT_ASKED, None)
            .expect("a chain core refuses is a failed check, not an unreadable dossier");

        match by_name(&report, "transfer_chain") {
            CheckStatus::Fail(detail) => assert!(
                detail.contains("01990000-0000-7000-8000-0000000000aa")
                    && detail.contains("01990000-0000-7000-8000-000000000001"),
                "names the passport and the record core cited: {detail}"
            ),
            other => panic!("the transfer-chain check must fail, got {other:?}"),
        }
        let failed: Vec<&str> = report
            .checks
            .iter()
            .filter(|c| c.status.is_failure())
            .map(|c| c.name.as_str())
            .collect();
        assert_eq!(
            failed,
            ["transfer_chain"],
            "every other check is reported as usual: {report:?}"
        );
    }

    #[test]
    fn the_member_core_refuses_is_still_attested_by_the_manifest() {
        let (bytes, _) = dossier_bytes_with_a_refused_chain(true);

        let report = verify_dossier_json(&bytes, NOT_ASKED, None).expect("parses");

        assert!(
            matches!(by_name(&report, "content_integrity"), CheckStatus::Fail(d) if d.contains("transferChain")),
            "{report:?}"
        );
    }

    /// `value` as text with every object's keys in reverse order and
    /// whitespace between every token.
    fn reversed_and_spaced(value: &serde_json::Value) -> String {
        match value {
            serde_json::Value::Object(map) => {
                let members: Vec<String> = map
                    .iter()
                    .rev()
                    .map(|(k, v)| format!("\n  {k:?} :  {}", reversed_and_spaced(v)))
                    .collect();
                format!("{{{}\n}}", members.join(" ,"))
            }
            serde_json::Value::Array(items) => {
                let items: Vec<String> = items.iter().map(reversed_and_spaced).collect();
                format!("[ {} ]", items.join(" , "))
            }
            other => other.to_string(),
        }
    }

    #[test]
    fn a_member_signed_as_the_generator_signs_it_passes_content_integrity_however_it_is_written() {
        let (bytes, chain) = dossier_bytes_with_a_refused_chain(false);
        let mut value: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        value["transferChain"] = serde_json::json!("PLACEHOLDER");
        let text = serde_json::to_string(&value)
            .unwrap()
            .replace("\"PLACEHOLDER\"", &reversed_and_spaced(&chain));
        assert_ne!(
            text.matches("\"transferChain\"").count(),
            0,
            "the member is in the document"
        );

        let report = verify_dossier_json(text.as_bytes(), NOT_ASKED, None).expect("parses");

        assert_eq!(*by_name(&report, "content_integrity"), CheckStatus::Pass);
        assert!(matches!(
            by_name(&report, "transfer_chain"),
            CheckStatus::Fail(_)
        ));
    }

    #[test]
    fn a_member_with_one_unknown_field_more_fails_content_integrity() {
        let (bytes, _) = dossier_bytes_with_a_refused_chain(false);
        let mut value: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        value["transferChain"]["notARealField"] = serde_json::json!(1);

        let report = verify_dossier_json(&serde_json::to_vec(&value).unwrap(), NOT_ASKED, None)
            .expect("core's chain tolerates an unknown field, so this is still a refused chain");

        assert!(
            matches!(by_name(&report, "content_integrity"), CheckStatus::Fail(d) if d.contains("transferChain")),
            "{report:?}"
        );
    }

    #[test]
    fn a_refused_chain_does_not_excuse_a_duplicated_key() {
        let (bytes, _) = dossier_bytes_with_a_refused_chain(false);
        let text = String::from_utf8(bytes).unwrap();
        // A second `manifestJws` ahead of the real one. A reader that keeps the
        // last of two keys would verify a document whose first value it never saw.
        let text = text.replacen('{', "{\"manifestJws\":\"first\",", 1);

        let err = verify_dossier_json(text.as_bytes(), NOT_ASKED, None)
            .expect_err("a duplicated key is a parse error, whatever the chain is");
        assert!(matches!(err, DossierParseError::Json(_)));
    }

    #[test]
    fn a_refused_chain_does_not_excuse_a_duplicated_key_after_it() {
        let (bytes, _) = dossier_bytes_with_a_refused_chain(false);
        let text = String::from_utf8(bytes).unwrap();
        // A second `manifestJws` closing the document, after the chain. The typed
        // parse stops at the refused chain and never reaches it, and a `Value`
        // keeps the last of two keys, so only a read of the bytes can see it.
        let chain_at = text
            .find("\"transferChain\"")
            .expect("the chain is a member");
        let end = text.rfind('}').expect("the document is an object");
        assert!(chain_at < end);
        let text = format!("{},\"manifestJws\":\"last\"}}", &text[..end]);

        let err = verify_dossier_json(text.as_bytes(), NOT_ASKED, None)
            .expect_err("a duplicated key is a parse error, wherever it sits");
        assert!(
            matches!(&err, DossierParseError::Json(e) if e.to_string().contains("duplicate key `manifestJws`")),
            "{err:?}"
        );
    }

    #[test]
    fn a_chain_that_is_malformed_not_refused_is_a_parse_error() {
        let (bytes, _) = dossier_bytes_with_a_refused_chain(false);
        let mut value: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        value["transferChain"]
            .as_object_mut()
            .unwrap()
            .remove("transfers");

        let err = verify_dossier_json(&serde_json::to_vec(&value).unwrap(), NOT_ASKED, None)
            .expect_err("a chain with no transfers member is malformed");
        assert!(matches!(err, DossierParseError::Json(_)));
    }

    #[test]
    fn a_refused_chain_does_not_excuse_a_dossier_malformed_elsewhere() {
        let (bytes, _) = dossier_bytes_with_a_refused_chain(false);
        let mut value: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        value["notARealField"] = serde_json::json!("sneaky");

        let err = verify_dossier_json(&serde_json::to_vec(&value).unwrap(), NOT_ASKED, None)
            .expect_err("an unrecognised field is still a parse error");
        assert!(matches!(err, DossierParseError::Json(_)));
    }

    #[test]
    fn malformed_json_is_a_parse_error() {
        let err = verify_dossier_json(b"not json", NOT_ASKED, None).unwrap_err();
        assert!(matches!(err, DossierParseError::Json(_)));
    }

    use proptest::prelude::*;

    proptest! {
        /// Dossier verification parses attacker-supplied uploads — whatever bytes
        /// it is handed, it must return Ok/Err and never panic.
        #[test]
        fn verify_dossier_json_never_panics(
            bytes in proptest::collection::vec(any::<u8>(), 0..1024)
        ) {
            let _ = verify_dossier_json(&bytes, NOT_ASKED, None);
        }
    }
}
