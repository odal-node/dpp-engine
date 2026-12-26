//! `odal snapshot verify` — check a continuity snapshot's signed freshness
//! bound, with no node involved.
//!
//! # Why the key is supplied rather than discovered
//!
//! The obvious design fetches the operator's key from the `did:web` document at
//! the configured `identity_url`. That reads as safe — a DID document is static
//! and cacheable — but on the deployment this command is for it is not: the
//! single-binary node mounts `dpp-identity`'s router itself, and the CLI's
//! default `identity_url` is `http://localhost:8001/identity`. The node being
//! down takes the DID document down with it, so key discovery fails in exactly
//! the situation the static tier exists to survive.
//!
//! So the key is an argument. `--did-url` remains available for the deployment
//! where identity really is served from somewhere else, but nothing is read
//! from the profile implicitly — a check that silently reached for a live
//! service would be answering a different question than the one asked.
//!
//! # `Absent` is a failure here
//!
//! `SnapshotBound::Absent` means the document claims no bound. On a live read
//! that is normal. On a copy pulled off the static tier — which is the only
//! thing this command is ever pointed at — it means the outer proof was
//! stripped, leaving `asOf`/`validUntil` as text anyone could have written.
//! Core deliberately ships no `is_valid()` because only the caller knows which
//! of the two it fetched. This caller knows: it is always the static-tier
//! question, so `Absent` is reported as unverifiable and never as valid.

use anyhow::{Context, Result, anyhow};
use base64::Engine as _;
use chrono::{DateTime, Utc};
use dpp_crypto::jws::{HeaderRefusal, KeyAlgorithm, PublicKey};
use dpp_vc::SnapshotBound;

/// Read the snapshot, resolve the key, and check the bound.
///
/// `now` is a parameter rather than a call to the clock, matching
/// `verify_snapshot_bound`'s own reasoning: the expiry boundary is then a
/// function of its inputs and a test can sit on either side of it.
///
/// # Errors
/// The document could not be read, fetched, or parsed as JSON; or the key could
/// not be resolved. All of these are exit 2 — the check did not happen, which is
/// a different outcome from a check that happened and failed.
pub async fn action_snapshot_verify(
    target: &str,
    key: Option<&str>,
    did_url: Option<&str>,
    now: impl FnOnce() -> DateTime<Utc>,
) -> Result<SnapshotBound> {
    let document = load_document(target).await?;
    // No outer proof is the verdict `Absent` whatever key would have checked it,
    // and core decides that before it reads one. Finding a key first would fetch
    // a DID document for a proof that is not there, then blame the document for
    // it: the proof's own `kid` is what picks the key, and no proof names none.
    // `verify_snapshot_bound` takes a key even here, where it never reads it, so
    // the verdict is stated rather than a key made up to ask core for it. Core
    // decides a value that is not an object before the proof too: it is not a
    // snapshot, so `Unproven`, and never `Absent`, which says a proof was stripped.
    let Some(object) = document.as_object() else {
        return Ok(SnapshotBound::Unproven(format!(
            "{target} holds a JSON value that is not an object, so it is not a snapshot"
        )));
    };
    if !object.contains_key("snapshotJwsSignature") {
        return Ok(SnapshotBound::Absent);
    }
    let key = resolve_key(&document, key, did_url).await?;
    // Read now and not before the two fetches: the bound can pass while they run.
    Ok(dpp_vc::verify_snapshot_bound(&document, &key, now()))
}

/// The client both fetches use.
///
/// This file is on `outbound-check`'s allow-list — its targets are typed by the
/// operator, and the guard would refuse the localhost and private-endpoint
/// copies that are the normal case here. Taking that exemption means setting by
/// hand what the guard would otherwise have set: `reqwest`'s default client has
/// **no timeout at all** and follows ten redirects, so an unresponsive host
/// hangs the command for ever and a redirect chain is an unbounded walk.
///
/// Three hops rather than none: a bucket URL legitimately redirects to a
/// regional endpoint, and a static tier behind a CDN can add one more.
///
/// # Errors
/// [`reqwest::Error`] if the client cannot be built, which needs a broken TLS
/// backend — surfaced rather than unwrapped so it reads as exit 2 like every
/// other "the check did not happen".
fn client() -> Result<reqwest::Client> {
    reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(30))
        .redirect(reqwest::redirect::Policy::limited(MAX_REDIRECTS))
        .build()
        .context("building the HTTP client")
}

const MAX_REDIRECTS: usize = 3;

/// The client the DID document is fetched with.
///
/// Separate from [`client`] for one reason: the transport rule has to hold on
/// **every hop**, not just the one typed. A plain hop limit would happily follow
/// `https://…` → `http://…`, which hands the trust anchor to the wire after the
/// check that was supposed to prevent exactly that.
///
/// # Errors
/// As [`client`].
fn did_client() -> Result<reqwest::Client> {
    reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(30))
        .redirect(reqwest::redirect::Policy::custom(|attempt| {
            if attempt.previous().len() >= MAX_REDIRECTS {
                return attempt.error(anyhow!("too many redirects fetching the DID document"));
            }
            match require_authenticated_transport(attempt.url()) {
                Ok(()) => attempt.follow(),
                Err(e) => attempt.error(e),
            }
        }))
        .build()
        .context("building the HTTP client")
}

/// The most we will buffer from a remote body.
///
/// A snapshot is one passport's redacted public view — kilobytes. A DID
/// document is smaller still. Neither `bytes()` nor `json()` bounds what it
/// buffers, so without a cap a hostile or misconfigured endpoint can hold the
/// process at the far end of a 30-second timeout and take memory until it dies.
/// Generous enough that no honest document meets it.
const MAX_SNAPSHOT_BYTES: usize = 8 * 1024 * 1024;
const MAX_DID_DOCUMENT_BYTES: usize = 1024 * 1024;

/// Read a response body, refusing one that grows past `limit`.
///
/// Streamed rather than measured: `Content-Length` is a claim by the same party
/// that sends the body, may be absent under chunked encoding, and may simply be
/// wrong. Counting what actually arrives is the only figure that binds.
async fn bounded_body(response: reqwest::Response, limit: usize, what: &str) -> Result<Vec<u8>> {
    use futures::StreamExt as _;

    let mut collected: Vec<u8> = Vec::new();
    let mut stream = response.bytes_stream();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.with_context(|| format!("reading {what}"))?;
        if collected.len() + chunk.len() > limit {
            return Err(anyhow!(
                "{what} is larger than {limit} bytes — refusing to buffer it"
            ));
        }
        collected.extend_from_slice(&chunk);
    }
    Ok(collected)
}

/// Refuse a trust anchor served over a transport that cannot authenticate it.
///
/// 🚨 This is not the same question as the snapshot's own URL, and the two are
/// deliberately treated differently. A snapshot fetched over plaintext is fine:
/// its bytes are checked against a key obtained elsewhere, so tampering shows up
/// as a failed verification. The **DID document is that key**. Fetched over
/// plaintext, an on-path attacker who can rewrite both responses swaps the
/// snapshot *and* the key that checks it, signs the forgery with their own, and
/// this command reports `Current`. No amount of signature checking helps when
/// the attacker supplies the anchor.
///
/// Loopback is exempt because nothing on the wire can be between the two ends of
/// it — that is the local sim and the test server, not a weakening.
///
/// # Errors
/// The URL will not parse, or names a plaintext non-loopback host.
fn require_authenticated_transport(url: &url::Url) -> Result<()> {
    if url.scheme() == "https" || is_loopback(url) {
        return Ok(());
    }
    Err(anyhow!(
        "refusing to take a trust anchor from {url} over {}: the DID document supplies the key \
         this check relies on, so anyone able to rewrite that response can forge a passing \
         verdict. Use https, or give the key yourself (--key, or --did-file for a dossier).",
        url.scheme()
    ))
}

/// Whether the URL's host is the loopback interface.
///
/// Parsed rather than matched on text: `http://127.0.0.1.evil.example/` starts
/// with a loopback address and is not one.
fn is_loopback(url: &url::Url) -> bool {
    match url.host() {
        Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
        Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
        Some(url::Host::Domain(host)) => host == "localhost",
        None => false,
    }
}

/// Fetch or read the snapshot document.
///
/// An `http(s)` target is fetched; anything else is a path. The static tier is
/// a bucket, so the URL form is the common one — but a copy already pulled down
/// is the case where there is no network at all, and that has to work too.
async fn load_document(target: &str) -> Result<serde_json::Value> {
    let bytes = if is_url(target) {
        let response = client()?
            .get(target)
            .send()
            .await
            .with_context(|| format!("fetching snapshot from {target}"))?;
        let status = response.status();
        if !status.is_success() {
            return Err(anyhow!("fetching snapshot from {target}: HTTP {status}"));
        }
        bounded_body(
            response,
            MAX_SNAPSHOT_BYTES,
            &format!("the snapshot body from {target}"),
        )
        .await?
    } else {
        std::fs::read(target).with_context(|| format!("reading snapshot file {target}"))?
    };

    serde_json::from_slice(&bytes).with_context(|| format!("{target} is not JSON"))
}

/// The public key to check the snapshot's proof under.
///
/// `--key` is a base64url Ed25519 public key or a JWK for Ed25519 or EC on
/// P-256, P-384 or P-521. A key supplied through `--did-url` comes from the
/// document's JWK.
///
/// With `--did-url`, the proof's own `kid` picks the verification method, and a
/// proof that names none resolves to no key. That matters across a key
/// rotation: a snapshot signed before the rotation verifies under the archived
/// key the DID document still carries, and resolving straight to the primary
/// would report a perfectly sound copy as unproven.
async fn resolve_key(
    document: &serde_json::Value,
    key: Option<&str>,
    did_url: Option<&str>,
) -> Result<PublicKey> {
    if let Some(key) = key {
        let key = key.trim();
        if key.starts_with('{') {
            let jwk: serde_json::Value = serde_json::from_str(key).map_err(|_| {
                anyhow!("--key must be a JWK for OKP/Ed25519 or EC on P-256, P-384 or P-521")
            })?;
            return PublicKey::from_jwk(&jwk).ok_or_else(|| {
                anyhow!("--key must be a JWK for OKP/Ed25519 or EC on P-256, P-384 or P-521")
            });
        }
        // A bare key is Ed25519. A proof made under another algorithm cannot verify
        // under it, and "does not verify" would read as a tampered copy, so the
        // mismatch is named before anything is checked.
        let signed_with = document
            .get("snapshotJwsSignature")
            .and_then(serde_json::Value::as_str)
            .and_then(|proof| dpp_crypto::jws::header_refusal(proof, KeyAlgorithm::Ed25519));
        if let Some(HeaderRefusal::Algorithm { found: Some(alg) }) = signed_with
            && KeyAlgorithm::from_jose_alg(&alg).is_some()
        {
            return Err(anyhow!(
                "the snapshot's proof is signed with {alg}, and a bare --key is read as an \
                 Ed25519 key: pass the operator's key as a JWK (the `publicKeyJwk` in its DID \
                 document)"
            ));
        }
        let raw = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(key)
            .context("--key is not base64url")?;
        return PublicKey::from_bytes(KeyAlgorithm::Ed25519, &raw)
            .map_err(|e| anyhow!("--key is not an Ed25519 public key: {e}"));
    }
    let did_url = did_url.ok_or_else(|| anyhow!("no key source given: pass --key or --did-url"))?;
    let did_document = fetch_did_document(did_url).await?;

    // The key the proof's `kid` names in the document. A proof that names none is
    // not checked against a key chosen for it.
    let resolved = document
        .get("snapshotJwsSignature")
        .and_then(serde_json::Value::as_str)
        .and_then(|proof| dpp_crypto::jws::resolve_verification_key(&did_document, proof));

    // Said as what it is: the document is fine, and it is the proof's `kid` that
    // names no method in it. A proof signed before keys were named by thumbprint,
    // or by a key since removed, names none, and sending the operator to inspect
    // a healthy DID document would hide that.
    resolved.ok_or_else(|| {
        anyhow!(
            "no verification method in the DID document at {did_url} is named by the \
             snapshot's proof, so there is no key to check it under (a proof signed before \
             keys were named by thumbprint, or by a key since removed, names none)"
        )
    })
}

/// `did_url` as an address a trust anchor may come from.
///
/// # Errors
/// It is not a URL, or not one that [`require_authenticated_transport`] takes.
pub(crate) fn did_document_address(did_url: &str) -> Result<url::Url> {
    let address = url::Url::parse(did_url).with_context(|| format!("{did_url} is not a URL"))?;
    require_authenticated_transport(&address)?;
    Ok(address)
}

/// Fetch the DID document a check takes its keys from.
///
/// # Errors
/// As [`did_document_address`], or the address does not answer with JSON.
pub(crate) async fn fetch_did_document(did_url: &str) -> Result<serde_json::Value> {
    let address = did_document_address(did_url)?;

    let response = did_client()?
        .get(address)
        .send()
        .await
        .with_context(|| format!("fetching DID document from {did_url}"))?;
    let status = response.status();
    if !status.is_success() {
        return Err(anyhow!(
            "fetching DID document from {did_url}: HTTP {status}"
        ));
    }
    let body = bounded_body(
        response,
        MAX_DID_DOCUMENT_BYTES,
        &format!("the DID document from {did_url}"),
    )
    .await?;
    serde_json::from_slice(&body)
        .with_context(|| format!("{did_url} did not return a JSON DID document"))
}

/// True for a target this command should fetch rather than open.
fn is_url(target: &str) -> bool {
    target.starts_with("http://") || target.starts_with("https://")
}

/// The process exit code for a verdict.
///
/// `0` only for a proven, unexpired bound. Everything else is `1` — including
/// [`SnapshotBound::Absent`], for the reason in this module's docs. A target
/// that could not be read never reaches here; that is `2`, produced by the
/// `Err` arm in the command.
#[must_use]
pub fn exit_code(bound: &SnapshotBound) -> i32 {
    match bound {
        SnapshotBound::Current { .. } => 0,
        // `SnapshotBound` is `#[non_exhaustive]`: a variant added by a later
        // core release lands here. Failing closed is the only safe default —
        // an unrecognised verdict is not a verdict this command can vouch for.
        _ => 1,
    }
}

/// The verdict as JSON, for `--json`.
///
/// Hand-built rather than derived: [`SnapshotBound`] is not `Serialize`, and
/// `#[non_exhaustive]` means a later core release could add a variant this
/// build has never seen. `outcome` is the machine-readable discriminant and
/// `verified` is the same fail-closed judgement [`exit_code`] makes, so a
/// script reading either one gets the same answer.
#[must_use]
pub fn verdict_json(bound: &SnapshotBound) -> serde_json::Value {
    let rfc3339 = |t: &DateTime<Utc>| t.to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
    let mut value = match bound {
        SnapshotBound::Current { as_of, valid_until } => serde_json::json!({
            "outcome": "current",
            "asOf": rfc3339(as_of),
            "validUntil": rfc3339(valid_until),
        }),
        SnapshotBound::Expired { as_of, valid_until } => serde_json::json!({
            "outcome": "expired",
            "asOf": rfc3339(as_of),
            "validUntil": rfc3339(valid_until),
        }),
        SnapshotBound::Absent => serde_json::json!({
            "outcome": "absent",
            "reason": "the document carries no snapshot proof; on a static-tier \
                       copy that means the bound was stripped",
        }),
        SnapshotBound::Unproven(reason) => serde_json::json!({
            "outcome": "unproven",
            "reason": reason,
        }),
        _ => serde_json::json!({ "outcome": "unrecognised" }),
    };
    value["verified"] = serde_json::Value::Bool(exit_code(bound) == 0);
    // Said in the payload, not only in the prose: a consumer that serves the
    // content still owes the publish-time check, and a script reading this
    // should not conclude the passport is verified end to end.
    value["covers"] = serde_json::Value::String("the outer snapshot proof only".to_owned());
    value
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A keystore with one key, plus the base64 public key that checks its
    /// signatures — the pair every fixture below is built from.
    ///
    /// `tempfile`, never `env::temp_dir()`: these files hold an Ed25519 private
    /// key, and only the former creates the directory with restrictive
    /// permissions and removes it on drop. The `TempDir` is returned so it
    /// outlives the store.
    fn keystore() -> (tempfile::TempDir, dpp_crypto::keystore::KeyStore, String) {
        let dir = tempfile::Builder::new()
            .rand_bytes(24)
            .tempdir()
            .expect("temp dir");
        let passphrase = dir
            .path()
            .file_name()
            .expect("a named directory")
            .to_string_lossy()
            .into_owned();
        let store =
            dpp_crypto::keystore::KeyStore::create(dir.path().join("keystore.json"), &passphrase)
                .expect("create keystore");
        store.generate_key("root").expect("generate key");
        let did = dpp_vc::build_did_document(&store, "snapshot-test.example.com", "root")
            .expect("build did document");
        // Resolved the way a verifier resolves it, from a token naming the key.
        let probe = dpp_crypto::jws::sign(&store, "root", &serde_json::json!({}), &kid(&store))
            .expect("sign probe");
        let key = dpp_crypto::jws::resolve_verification_key(&did, &probe)
            .expect("did document carries the signing key");
        let key = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(key.as_bytes());
        (dir, store, key)
    }

    /// The `kid` the node signs under: the absolute DID URL of the key's
    /// verification method in the document `keystore` builds.
    fn kid(store: &dpp_crypto::keystore::KeyStore) -> String {
        let thumbprint = store
            .public_key("root")
            .expect("key present")
            .thumbprint_uri()
            .expect("thumbprint");
        format!(
            "{}#{thumbprint}",
            dpp_vc::did_for("snapshot-test.example.com")
        )
    }

    /// A snapshot document in the shape `render_public_snapshot` writes: the
    /// dates go in, the document is signed as it then stands, and the proof is
    /// inserted afterwards so it never signs over itself.
    fn signed_snapshot(
        store: &dpp_crypto::keystore::KeyStore,
        as_of: DateTime<Utc>,
        valid_until: DateTime<Utc>,
    ) -> serde_json::Value {
        let rfc3339 = |t: DateTime<Utc>| t.to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
        let mut document = serde_json::json!({
            "id": "0198f000-0000-7000-8000-000000000000",
            "productGroup": "battery",
            "asOf": rfc3339(as_of),
            "validUntil": rfc3339(valid_until),
        });
        let proof =
            dpp_crypto::jws::sign(store, "root", &document, &kid(store)).expect("sign snapshot");
        document["snapshotJwsSignature"] = serde_json::Value::String(proof);
        document
    }

    /// Write a document to a file and run the real command path over it.
    async fn check(
        document: &serde_json::Value,
        key: &str,
        now: DateTime<Utc>,
    ) -> (tempfile::TempDir, SnapshotBound) {
        let dir = tempfile::tempdir().expect("temp dir");
        let path = dir.path().join("public.json");
        std::fs::write(&path, serde_json::to_vec(document).expect("serialise")).expect("write");
        let bound =
            action_snapshot_verify(path.to_str().expect("utf-8 path"), Some(key), None, || now)
                .await
                .expect("the document is readable");
        (dir, bound)
    }

    #[tokio::test]
    async fn a_fresh_snapshot_is_current() {
        let (_dir, store, key) = keystore();
        let as_of = Utc::now();
        let valid_until = as_of + chrono::Duration::days(7);
        let document = signed_snapshot(&store, as_of, valid_until);

        let (_d, bound) = check(&document, &key, as_of + chrono::Duration::days(1)).await;

        assert!(
            matches!(bound, SnapshotBound::Current { .. }),
            "expected Current, got {bound:?}"
        );
        assert_eq!(exit_code(&bound), 0);
    }

    #[tokio::test]
    async fn a_snapshot_read_after_its_bound_is_expired() {
        let (_dir, store, key) = keystore();
        let as_of = Utc::now() - chrono::Duration::days(30);
        let valid_until = as_of + chrono::Duration::days(7);
        let document = signed_snapshot(&store, as_of, valid_until);

        let (_d, bound) = check(&document, &key, Utc::now()).await;

        assert!(
            matches!(bound, SnapshotBound::Expired { .. }),
            "expected Expired, got {bound:?}"
        );
        assert_eq!(exit_code(&bound), 1);
    }

    /// 🚨 The one this command exists to get right. Stripping the proof while
    /// leaving the dates in place yields `Absent`, not `Expired` — an
    /// unverified `validUntil` is not a bound — and `Absent` off the static
    /// tier means the bound was removed. It must not read as a pass.
    #[tokio::test]
    async fn stripping_the_proof_is_unverifiable_not_valid() {
        let (_dir, store, key) = keystore();
        let as_of = Utc::now();
        let valid_until = as_of + chrono::Duration::days(7);
        let mut document = signed_snapshot(&store, as_of, valid_until);
        document
            .as_object_mut()
            .expect("object")
            .remove("snapshotJwsSignature");

        let (_d, bound) = check(&document, &key, as_of).await;

        assert_eq!(bound, SnapshotBound::Absent);
        assert_ne!(exit_code(&bound), 0, "a stripped bound must not exit 0");
        assert_eq!(verdict_json(&bound)["verified"], serde_json::json!(false));
    }

    #[tokio::test]
    async fn editing_a_covered_date_does_not_verify() {
        let (_dir, store, key) = keystore();
        let as_of = Utc::now();
        let mut document = signed_snapshot(&store, as_of, as_of - chrono::Duration::days(1));
        // Push the bound years out while leaving the proof in place. The dates
        // are inside what the proof covers, so this is the edit the outer
        // signature exists to catch.
        document["validUntil"] = serde_json::Value::String(
            (as_of + chrono::Duration::days(3650))
                .to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
        );

        let (_d, bound) = check(&document, &key, as_of).await;

        assert!(
            matches!(bound, SnapshotBound::Unproven(_)),
            "expected Unproven, got {bound:?}"
        );
        assert_eq!(exit_code(&bound), 1);
    }

    #[tokio::test]
    async fn another_operators_key_does_not_verify() {
        let (_dir, store, _key) = keystore();
        let (_other_dir, _other_store, other_key) = keystore();
        let as_of = Utc::now();
        let document = signed_snapshot(&store, as_of, as_of + chrono::Duration::days(7));

        let (_d, bound) = check(&document, &other_key, as_of).await;

        assert!(
            matches!(bound, SnapshotBound::Unproven(_)),
            "expected Unproven, got {bound:?}"
        );
    }

    #[tokio::test]
    async fn an_unreadable_target_is_an_error_not_a_verdict() {
        let (_dir, _store, key) = keystore();
        let err = action_snapshot_verify("no/such/snapshot.json", Some(&key), None, Utc::now)
            .await
            .expect_err("a missing file cannot produce a verdict");
        assert!(
            format!("{err:?}").contains("no/such/snapshot.json"),
            "the error should name the target, got: {err:?}"
        );
    }

    #[tokio::test]
    async fn no_key_source_is_refused_before_anything_is_fetched() {
        let (_dir, store, _key) = keystore();
        let as_of = Utc::now();
        let document = signed_snapshot(&store, as_of, as_of + chrono::Duration::days(7));
        let dir = tempfile::tempdir().expect("temp dir");
        let path = dir.path().join("public.json");
        std::fs::write(&path, serde_json::to_vec(&document).expect("serialise")).expect("write");

        // clap enforces this too, but the action is callable on its own and a
        // key source that silently defaulted would be the wrong kind of helpful.
        let err = action_snapshot_verify(path.to_str().expect("utf-8"), None, None, || as_of)
            .await
            .expect_err("no key source");
        assert!(format!("{err:?}").contains("--key"), "got: {err:?}");
    }

    #[test]
    fn the_json_verdict_names_what_it_does_not_cover() {
        let as_of = Utc::now();
        let json = verdict_json(&SnapshotBound::Current {
            as_of,
            valid_until: as_of + chrono::Duration::days(7),
        });
        assert_eq!(json["outcome"], serde_json::json!("current"));
        assert_eq!(json["verified"], serde_json::json!(true));
        assert!(
            json["covers"]
                .as_str()
                .unwrap_or_default()
                .contains("outer"),
            "the payload must say it is the outer proof only: {json}"
        );
    }

    #[test]
    fn only_a_current_bound_exits_zero() {
        let as_of = Utc::now();
        let valid_until = as_of + chrono::Duration::days(7);

        assert_eq!(exit_code(&SnapshotBound::Current { as_of, valid_until }), 0);
        assert_eq!(exit_code(&SnapshotBound::Expired { as_of, valid_until }), 1);
        assert_eq!(exit_code(&SnapshotBound::Unproven("torn".into())), 1);
    }

    /// The distinction this command exists to preserve: a stripped bound is not
    /// a passing check. Pinned separately from the table above because it is
    /// the one that reads as harmless and is not.
    #[test]
    fn a_stripped_bound_is_not_reported_as_valid() {
        assert_eq!(exit_code(&SnapshotBound::Absent), 1);
    }

    /// 🚨 The trust anchor may not arrive over a transport that cannot
    /// authenticate it. An attacker who supplies the key can sign a forgery and
    /// make this command print `CURRENT`, so no amount of signature checking
    /// downstream recovers from a plaintext fetch.
    #[test]
    fn a_plaintext_did_url_is_refused() {
        let refused = |u: &str| {
            require_authenticated_transport(&url::Url::parse(u).expect("parses")).is_err()
        };

        assert!(refused("http://identity.example/.well-known/did.json"));
        assert!(!refused("https://identity.example/.well-known/did.json"));

        // Loopback is exempt: there is no wire to sit on. This is the local sim
        // and the test server.
        assert!(!refused(
            "http://127.0.0.1:8001/identity/.well-known/did.json"
        ));
        assert!(!refused(
            "http://localhost:8001/identity/.well-known/did.json"
        ));
        assert!(!refused("http://[::1]:8001/.well-known/did.json"));

        // Parsed, not string-matched. Both of these merely *look* like loopback.
        assert!(refused(
            "http://127.0.0.1.evil.example/.well-known/did.json"
        ));
        assert!(refused(
            "http://localhost.evil.example/.well-known/did.json"
        ));
    }

    /// 🚨 A stripped proof is the verdict `Absent`, whichever way the key would
    /// have been found. With `--did-url` the proof's own `kid` picks the key, and
    /// a proof that is not there names none, so resolving first reported the
    /// DID document as the problem (exit 2) and never reached the verdict this
    /// command exists to give (exit 1). The host does not resolve: if it were
    /// asked for a key, the error would be a DNS failure rather than a verdict.
    #[tokio::test]
    async fn a_stripped_proof_is_absent_without_a_key_being_fetched() {
        let (_dir, store, _key) = keystore();
        let as_of = Utc::now();
        let mut document = signed_snapshot(&store, as_of, as_of + chrono::Duration::days(7));
        document
            .as_object_mut()
            .expect("object")
            .remove("snapshotJwsSignature");
        let dir = tempfile::tempdir().expect("temp dir");
        let path = dir.path().join("public.json");
        std::fs::write(&path, serde_json::to_vec(&document).expect("serialise")).expect("write");

        let bound = action_snapshot_verify(
            path.to_str().expect("utf-8"),
            None,
            Some("https://identity.invalid/.well-known/did.json"),
            || as_of,
        )
        .await
        .expect("a stripped proof is a verdict, not a check that did not happen");

        assert_eq!(bound, SnapshotBound::Absent);
        assert_eq!(exit_code(&bound), 1);
    }

    /// A JSON value that is not an object is not a snapshot, so it is `Unproven`,
    /// never `Absent`: `Absent` says a snapshot's proof is missing or was
    /// stripped. Nothing is fetched for it either; the host does not resolve.
    #[tokio::test]
    async fn a_value_that_is_not_an_object_is_unproven_not_absent() {
        for value in [serde_json::json!([]), serde_json::Value::Null] {
            let dir = tempfile::tempdir().expect("temp dir");
            let path = dir.path().join("public.json");
            std::fs::write(&path, serde_json::to_vec(&value).expect("serialise")).expect("write");

            let bound = action_snapshot_verify(
                path.to_str().expect("utf-8"),
                None,
                Some("https://identity.invalid/.well-known/did.json"),
                Utc::now,
            )
            .await
            .expect("a value that is not a snapshot is a verdict");

            assert!(
                matches!(bound, SnapshotBound::Unproven(_)),
                "{value}: expected Unproven, got {bound:?}"
            );
            assert_eq!(exit_code(&bound), 1);
        }
    }

    #[tokio::test]
    async fn a_plaintext_did_url_fails_before_anything_is_fetched() {
        let (_dir, store, _key) = keystore();
        let as_of = Utc::now();
        let document = signed_snapshot(&store, as_of, as_of + chrono::Duration::days(7));
        let dir = tempfile::tempdir().expect("temp dir");
        let path = dir.path().join("public.json");
        std::fs::write(&path, serde_json::to_vec(&document).expect("serialise")).expect("write");

        let err = action_snapshot_verify(
            path.to_str().expect("utf-8"),
            None,
            // A host that does not resolve: if this were reached, the error
            // would be a DNS failure rather than the refusal under test.
            Some("http://identity.invalid/.well-known/did.json"),
            || as_of,
        )
        .await
        .expect_err("a plaintext trust anchor is refused");

        assert!(
            format!("{err:?}").contains("refusing to take a trust anchor"),
            "got: {err:?}"
        );
    }

    #[test]
    fn a_target_is_fetched_only_when_it_is_an_http_url() {
        assert!(is_url("http://localhost:9000/bucket/public.json"));
        assert!(is_url("https://cdn.example/dpp/public.json"));
        assert!(!is_url("./public.json"));
        assert!(!is_url("C:\\snapshots\\public.json"));
        // Not a scheme this command fetches — it is a path, and opening it
        // fails with a readable error rather than being silently requested.
        assert!(!is_url("ftp://example/public.json"));
    }
}
