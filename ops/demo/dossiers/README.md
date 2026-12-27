# Demo evidence dossiers

Test dossiers for the evidence verifier: four passports that verify, four
tampered in different ways, one that somebody else signed, two that are not
dossiers at all, and one that verifies but is no passport, kept to test
canonicalisation. `issuer-did.json` is the DID document of the issuer they name. Built from the
engine's own types with real Ed25519 signing (not hand-crafted JSON) by
`crates/dpp-vault/examples/generate_demo_dossiers.rs`. Every company, operator,
DID and host in them is fictional.

Each of 01 to 09 is a dossier a node could have exported. The passport is a
light-means-of-transport battery passport holding only fields the battery schema
declares, including every data point core's publish gate makes mandatory for
that category. It is published the way the node publishes one: core's own
transition to published, then the retention horizon and carrier URL publish
stamps. Its public view is core's own redaction of it, so the restricted
composition and dismantling content, the authority-only test reports and the
battery's own history are all absent there. Its history uses the node's own
entries (`created`, `published`, `transferred`, `deactivated`) with the
statuses and metadata the node records, and its views and end-of-life record are
read back out of that history the way the node's assembler reads them.

11 is the exception, on purpose: its payload is keys and numbers chosen to catch
a verifier that sorts or formats JSON differently from RFC 8785. No battery
schema declares them, so no node could issue it, and it is never offered as an
example passport.

`expected.json` holds `verify_dossier_json`'s verdict on each file, check by
check. `crates/dpp-vault/tests/demo_dossiers_verify.rs` fails when a file stops
getting that verdict, when the **Expected** or **Fails** column below stops
matching it, or when a dossier's views or end-of-life record stop being what its
own history says. A format change that breaks this corpus therefore breaks the
build, not the demo.

Try each with `odal verify --offline --did-file issuer-did.json <file>`. It needs
no node. It exits 0 when every check passes, 1 when one fails, and 2 for a file
that is not a dossier. A node answers 01 to 04 with "signer not confirmed" (exit 3):
it looks the issuer up, and the fictional `node.acme.example` publishes nothing.

## Index

| # | File | Expected | Fails | Purpose |
|---|------|----------|-------|---------|
| 01 | `01-valid-simple.json` | exit 0, VERIFIED | — | Minimal passport: created + published, no transfer, no EOL. `transfer_chain` correctly reports absent (not a failure). |
| 02 | `02-valid-with-transfer.json` | exit 0, VERIFIED | — | Adds a completed transfer of responsibility: a `transferred` history entry for each leg (initiated, accepted), the outgoing operator's `fromSignature` over the transfer terms, and the node's `nodeAcceptanceAttestation` over the acceptance it ran. |
| 03 | `03-valid-with-eol.json` | exit 0, VERIFIED | — | Adds an end-of-life declaration (no transfer): a `deactivated` history entry whose metadata is the typed EOL record, which is also the dossier's `eolEvent`. |
| 04 | `04-valid-full-lifecycle.json` | exit 0, VERIFIED | — | Transfer + EOL both present. Base fixture the tampered variants below are derived from. |
| 05 | `05-tampered-signature.json` | exit 1, TAMPER | `public_view_signature` | One character flipped in `publicView.jws`. Every other check, including `content_integrity`, stays green: the manifest hashes the public view's payload, not its JWS. |
| 06 | `06-tampered-audit-entry.json` | exit 1, TAMPER | `content_integrity`, `audit_chain` | `auditEntries[0].action` changed post-signing. Both `audit_chain` (hash-chain break) and `content_integrity` (manifest hash mismatch) fire together: a realistic cascade, not an isolated failure. |
| 07 | `07-tampered-transfer-signature.json` | exit 1, TAMPER | `content_integrity`, `transfer_chain` | One character flipped in the transfer's `nodeAcceptanceAttestation`. It no longer verifies against the node's key, so `transfer_chain` fails, and `content_integrity` with it, the same cascade as 06. |
| 08 | `08-hidden-field-injection.json` | exit 1, TAMPER | `input_fidelity` | The subtle one: an unrecognised field (`certificationStatus`) injected inside `transferChain.transfers[0]`, a *tolerant* nested type (not `deny_unknown_fields`). It parses fine and is silently dropped, so every signature/hash check stays green. **Only `input_fidelity` catches it.** |
| 09 | `09-unknown-top-level-field.json` | exit 2, hard parse error | — | An unrecognised field (`verifiedBy`) at the dossier's own top level. `DossierV1` itself *is* `deny_unknown_fields`, so this never produces a report: it is rejected before verification starts. Contrast with 08: same idea, different location, different severity. |
| 10 | `10-not-json.txt` | exit 2, hard parse error | — | Not JSON at all. |
| 11 | `11-canonicalisation-vectors.json` | exit 0, VERIFIED | — | Not a passport: its payload is keys and numbers that catch a verifier which canonicalises wrongly (key order by UTF-16 code unit, with `"😀"` beside fullwidth `"Ａ"` telling it from code point order; ECMAScript number formatting). Verifies only if the verifier gets every one right. |
| 12 | `12-signed-by-somebody-else.json` | exit 1, TAMPER | `issuer_key` | 01 with twice the capacity, signed again throughout with another key under the issuer's name. Nothing inside the file gives it away, so every other check passes. **Only the issuer's own DID document does.** |

## Demo flow

Set this once, from the repository root:

```bash
check="odal verify --offline --did-file ops/demo/dossiers/issuer-did.json"
```

### Scenario A: happy path

```bash
$check ops/demo/dossiers/01-valid-simple.json
$check ops/demo/dossiers/04-valid-full-lifecycle.json
```
Both VERIFIED, exit 0. Second one exercises every present-and-checkable layer (manifest, both
signed views, audit chain, transfer chain, input fidelity).

### Scenario B: obvious tamper

```bash
$check ops/demo/dossiers/05-tampered-signature.json
```
`public_view_signature` FAILs, exit 1, everything else stays green: a single flipped byte is
caught and located.

### Scenario C: cascading tamper

```bash
$check ops/demo/dossiers/06-tampered-audit-entry.json
$check ops/demo/dossiers/07-tampered-transfer-signature.json
```
Two checks fail together in each: the content-hash binding and the specific integrity check
both catch the same tamper from different angles. In 07 the broken signature is the node's
acceptance attestation, and the report says so: it names the acceptance, not the outgoing
operator's signature, which still verifies.

### Scenario D: why `input_fidelity` exists

```bash
$check ops/demo/dossiers/08-hidden-field-injection.json
```
Every signature and hash check passes. Only `input_fidelity`, which compares canonical input bytes
with canonical re-serialised bytes, catches the silently-dropped injected field. This is
the check that exists specifically because top-level strictness alone can't see into nested
tolerant types.

### Scenario E: signed again by somebody else

```bash
odal verify --offline ops/demo/dossiers/01-valid-simple.json
odal verify --offline ops/demo/dossiers/12-signed-by-somebody-else.json
$check ops/demo/dossiers/12-signed-by-somebody-else.json
```
Without the issuer's document the genuine and the forged dossier get the same answer,
exit 3: nothing changed since it was signed, and nobody confirms who signed it. With
the document the forged one fails `issuer_key`, exit 1.

### Scenario F: malformed input

```bash
$check ops/demo/dossiers/09-unknown-top-level-field.json
$check ops/demo/dossiers/10-not-json.txt
```
Both exit 2: rejected before a verification report is produced.

## Regenerating

From the repository root:

```bash
cargo run -p dpp-vault --example generate_demo_dossiers -- ops/demo/dossiers
```

Rewrites every file here, `expected.json` included. The output is deterministic (fixed
keys, ids and timestamps), so an unchanged build reproduces it byte for byte. The manifests
record the node and `dpp-core` versions they were generated with, as a real dossier does, so
a version bump changes them; it does not make them fail to verify.

Never hand-edit a file: a tampered fixture edited by hand is how you get one that no longer
demonstrates what its row claims. If a regeneration changes a verdict, update the table in
the same commit.
