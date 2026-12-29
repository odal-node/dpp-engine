# Evidence dossier, format v1

An evidence dossier is a single signed JSON document holding a passport's proof
chain: the signed payloads, the DID documents that verify them, the hash-chained
audit trail, the transfer chain and the seal. One thing it cannot hold is proof of
who signed it (see [Trust model](#trust-model)).

```bash
odal passport evidence <passport-id> -o dossier.json    # generate and store
odal verify <dossier-id>                                 # verify a stored dossier
odal verify dossier.json                                 # verify a file through the node
odal verify dossier.json --offline --did-file issuer.json  # without a node
```

| Operation | Route |
|---|---|
| Generate and store | `POST /vault/api/v1/dpp/{id}/evidence` (write scope) |
| List for a passport | `GET /vault/api/v1/dpp/{id}/evidence` |
| Fetch one | `GET /vault/api/v1/evidence/{id}` |
| Verify a stored dossier | `POST /vault/api/v1/evidence/{id}/verify` |
| Verify an uploaded dossier | `POST /vault/api/v1/evidence/verify` |

`formatVersion` is `"1"`, or `"2"` for a dossier that carries `earlierTransferChains`: a
verifier that knows only `"1"` refuses that member. The machine-readable schema of both is
[`evidence-dossier-v1.schema.json`](evidence-dossier-v1.schema.json); the reference
verifier is `crates/dpp-vault/src/domain/verify/engine.rs`; the wire types are in
`crates/dpp-types/src/evidence.rs`.

## Members

| Field | Type | Contents |
|---|---|---|
| `manifest` | `DossierManifest` | Signed metadata that binds every other member (below) |
| `manifestJws` | string | Compact JWS over the JCS-canonical bytes of `manifest`, under the node's signing key: `EdDSA`, or `ES256`, `ES384` or `ES512` |
| `fullView` | `SignedLayer` | The full passport payload exactly as signed, and its JWS |
| `publicView` | `SignedLayer` | The public (redacted) payload exactly as signed, and its JWS |
| `didDocuments` | map of DID to DID document | The issuer's, which every signature here is checked against, and those of transfer counterparties that could be fetched, which no check needs |
| `auditEntries` | `PassportAuditEntry[]` | The full hash-chained audit trail, oldest first |
| `transferChain` | `TransferChain`, optional | Present when responsibility for the passport has ever been transferred |
| `earlierTransferChains` | `TransferChain[]`, optional | The chains of the passports this one replaced, oldest first, each naming its own passport. Present when this passport corrects one that was handed over |
| `eolEvent` | object, optional | Present when end of life was declared |
| `checkpoint` | object | Always `null` in v1: signed checkpoints are not built yet |
| `calcReceipts` | array | Always `[]` in v1: calculations are not yet recorded in the dossier |
| `componentGraph` | object, optional | The component-tree (bill of materials) verification report. Present when the passport has `componentRefs` |
| `qualifiedSeal` | object, optional | The eIDAS seal over the full-view signature, with `signedOverJws` and `payloadHash` so it can be checked from this document alone. Present only when the passport carries a seal. The seal is stripped from every audience view, so the dossier is the place it travels with its preimage |

### `DossierManifest`

| Field | Contents |
|---|---|
| `formatVersion` | `"1"`, or `"2"` with `earlierTransferChains` |
| `passportId` | The passport |
| `issuerDid` | The operator's `did:web` DID, which signed `manifest`, `fullView`, `publicView` and both signatures of every transfer record |
| `createdAt` | When the dossier was assembled |
| `nodeVersion` | The engine version that produced it |
| `rulesetVersion` | The ruleset version, when a compliance determination ran |
| `contentHashes` | Member name to hex SHA-256 of that member's JCS-canonical bytes |

### `SignedLayer`

`{ payload, jws }`: the exact JSON value that was signed, and the JWS over it.

The verifier does not reconstruct the signed payload from the passport record. A
passport's `status` changes after publish (suspend, retire, end of life) without
re-signing, so a payload rebuilt from the current record would no longer match the
signature, and a legitimate passport would be reported as tampered. Embedding the
signed payload means the verifier only checks that the signature covers this payload.

## The checks

`odal verify` and the verify routes run these checks and print one line per check.

| Check | Passes when |
|---|---|
| `manifest_signature` | `manifestJws` verifies against the issuer's DID document |
| `content_integrity` | Every member's SHA-256 matches `manifest.contentHashes` |
| `full_view_signature` | `fullView.jws` covers `fullView.payload` |
| `public_view_signature` | `publicView.jws` covers `publicView.payload` |
| `audit_chain` | The audit hash chain is unbroken |
| `transfer_chain` | Both signatures of every transfer record verify, in the passport's own chain and in those of the passports it replaced. Both are the issuer's: a node holds no other party's key, so the chain shows what the operator recorded, not that the other party agreed. Not applicable without a chain |
| `checkpoint` | Not applicable in v1 |
| `calc_receipts` | Not applicable in v1 |
| `component_graph` | The embedded tree report shows no integrity violation and no invalid component signature; a failure names the path, and for a signature the DID. A component that was unreachable or not published when the dossier was built is reported as incomplete, not failed. `unconfirmed` when the walk stopped at its depth or size limit (there may be more components than the report lists), or when a component's signature could not be confirmed. The signatures were checked when the dossier was built and are not checked again; a report that states none is graded without them |
| `qualified_seal` | The seal covers the JWS it is served with, recomputed from `signedOverJws` rather than read from the dossier's own `payloadHash`. Not applicable without a seal. `unconfirmed` when the seal's certificate is revoked or outside its validity period and nothing shows that the seal was made while it was good |
| `issuer_key` | The keys that signed the manifest and both views are keys the issuer publishes, by a DID document that does not come from the dossier. `unconfirmed` when there is no such document, and when a node cannot read its own: it then asks nobody else, because a copy of the published one may be older than a revocation |
| `input_fidelity` | The canonical bytes of the input equal the canonical bytes of the parsed dossier (below) |

Exit codes: `0` every check passed or was not applicable, `1` a check failed, `2` the
input could not be read or parsed, `3` no check failed and at least one is unconfirmed:
`issuer_key`, `qualified_seal` or `component_graph`.
An issuer that does not answer is `3` or `1`, never `2`: every other check still runs. A
report from a node of an earlier release has no `issuer_key`, and `odal` counts that as
unconfirmed.

The uploaded-dossier verify route answers `422` when its document cannot be parsed, and
asks nobody about it. Any API key may use the route, a read-only one too. The issuer's
document is then fetched from the address its DID names, over the guarded path every
outbound request takes, and is never part of the answer.

Other malformed data in a stored dossier is an internal error on fetch or stored
verification. During stored verification, a refused transfer chain takes precedence
over another malformed field and returns `409`.

### Why the manifest hashes every member

Each member can be verified on its own, but that alone would allow mixing genuinely
signed members from two generations of the same passport: for example, a current
`fullView` with an older `auditEntries` that omits a later suspension. Each signature
would still verify. `contentHashes` is inside the signed manifest, so replacing any
member, even with another genuinely signed one, changes its hash and fails
`content_integrity`.

### Why `input_fidelity` exists

The dossier's own types (`DossierV1`, `DossierManifest`, `SignedLayer`,
`PassportAuditEntry`) reject unknown fields. Some members are not strict:
`didDocuments`, `checkpoint` and `calcReceipts` are untyped JSON, and
the transfer chains use `dpp-core` domain types that tolerate unknown fields elsewhere.
An unknown field nested there would be dropped silently while parsing, and because
content hashes are computed from the parsed structure, no hash would change.
`input_fidelity` compares the canonical bytes of the raw input with the re-serialised
parse, so content lost anywhere in the tree fails the check.

This is why every optional field is omitted when absent rather than written as
`null`: the round trip must reproduce the input byte for byte.

## Trust model

A passing report shows that:

- no member changed since the dossier was generated;
- every signature covers exactly the payload it is paired with;
- the audit trail's hash chain is unbroken, and every transfer signature is valid;
- the members belong together;
- the issuer publishes the keys that signed it.

The last point needs something from outside the file. A dossier brings the keys its
signatures are checked with, so anybody can change one, put a key of their own in the
issuer's place and sign everything again. Every other check then passes.

| Who verifies | Where the issuer's DID document comes from |
|---|---|
| The node, for a dossier in its own name | Its own key store |
| The node, for any other issuer | The address the issuer's DID names |
| `odal verify --offline --did-file <file>` | A file. Get it from the issuer, not together with the dossier |
| `odal verify --offline --did-url <url>` | The address given |
| `odal verify --offline` | Nowhere: the answer is `INTACT, SIGNER NOT CONFIRMED` |

A key that was replaced in a routine rotation stays in the DID document, so older
dossiers still verify. A key revoked as compromised leaves it, and a dossier signed
with it fails `issuer_key`. The report's `trustAnchorNote` names the document used.
A node that verifies its own dossiers is not an independent party.

**Limit:** a dossier cannot show that the issuing operator did not rewrite its own
audit history before generating it. An operator that rebuilds its hash chain from
the first entry produces a dossier that is internally consistent. Detecting that
needs an independent record of the chain head at an earlier time, which is what the
`checkpoint` member is reserved for. Until checkpoints exist, a dossier whose
`issuer_key` passes is tamper-evident against everyone except its issuer.

## Versioning

A breaking change increments `formatVersion`. A verifier that meets an unknown
`formatVersion`, or any field it does not understand, refuses the dossier as
malformed (exit code 2) instead of attempting a partial check.
