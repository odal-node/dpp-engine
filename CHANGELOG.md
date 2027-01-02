# Changelog

All notable changes to dpp-engine are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html)
under the pre-1.0 conventions in [VERSIONING.md](docs/governance/VERSIONING.md): a
**minor** bump may contain breaking changes, each listed below under a
**Breaking** heading with a migration note.

## [Unreleased]

### Breaking

- **`odal bootstrap` no longer prints the API key it saves (#940).** It printed the key
  under "shown once" although it had just written it to `~/.config/odal/credentials.toml`,
  so the key also stayed in the terminal's history and in the log of a script. The guided
  set-up did the same.

  **Migration:** a script that read the key from the output reads it from that file, or
  makes a key of its own with `odal key create <name>`, which still prints it.
- **The resolver logs as the node does: JSON, unless `LOG_FORMAT=pretty` (#666).** It
  logged plain text whatever `LOG_FORMAT` said.

  **Migration:** a log pipeline that parsed the resolver's text lines reads JSON
  instead.
- **The resolver's plain JSON answer is the signed payload itself, and the signature can
  be asked for (#853).** `GET /dpp/{dppId}` with `Accept: application/json`, `*/*` or no
  header answers `application/json`, with the bytes the operator signed. It answered
  JSON-LD, whose `@context` and `publicJwsSignature` no signature covers.
  `application/ld+json` answers that document as before, and `application/jose`, which is
  new, answers the compact JWS whose payload is the plain JSON answer. Between these three
  the header's weights decide. At equal weight a type given by name goes before a
  wildcard, and then the one written first. The resolver also no longer takes fields out
  of a signed view: one that holds a field it does not know to be public is refused in
  all three with `502`, where the document served before did not match its own signature.
  **Migration:** a client that reads `publicJwsSignature` or `@context` out of a plain
  JSON answer has to ask for `application/ld+json`, which every release answers alike. An
  earlier node reads a component passport's signature that way, so it reports a component
  behind a resolver of this release as not published until it is upgraded itself. Upgrade
  a resolver no later than its node, as the Compose file does: a node with newer schemas
  can publish a field that an older resolver does not know.
- **A webhook can only ask for events the node sends (#955).** `POST /vault/api/v1/webhooks` took
  any name, so a misspelt one, or a pattern such as `dpp.passport.*`, made a webhook that
  looked active, passed its test and was never sent an event. Such a name is now refused
  with `422` and the list of those there are. Webhooks that exist are left as they are.

  **Migration:** look through `odal webhook list` for a name that is not in
  [WEBHOOKS.md](docs/guides/WEBHOOKS.md#events), and add that webhook again with the right
  one.
- **Removing a webhook also stops what is queued for it (#955).** Deliveries already queued were
  still sent. They are now marked `cancelled`, and a test delivery to a removed webhook is
  refused with `409`. In `webhook_delivery_total` the outcome `blocked` is gone: an address
  that is refused counts as `retried`, and `cancelled` is new.

  **Migration:** none, unless a dashboard reads the outcome `blocked`.
- **`ALLOW_DEV_CREDENTIALS=true` is refused outside development (#914).** A node under
  `NODE_PROFILE=production` or `sandbox` does not start with it set. It started before, on
  well-known sample credentials.

  **Migration:** remove the variable and set credentials you generate.
- **Every program starts its log in one way, and a misspelt `LOG_LEVEL` stops the start
  (#506).** The standalone vault, identity and integrator services logged plain text
  whatever `LOG_FORMAT` said. A value such as `inof` was read as the name of a crate and
  switched every line off, a blank one did the same, and one that could not be read
  became `info` without saying so. Every program and `dpp-node migrate` now write JSON
  unless `LOG_FORMAT=pretty`, a blank `LOG_LEVEL` means `info`, and a value that cannot
  be read is refused and named. The reason a program does not start, or ends on an error,
  is an `ERROR` line of the log on standard output, where it was `Error: ...` on
  standard error.

  **Migration:** read the logs of the three standalone services as JSON, and the reason
  for a failed start from standard output. Give a crate named alone in `LOG_LEVEL` a
  level: `dpp_vault` becomes `dpp_vault=trace`.
- **A node does not start without the key its passports were signed with (#946).** With its
  key store missing, another node's, or a copy from before a key rotation, it started with
  a new key and one line of warning: every passport published before stopped verifying, and
  every one published after would have done so once the right store was back. It now
  compares the key store with the last passport it published before it makes anything, logs
  `SIGNING_KEY_MISSING` and names the key.

  **Migration:** none for a node that has its key store. Where the key is lost for good, set
  `LOST_SIGNING_KEY` to the name in the log.

### Added

- **Every secret can come from a file, so that a separate secret store supplies it
  (#665).** The key-store passphrase, the admin password, the database, NATS and Redis
  addresses, the proxy secret and the registry and S3 secrets were read from the
  environment only, where `docker inspect` shows them and a copy of `.env` holds them. Each
  can now be given as `NAME_FILE`, the path of a file: `KEY_STORE_PASSPHRASE_FILE` for
  `KEY_STORE_PASSPHRASE`. In the Compose file, `SECRETS_DIR` names the folder that a secret
  store fills, and the node sees it as `/run/secrets`, read-only. A program does not start
  when both forms are set or the file is missing or empty, and names the setting. `odal up`
  checks the files first on a `prod` profile, and `odal` never writes a secret. Values in
  `.env` work as before.
- **One request id on every log line (#666).** A caller's W3C `traceparent` is accepted:
  when it is valid, its trace id is the request's id. Every log line of a request in the
  node and the resolver carries the id, and so do the webhook deliveries the request
  causes, in `X-Odal-Request-Id`. Migration `0059` adds the column. A caller's own
  `x-request-id` is now kept only when it is 1 to 128 ASCII characters with no space or
  control character, and a new one is minted otherwise. The route a log line names is the mounted one, without
  the path and query the caller wrote, and a Bearer token that is not one of the node's
  keys no longer has its first characters logged.
- **A document can be attached to a `derivedFrom` edge, and the lint says which edges
  nothing backs (#721).** Nothing checked whether the operation an edge names had
  happened. `POST /vault/api/v1/dpp/{dppId}/derivation-evidence` attaches a document to
  one edge, named by its predecessor and operation, and `GET` lists them. An edge now gets
  no finding when its predecessor on this node records a transfer of responsibility or a
  waste handover that backs it, a `notice` when only a document the operator supplied
  backs it, a `notice` when this node does not hold the predecessor and has no document,
  and a `warning` otherwise. The findings never stop publish. A document can be attached
  after publish without changing a signature, and no view of the passport carries it.
  Migration `0060` adds the table and the audit action.
- **A delivery document can state its figure (#646, #786).** `units` and `grams` can be
  stated when a document is attached. The first figure stays with the document, for every
  record that cites the same file, and a different one later is refused with `409`. A
  document attached without its figure can be sent again with it. A refusal stores
  nothing. The answers that create and list discard records carry core's lint findings,
  which are neither stored nor a reason to refuse a record. In the CLI,
  `unsold-goods attach` takes `--units` and `--grams`, and `unsold-goods list` shows the
  number of findings.
- **A year's unsold-goods disclosure can be drafted from its discard records (#646, #787).**
  `odal unsold-goods disclosure draft` takes the dates of the financial year and a file with
  the report's header, line descriptions and measures. The node builds the report from the
  records it holds and stores nothing. The answer also has core's findings and schema errors,
  the records left out and why, the records whose derogation lacks a document, and a
  comparison with the delivery documents.
- **A year's disclosure can be published, and corrected by a new version (#646, #788).** A
  report is signed when it is published and stored as its JWS. A link to the operator's
  sustainability report can be published in its place. A published version never changes: a
  correction names the version it replaces. The list for the operator has every version, and
  marks a year's latest one when a discard record was added after it.
- **Each published year is served publicly as a page, an embeddable table and signed JSON
  (#646, #795).** The table has the cells of core's Annex I table. The JSON is the signed
  payload byte for byte, and its signature is served detached beside it. A year published in
  a sustainability report is a link to that report.
- **The discard records of a period export as one archive with their documents (#597, #796).**
  `odal unsold-goods export` saves a ZIP with a manifest of the records, their passports,
  documents and figures, and one file for each document, under its SHA-256. Admin only.
- **Evidence documents past their keep-until date, or cited by nothing for seven days, can be
  erased (#597, #797).** An admin lists what may be erased and then names the documents to
  erase. Only the bytes go: the hash, the citations, the figure and a record of the erasure stay, and the export
  names the day a document was erased.
- **Both binaries say which build they are (#667).** Each metrics listener serves
  `build_info{version,git_sha}`, always `1`, so the versions of a fleet can be read where
  its other metrics are. The published images carry the commit. A build from source says
  `unknown` unless `GIT_SHA` is set while it compiles, which `just up` and the image
  recipes do. `docs/ops/METRICS-PLAN.md` now lists `registry_outbox_abandoned` and
  `registry_outbox_recovered_total`, which were already served, and a test keeps its
  names the same as the code's.

- **A web page on any domain can read the node's DID document (#908).** The DID document
  answered without `Access-Control-Allow-Origin`, so a browser did not let a page on another
  domain read it, and a page could not check that a file was signed by the key the issuer
  publishes. It now answers `*` at `/.well-known/did.json`, at `/identity/.well-known/did.json`
  and from the standalone identity service. The document is public and holds public keys only.
  `CORS_ALLOWED_ORIGINS` still governs every other route.

- **The component tree check verifies each component's signature (#680).**
  `GET /vault/api/v1/dpp/{dppId}/verify-tree`, and the same report in an evidence dossier,
  compared each component with the hash its parent pinned and never checked who signed it.
  Each component whose pin matches now has a `signature`, `valid`, `invalid` or
  `unconfirmed`, and `signedBy`, the `did:web` its proof names, whose DID document is read
  to check it. The report has the worst answer as `signatures`. An invalid signature makes
  `verified` false and fails `component_graph`; one that could not be confirmed leaves
  `verified` as it was and makes `component_graph` `unconfirmed`. A `valid` signature says
  who signed, not that the signer is the maker or is trusted. `odal passport tree` prints
  the answers.

### Removed

- **`odal.unsold_goods_report` is dropped where it is empty (#646, #788).** No release from
  0.17.0 on reads or writes this table of quarter-based lines. A node that holds lines in
  it keeps the table and the lines.

### Fixed

- **One webhook receiver no longer holds up the others (#955).** Deliveries went out one after the
  other, so each one to a receiver that did not answer kept all others waiting for 10
  seconds. Every receiver now has its own queue, and one that does not answer, or says
  `429` or `503`, is tried once per look instead of once per delivery.
- **A webhook delivery is tried for three days (#955).** It was given up after 8 attempts,
  some seven minutes, and after the first one when the receiver's name did not resolve.
  A receiver can now be away over a weekend and miss nothing. A delivery is not given up
  for its age alone: a node that was off for a week still tries what it has queued.
- **A webhook receiver has 10 seconds to answer, as documented (#955).** One with a host name had
  5. The errors written down for a failed delivery no longer repeat the receiver's address.
- **The node logs in to NATS with the user and password in `NATS_URL` (#665).** They were
  not passed on, so a server that asks for them refused the node. A user without a password
  is sent as a token. The node now connects to the address without them, and no log line
  holds them. It warns at the start when the address has a login and is not `tls://`.
- **One passport has one cache entry in the resolver, however its id is typed (#940).** An
  id in upper case, without hyphens or in braces was accepted, then cached, and asked of
  the node, as it was typed. The resolver now uses the id's usual form from there on.
- **A seal that was time-stamped late is no longer reported as failed (#882).** When a
  seal's signature time stamp showed its certificate already expired or revoked, the
  node answered `totalFailed`. A time stamp only shows that the seal existed before that
  time, so a seal made while the certificate was good got the same answer. It now answers
  `indeterminate` with `outOfBoundsNoPoe` or `revokedNoPoe`; `revoked` and `expired` are
  no longer answered, and `notYetValid` still fails. A certificate revoked after a
  believed time stamp is no longer answered `revokedNoPoe`, because the stamp is the proof.
- **The seal audit counts seals with a revoked or expired certificate on their own (#882).**
  `audit` on `GET /vault/api/v1/seal` has a new count, `certificateUnconfirmed`, for seals
  whose certificate is revoked or outside its validity period with nothing showing that the
  seal was made while it was good. They were counted as `sound`, or as `certificateFailed`
  when a time stamp was dated after that. The gauge is `seal_certificate_unconfirmed`, and
  `odal seal status` shows the number.
- **A dossier no longer passes a seal whose certificate is revoked or has expired (#882).**
  Without a believed time stamp inside the certificate's life, nothing shows that such a
  seal was made while the certificate was good, and the dossier read as verified all the
  same. `qualified_seal` is now `unconfirmed`, and `odal verify` exits `3`. A seal stamped
  while its certificate was good passes as before, also after the certificate has expired.
- **A dossier whose component walk stopped at a limit no longer reads as verified.**
  `component_graph` was "not applicable" when the walk reached its depth or size limit,
  although part of the tree was never looked at. It is now `unconfirmed`, saying there may
  be more components than the report lists, and `odal verify` exits `3`. A tampered
  component still fails, and one that was unreachable or not published is still reported
  as incomplete.
- **A second-life battery imports from CSV without a placing date (#633).** A row whose
  `batteryStatus` is `re-used`, `repurposed` or `remanufactured` was refused without
  `placedOnMarketDate`, although publish accepts such a battery. The importer now reads the
  status through dpp-core, as publish does, and the battery templates mark the column
  `[REQUIRED unless second-life]`.
- **The label of an amended product reports a recall of its replacement (#909).** When a passport
  was amended and the record that replaced it was then suspended, `GET /dpp/{dppId}` for
  the first passport answered `200` with that first passport, whose signed status still
  reads `active`. It now answers `410`, as a GS1 label of the same product always has. A
  replacement that reached the end of its life is served in place of the passport it
  replaced, also as a GS1 label does.
- **A passport suspended while its public copy is being uploaded has that copy removed (#909).**
  Only with the static continuity tier configured. The finished upload marked the queued
  work for that passport as done, the suspension included, so the copy stayed in object
  storage after the withdrawal, signed as valid for up to seven days, and the hourly
  repair did not find it. A change that comes during an upload now stays queued and the
  next pass acts on it. An operator who suspended a passport on an earlier release can
  make sure of it by checking that `{dppId}/public.json` is gone from the bucket.
- **A facility or an operator identifier sent before the operator is set up is a `409`
  (#854).** Both refer to the operator, which a new node does not have until the first
  `PATCH /vault/api/v1/operator`. The answer now names that step. It was a `500`, which
  reads as a broken node.
- **Publishing a suspended passport again no longer signs its previous signatures (#910).** The
  full-view signature was taken over a passport that still carried the last one, and a
  signature holds a copy of what it signs. Each suspend and publish made it a third
  larger, on the passport, in its archive and in its audit entry: 17 of them turned 900
  bytes into 1.3 MB. The signed content now has the same members every time, without the
  proofs being replaced, the seal among them. The public signature never contained them.
  A passport that has grown is small again after its next publish; what is archived stays
  as it was signed.
- **An import that a stop or a crash cut off is marked failed when the node starts
  (#852, #936).** It stayed `queued` or `processing` until the clean-up deleted it, and no
  `dpp.import.failed` was sent. A node now ends such jobs before it serves. An apply job
  is `failed`, with a reason that says to upload the file again with a new
  `Idempotency-Key`, and its subscribers are told. Some of its rows may have been
  imported. A dry run that had its report is `completed`. A job cut off before its upload
  was validated is `failed` and sends no event. The stored report now names the product
  group, and one rejected cell with a NUL in it no longer loses the whole report.
- **An Excel upload cannot ask for more memory than the import allows (#910).** Two cells far
  apart make a sheet of everything between them. The import refuses that past five
  million cells, but judged it by its own scan of the file, which missed a sheet stored
  outside `xl/worksheets/`, a lower-case cell reference, a cell placed only by its row,
  and a second reference on one cell. A file of 1.3 KB took 1.5 GB. The limit is now on
  the cells as they are read. A sheet that is not the first one, or a far cell that has a
  format and no value, no longer counts towards it.
- **A `409` is no longer held against its `Idempotency-Key` (#854).** The node keeps the
  first answer to a keyed request for 24 hours, and kept this one too: a caller who did
  what the refusal asked and sent the request again was refused again. After a `409`, as
  after a `429` or a `5xx`, the same key now runs the request again.
- **A supplier cannot make the component report arbitrarily large (#911).** Every entry of
  `GET /vault/api/v1/dpp/{dppId}/verify-tree`, and of the same report in an evidence
  dossier, repeats the addresses above it, and a supplier decides how long those are: 310
  KB from a supplier became a report of 98 MB. The walk now ends when the paths in the
  report reach 4 MB as JSON, or when the references still to be walked do. Its last entry
  then says `nodeCapExceeded` and the tree is not verified. A tree within the existing
  limits (256 nodes, six levels) with addresses of up to 2 KB is walked as before, up to
  1,900 references in all.
- **Three refusals that were not problem documents are (#855).** A path the node does not
  serve answered `404` with an empty body, a method that `/health`,
  `/.well-known/did.json` or a public read does not serve answered `405` the same way, and
  the resolver's rate limit answered `429` in plain text. All three are
  `application/problem+json` now. The `429` keeps its `Retry-After`, and the API
  description lists it on the resolver's routes.
- **No outbound request goes to a reserved address range (#912).** The guard on webhooks, on
  passports linked from another operator and on `did:web` documents refused the usual
  private ranges and missed others: `240.0.0.0/4`, the rest of `0.0.0.0/8`, `192.0.0.0/24`,
  `192.88.99.0/24`, IPv6 addresses that carry a private IPv4 address (NAT64, 6to4), and
  IPv6 space that is not allocated to public hosts. It now follows the IANA registries of
  special-purpose addresses. A webhook to such an address is refused when it is created,
  and one stored earlier is no longer delivered, unless `WEBHOOK_ALLOW_PRIVATE_TARGETS`
  is set.
- **The public passport page has no HTML error (#856).** The box around the QR code had a
  label and no role to go with it, on every page, and so did each fibre on a textile page.
  A screen reader may pass over such a label. The box has a role now, and the bar of
  fibres is read out as one picture with the whole composition in its label.
- **The public passport page no longer has a link that opens itself (#856).** The footer's
  "JSON-LD" led to the passport's own address, where a browser is given HTML again. A
  client that wants the JSON asks for it in its `Accept` header, as before.
- **Messages and the API description name a route as the node serves it (#866).** A publish
  refused for an incomplete operator said to use `PATCH /api/v1/operator`, which
  answers `404`: on a node it is `PATCH /vault/api/v1/operator`. The refusal and the lint
  finding for a missing responsible operator, the answers of `registry/abandon` and the
  `404` for an unknown product group had the same mistake, and so did descriptions
  throughout the API description. A test now fails for a route that nothing serves.
- **A `did:web` is turned into an address as dpp-core does it (#680).** The node had two
  copies of that rule, and both accepted identifiers that the did:web method does not
  allow: an IP address, a host with an underscore or a trailing dot, a port of `0`, an
  escape other than the port's `%3A`. Such a DID has no address now, so its document is not
  read. That applies to the issuers of credentials, dossiers and components and to the
  other party of a transfer.
- **`odal passport tree` names a broken component by its path (#680).** It showed every one
  as `(root)`, because it read the path as text and the node sends a list.
- **The node counts each HTTP request once (#923).** A request to a route under `/vault`,
  `/identity` or `/integrator` was recorded twice in `http_requests_total` and in
  `http_request_duration_seconds`, while `/health` and a path the node does not serve were
  recorded once. After upgrading, expect the counts and request rates of the mounted
  routes to halve, and a ratio taken over all routes, such as the share of `5xx` answers,
  to shift. The standalone services counted once already.
- **The API description says what `qualifiedAtSealing` does not check (#881).** It called
  the answer the whole of Art. 32(1)(a) and (b). The node establishes that a listed and
  granted service issued the seal's certificate. It does not read the certificate's own
  statement that it is a qualified certificate for electronic seals, nor what the list says
  the service may issue certificates for, so a website or signature certificate from such a
  service gets the same answer. The answer itself has not changed.

## [0.18.0] - 2026-12-27

### Breaking

- **A JSON body nested deeper than 64 levels is refused with `400` (#901).** Up to 127 were
  taken, and any number in a member the node does not know. What a body holds is stored
  inside more JSON, so the evidence dossier of a passport whose `materialRecovery` was
  nested about 124 levels was one that a JSON reader refuses.
  **Migration:** none for a body as the API describes it: none comes near 64 levels.
- **A dossier is verified only when the issuer's key was confirmed outside it
  (GHSA-qfp4-f2wc-r3g9, #903).** A dossier brings the key its signatures are checked with. A
  changed dossier, signed again with somebody else's key under the issuer's name, passed
  every check. A new check, `issuer_key`, compares the keys with the issuer's own DID
  document: the node's own for its own dossiers, the published one for any other issuer.
  When that document cannot be read the check is `unconfirmed`, a new status in the
  report, and `odal verify` exits 3. `odal verify --offline` takes the document from
  `--did-file` or `--did-url`. A dossier signed with a key revoked since then now fails.
  **Migration:** give `odal verify --offline` the issuer's DID document, fetched from the
  issuer. A script that reads the exit code has to expect 3, and a client of the verify
  routes the status `unconfirmed`. Update `odal` together with the node: an earlier `odal`
  cannot read that status and exits 2, and this one exits 3 for a node of an earlier
  release, which does not check who signed.
- **A path in `DID_WEB_BASE_URL` stops the node at start-up (#892).** The node's DID is made
  of the host and the port, and a path was ignored without a word. Two nodes under two
  paths of one host had the same DID and one DID document between them, so the signatures
  of one of them could not be verified. The address is now held to the rules of
  `RESOLVER_BASE_URL` as well: an `http` or `https` URL, without credentials, a query or a
  fragment. Its host has to be spelled as in a DID, with `xn--` for letters outside ASCII;
  `HTTPS://` in capitals made the DID `did:web:HTTPS%3A` and is read as `https://` now. The
  standalone identity service does the same.
  **Migration:** remove the path; the DID stays what it was. A second node under the same
  host needs a host name or a public port of its own. What that node signed before still
  names the shared DID and cannot be verified. If the node asks for another spelling of the
  host, the DID changes with it, as it does for `HTTPS://`: what was signed before names the
  old one, so put that right before the first publish.

- **The evidence dossier of a corrected passport can have format version 2 (#872).** When
  a passport it replaced had been handed over, the dossier carries those handovers in a
  new member, `earlierTransferChains`, and its `formatVersion` is `"2"`. Every other
  dossier stays at `"1"` and is unchanged.
  **Migration:** none for a dossier with version `"1"`. A verifier built before this
  release refuses version `"2"`, so whoever checks your dossiers with an `odal` or a node
  of their own needs this release before you send them one.

- **The node starts only on the schema it was built with, and Compose migrates before it
  (#845).** `dpp-node migrate` applies the migrations with `DATABASE_MIGRATE_URL` and
  exits. The Compose file runs it as a one-shot `migrate` service that the node waits
  for, and no longer gives the node the PostgreSQL superuser login, under either name
  `.env` holds it. If a migration fails, the node is not started. The node refuses a
  database whose migrations are not exactly its own, behind, ahead or from other files,
  and says what to do. It read nothing before, and failed later, at whichever query
  first met the difference. `dpp-node` now refuses arguments it does not know.
  **Migration:** none for a node that is given `DATABASE_MIGRATE_URL`: it still migrates
  at start-up, so an installation with an earlier copy of the Compose file goes on
  working, with the superuser login in the node. To take the login away, replace
  `docker/docker-compose.yml` with this release's. That file needs images of this release
  or later: an earlier `dpp-node` does not know `migrate`, and the stack does not start.
  So keep the earlier file, for going back.
  If your own tooling applies `ops/pg`, have it run `dpp-node migrate` instead: the node
  reads the record that keeps. A database migrated without it has no such record, and
  `migrate` fails on it until it is given one; `docs/architecture/DATABASE.md` says how.

- **The node is built on dpp-core 0.25.0, and a node that creates an EC signing key
  cannot be rolled back past this release (#610, #768).** dpp-core's key store now
  holds P-256, P-384 and P-521 keys as well as Ed25519 ones, and a build from before
  that change refuses a store with an EC key in it rather than reading it wrong. A node that keeps its
  Ed25519 key, which is the default, opens the same store as before and signs what
  it signed before. A node whose operator generates an ES256, ES384 or ES512 key,
  at first start or by a rotation, writes a store that an older release cannot open:
  **take a backup of the key store before choosing an EC algorithm, and treat the
  choice as one-way for the release.**
  **Migration:** none for a node that stays on Ed25519. A key store path with no
  file is no longer filled with a new identity by the first key generated into it,
  as core now refuses to open it: the node makes the store at first start and logs
  that it did, and a running node whose path has lost its file still comes up with a
  new signing identity, so keep `KEY_STORE_PATH` on a volume.

- **The OpenAPI schema `OperatorIdentifier` is renamed `OperatorIdentifierRecord`.**
  The node's stored identifier (id, scheme, value, label, primary flag) shared a name
  with dpp-core's `OperatorIdentifier`, the registry's submission identifier, which
  holds other things. The wire body is unchanged; what changes is the schema's name in
  the description, and so the type name in a client generated from it.
  **Migration:** regenerate the client from the description, and replace references
  to `OperatorIdentifier` with `OperatorIdentifierRecord`. (#717)

- **`batteryStatus: waste` is refused on every write path (#753).** Create, draft
  update, amendment, import and publish reject it, including on legacy drafts,
  because it cannot record the required responsibility handover. The
  `battery.status_mismatch` lint finding reports battery passports whose
  `lifeStatus` and `batteryStatus` differ or where only one is stated. This
  release does not expose the versioned `lifeStatus` waste-transition route;
  transfer reason `wasteHandover` records only the responsibility handover.
  **Migration:** no supported mutation path for the waste transition is available
  in this release; do not set `batteryStatus: waste` directly. The versioned
  transition operation is tracked under #260.

- **A battery cannot be declared recycled without waste evidence (#756).** The
  end-of-life route requires `lifeStatus: waste` or a completed `wasteHandover` in
  the transfer chain; otherwise it refuses the request with `422`. Other product
  groups are unaffected.
  **Migration:** until the versioned waste-transition route is available, complete
  a `wasteHandover` before declaring a battery recycled.

- **A node with a precompiled plugin (`.cwasm`) from an earlier release does not start
  (#835, #836, #837).** Wasmtime moves from 50 to 51, and a `.cwasm` loads only on the major
  version that compiled it. A portable `.wasm` plugin is not affected.
  **Migration:** before upgrading, install the signed `.wasm` of each precompiled
  plugin, as the production runbook describes under *Upgrading with plugins installed*.
  It also covers a node that has already refused to start.

- **`PATCH /vault/api/v1/operator` refuses what the database would answer `500`
  for, and what its response schema calls malformed (#742).** A country that is
  not two capital letters, a `dataResidency` other than `EU` or `GLOBAL`, a
  retention period the column cannot hold, a NUL byte in a text field or in
  `featureFlags`, an email that is not a dot-string at a host name, a
  `didWebUrl` that is not an `https` URL on a domain name, as did:web has it (no
  IP address, user, query or fragment), and a `brandLogoUrl` that is not an
  `http(s)` URL or names its host in brackets are a `400`. A NUL
  byte, a country longer than two characters, a retention period the column
  cannot hold and another `dataResidency` answered `500`. A malformed email, a
  malformed URL and a country of two characters or fewer that is not two
  capitals, such as `d!`, were stored and served back, and reached the
  responsible-operator statement of a passport.
  **Migration:** send a value the description allows. What an earlier release stored is
  neither changed nor refused when it is read, so put it right with a `PATCH`.

- **The identity service's key rotation refuses a body it cannot read (#790).**
  `POST /internal/keys/rotate` read a body with a `null` algorithm as one with no
  algorithm, read a misspelt member as absent, and read a JSON array member by member,
  so each of those rotated the key. A rotation cannot be undone, so each is now a `422`
  that rotates nothing, and the node's own rotate route reads its body the same way.
  A body that the identity service's sign, verify or rotate route cannot read is now
  refused as the RFC 9457 problem document the API description promises, as the
  vault's routes already were, and no longer as plain text.
  **Migration:** send an object that holds only the members the description names, and leave
  `algorithm` out to keep the current one. A client that read these refusals as plain text
  reads a problem document now.

- **`GET /integrator/api/v1/templates/{productGroup}` answers `406` for any format
  but `csv` (#637).** `?format=xlsx` answered `501`, and any other value was answered with
  the CSV template. A malformed query on that route, a duplicated `asOf` on `/versions`,
  and a failed bearer check on `/imports/{job_id}` answer RFC 9457 problem documents, as
  the rest of the API does.
  **Migration:** ask for `format=csv`, or leave `format` out.

- **A host name of the local network is refused where an address has to be public (#805).**
  `localhost` and the names under `.localhost`, `.local`, `.internal`, `.localdomain` and
  `.home.arpa`, with or without a trailing dot, are refused in the DID of a transfer's
  counterparty and in the address of a component or `derivedFrom` reference. Only IP
  addresses were checked before. A name is not resolved for this, so another name that leads into the local network
  is still refused only when it is fetched. A counterparty's DID of more than 2,048 bytes is
  refused too (#731).
  **Migration:** give the host name by which others reach the document. A transfer or a
  draft that is already stored is not checked again.

- **An `Idempotency-Key` is bound to the passport it was sent for (#869).** The same
  key with the same body on another passport was answered with the first passport's
  outcome, and nothing was done for the second: any two `POST /dpp/{dppId}/evidence`, and
  an amendment sent to several passports. It is refused with `422` now, as a changed body
  is. A claim left by a request that died goes to its own retry only, no longer to any
  request with the same key.
  **Migration:** give each request a key of its own. A key first used on the release before
  this one is refused the same way when it is retried after the upgrade: look at what the
  first request did before sending it with a new key.

### Added

- **`odal` does what only the API could (#876).** `odal passport show` prints one
  passport, `update` changes a draft and names a member the node left as it was, and
  `versions` shows how a passport stood before each change. `odal obligations` lists
  what takes effect and when, with the act behind it. `odal personal-data add` holds
  data outside a draft and states it in the draft in one step, `list` shows what is
  held, and `erase` removes it. `odal verify` finds a dossier written with `-o` under a
  bare name.
- **The console takes a passport through its whole life (#879).** The menu could not
  state who is responsible, so it could not publish a battery, and a published passport
  could only be suspended or retired there. It now makes, edits, corrects, hands over,
  replaces and ends passports, in forms made from the product group's schema, and offers
  each passport what its state allows. An import asks for the product group when the file
  does not state it. Unsold goods, obligations, access credentials, webhooks, personal
  data, seals, the registry and key rotation have menus. Enter alone no longer publishes
  every draft: the question is answered no unless you say yes. The first facility and the
  first operator identifier become the default ones: a product group whose passport
  obligation is in force is not published without them. `odal key use` keeps the saved
  key unless the node confirms the new one, and sends none over plain HTTP to another
  machine.
- **A node says whether its trusted-list anchor is still up to date (#346).**
  `GET /vault/api/v1/seal` gains `trustedListAnchor`: the publication this build's
  certificates were taken from, whether the EU list of trusted lists names anything newer
  (`current`, `superseded` or `unknown`), what replaced it, and when that was last
  checked. The gauge `trusted_list_anchor_freshness` carries the same answer. A `current`
  answer older than 14 days reads `unknown`; `superseded` does not age out. Nothing is
  refused because of it, and a newer release is the remedy: the Commission normally
  changes the certificates in a pivot list and keeps the former ones usable for 15 days.
  A test now fails 90 days before the certificate signing the list expires, and
  `just lotl-anchor` prints the digests to pin from a saved notice.
- **Seal qualification reports trusted-list coverage during refresh (#344).** Per-seal
  qualification and `GET /api/v1/seal` now include `trustedListCoverage`, separating
  verified, unavailable and not-yet-read territories and identifying coverage as
  `unknown`, `filling` or `settled`. Verified lists remain usable while a fill is in
  progress; `settled` means every territory named by the verified EU list was
  attempted, not that every list was available. Expected scope and pending entries
  persist across restarts, and a failed EU-list fetch leaves the current snapshot in
  place.
- **Compromise rotation revokes the signing key and supersedes affected passports (#681).**
  `odal key rotate --compromised` atomically revokes the current key and installs a
  replacement; the revoked key is absent from the DID document, so its existing
  proofs fail against the current document, and so do evidence files signed with it. The
  production runbook records the ordered inventory, verification and successor steps; the
  node integration test pins the public read, node/offline dossier checks, DID document
  and successor.
- **ES256, ES384 and ES512 are opt-in signing algorithms, at key generation and at
  rotation (#610, #768).** `SIGNING_KEY_ALGORITHM` accepts any of those JOSE names and
  makes the key a node generates the first time its key store has none a P-256,
  P-384 or P-521 key; the default stays Ed25519, and the variable never changes a
  key that exists. `POST /internal/keys/rotate` and
  `POST /internal/sign` on the identity service take an optional `algorithm`
  (`EdDSA`, `ES256`, `ES384` or `ES512`; other names are refused with `422`). A
  rotation without one keeps the algorithm of the key it replaces. The old key is archived and the
  new one installed in one write, and the DID document lists both, each in its own
  JWK shape. ECDSA signatures are malleable (a message has more than one valid
  signature). The two pins on a signature's bytes, a component reference's
  `publicJwsHash` and a seal's digest, both cover the JWS as the node stored it, so
  another valid signature over the same payload matches neither.
- **`RULESET_PUBLISHER_PUBKEY` also takes a JWK (#610, #768).** The bare base64url form
  still means an Ed25519 key. A JWK carries its algorithm, so a publisher that signs
  under ES256 can be pinned, and a bundle signed under another algorithm than the
  pinned key's is refused.
- **ES384 and ES512 are offered wherever ES256 is (#774, #777).** They can be
  selected at first boot, through node key rotation, `odal key rotate`, and the
  standalone identity service's rotate and sign routes. ES256 remains the
  interoperability baseline; P-384 fits qualified certificates on that curve,
  while P-521 is not verified everywhere and suits deployments whose policy
  requires it.
- **A transfer or a responsibility statement may name a producer responsibility
  organisation or a waste management operator (#610, #768).** dpp-core 0.25.0 adds the
  two roles of Regulation (EU) 2023/1542, Art. 3(49) and 3(56), which take over a
  waste battery's Art. 77(4) obligations under Art. 77(7), and the API's
  `OperatorRole` now lists them as `producerResponsibilityOrganisation` and
  `wasteManagementOperator`. The CLI now derives its accepted roles and reasons from
  core's `ALL` lists and tests every core value, including `fulfilmentServiceProvider`,
  `preparationForRepurposing` and `wasteHandover` (#755).
- **`odal key rotate` rotates the node's signing key (#610, #772).** `odal key` managed
  API keys only; this subcommand rotates the key the node signs passports and
  credentials with, and touches no API key. `--algorithm eddsa`, `es256`, `es384` or
  `es512` chooses the new key's algorithm; without it the new key keeps the current
  key's. It calls
  the new admin route `POST /vault/api/v1/signing-key/rotate`, which rotates in the
  node's own process: the identity service's `/internal/keys/rotate` is still not
  mounted on the node. The old key is archived and stays in the DID
  document, so every earlier signature still verifies. The answer says whether the
  key store now holds an EC key, which a build from before dpp-core 0.25.0 cannot
  open, and the command prints that. The
  route is keyed (`Idempotency-Key`), because a replay would rotate again, and the
  node logs each rotation under the event code `SIGNING_KEY_ROTATED`. The
  [production runbook](docs/ops/PRODUCTION-RUNBOOK.md) says what to do before and
  after.
- **`odal passport amend` can recover its first successor after a lost response (#803).**
  The CLI passes `--idempotency-key`, and the route records and replays the
  original successor for the same key and byte-identical body within 24 hours.
  If a committed outcome was not recorded, a retry can still receive `409`; the
  API description explains how to follow the predecessor's history to recover.

- **A nightly Schemathesis run of the node's API (#637).** It generates requests
  from the OpenAPI description against a node started in the job and checks each
  response. `docs/guides/SCHEMATHESIS.md` records the measured baseline, what the
  run leaves out and why, and the findings still open. `just schemathesis` runs
  the same check locally, against a debug build on a throwaway database (#760).

### Changed

- **A node that announces dated obligations looks for due notices 5 seconds after it
  starts, not 60 (#634).** The hourly pass after that is unchanged, and
  `OBLIGATION_NOTICES` is still off unless set.
- **`GET /api/v1/dpp/{dppId}/personal-data` reads summaries without loading personal data (#723).**
  The PostgreSQL listing selects only record metadata and tombstone state, and
  the handler uses `PersonalDataPort::summaries_for`; present and erased records
  remain listed in storage order, without exposing content.
- **`odal passport lint` reads the findings as dpp-core states them.** The CLI kept
  its own copy of the finding and dropped core's `code`, and typed the severity as
  a free string. It now reads the node's `lintResult` with core's type, so each
  finding carries its `code` in `--json` and the severity is core's `WARNING` or
  `NOTICE`. A `lintResult` core cannot read is an error and no longer prints as "No
  findings". A publish blocker is reported as the field and message the node sends,
  and no longer as a finding with a made-up `blocking` severity. (#717)
- **`odal passport lint` says what the passport-scope status means from dpp-core's
  own answer.** The CLI kept a table of its own for the status. It labelled
  `voluntary`, which the node had stopped sending, and printed the raw word for
  `notCovered`, `belowThreshold`, `capacityUnknown` and `notYetBinding`. It now reads
  core's `PassportScope` and says what each outcome means. The node serves the same
  words, taken from core's enum and no longer translated by hand, so an outcome core
  adds later is reported under core's name, where it used to be reported as
  `required`; the content gate still treats it as in scope. (#718)
- **The demo runbook distinguishes passport-scope outcomes the dated fixtures can reach (#806).**
  It explains `notYetBinding` versus `notCovered`, includes complete and incomplete
  post-cutoff battery samples, and documents the publish gates verified against
  those fixtures.

### Fixed

- **The redirect of a GS1 Digital Link writes a character such as `ü` in the query
  percent-encoded (#898).** v0.17.0 wrote it as it came, and an address holds no such
  character. A browser encodes it before it asks and saw no difference.
- **A trusted list older than 14 days no longer qualifies a seal while its refresh fails
  (#606, #826).** The limit was applied when the lists were read from the cache, and not to
  the lists in use. As long as the EU's list of trusted lists could not be fetched, copies
  past the limit went on qualifying seals until the node was restarted. The age is checked
  each time a list is asked now, and one that is too old is reported as unchecked.
- **An import that is not a multipart upload, and a method the resolver does not serve, are
  answered with a problem document (#769, #822).** The first was plain text and the second
  had no body. The status codes are what they were.
- **Entries stored at the same moment keep a passport's audit trail whole
  (GHSA-j8qj-7c56-7gxj, #903).** An entry got its time when it was made and its link when it
  was stored. Two requests at once, such as two reads with a credential, could store
  theirs in the other order, and the trail then read as changed though nobody had
  changed it. The time is now given as the entry is stored, always later than the one
  before it. A trail that already broke this way stays as it is: entries are never
  rewritten.
- **The component check reads the list a passport signed (GHSA-5qjh-f3vj-2766, #903).**
  `verify-tree`, and the component report in a dossier, took a component's own
  components from the text around its signature, which nothing covers. Whoever served
  that page could leave one out or exchange it, and the tree still read `verified`. The
  list now comes from the signed view, and one that is not a list is refused.
- **A password in the query of a database address stays out of the log (#903).** The node,
  the vault and the resolver print the address they connect to, without the login before
  the `@`. A login written as `?user=…&password=…` was printed with it. The query is cut
  now. If you wrote yours that way, change the password.
- **A refused `RESOLVER_BASE_URL` shows no part of its query or fragment (#892).** With an
  `@` in one of them, the start-up error printed what followed it.
- **The passport page answers `502` when the vault's answer cannot be read (#900).** It
  answered `500`, and the other views of the same passport `502`. The redirect of a GS1
  Digital Link answers `502` too when the passport's id is not a UUID.
- **A compressed Digital Link that lost its last character is refused (#883).** The
  resolver filled the missing bits with zeros, so `…/eh30164596f40c0e5cbe991a8` was read
  as serial `123456789120` and not refused for the missing `3` of serial `123456789123`:
  the link of another item. It now answers `400`. An SGTIN-198 written in base 64 with
  the padding a tag stores it with was refused, though the same bytes in hexadecimal
  were taken. Both spellings are taken now.
- **The node says when it cannot store what became of a registration, a transfer, a seal,
  a webhook delivery or a page copy (#890).** The failed write was ignored: the same step
  was taken again, and nothing in the log said why. The registry's registrations and
  rejections were counted even so; they now count once they are stored. An old plugin
  file that an install cannot remove is logged too.
- **Outbound calls reach a host that has both IPv4 and IPv6 addresses (#869).** The
  client was pinned to one of the addresses the guard had approved, the last one. On a
  machine without an IPv6 route, which is what a container on Docker's default network
  is, that was the address it could not reach. Trusted lists, webhook deliveries, status
  lists, evidence and component checks failed for such hosts, `ec.europa.eu` among them.
  Every approved address is pinned now, and still no other.
- **The public page shows the recycled content of electronics, construction products
  and furniture (#884).** The page listed the field as already shown for these groups,
  and no section showed it, so it was in the signed data and nowhere on the page. For
  the same reason, eight product groups showed some fields twice.
- **A repeated refusal no longer says that a secret was delivered (#869).** Creating
  an API key or a webhook with an `Idempotency-Key`, being refused, and trying again
  answered `secretAlreadyDelivered: true`, although nothing had been created. The replay
  is the same refusal now.
- **The node has room for the largest trusted lists it downloads (#320, #840).** A list
  now has 60 seconds to arrive instead of 5, and may be 16 MiB instead of 8. Germany's is
  6.5 MB, grew by a fifth in ten weeks, and could be cut off partway. The signature check
  also accepts twice as many node-set entries, which Italy's and France's lists were using
  about 70% of. Germany's list still cannot be verified: two limits inside `xml-sec` are
  too low for it, and the node reports the territory as unchecked, as before.
- **An evidence dossier still verifies after the signing key is rotated (#870).** The
  verifier checked the passport's two views with the key that signed the dossier. A
  dossier is signed when it is exported and the views when the passport was published, so
  after `odal key rotate` every older passport's dossier failed both checks, although the
  old key was still listed. Each signature is checked with the key it names now. After
  `--compromised`, what the revoked key signed fails as before, and the report says that
  the key is no longer listed.
- **The resolver serves a passport signed with a newly rotated key at once (#870).**
  It keeps the operator's DID document for five minutes, and until that ran out it
  answered `409` and told the reader that the passport may have been tampered with. It now
  asks for the document again when the one it holds does not list the key, at most once in
  five seconds. A key that no document lists is still refused.
- **PostgreSQL is not reported healthy before it is set up (#844).** Both Compose files
  probed the database over its local socket, where the image runs a temporary server
  while it creates the roles. Whatever waited for the health check could start before
  `odal_app` existed: a restore into a new stack did, and failed. The probe now uses
  TCP, which the temporary server does not listen on. An installation scaffolded by
  `odal init` keeps its own copy of the file, so change the `pg_isready` line there by
  hand.
- **A publish no longer overwrites what another request did while it was signing
  (#871).** It wrote back the passport it had read, whatever had happened since. A
  passport retired or declared at its end of life in between was `active` again, and an
  edit of a draft was lost, or stored in the published record without a signature that
  covers it. The write now compares the stored passport with the one it read, under the
  row lock, and answers `409` when they differ. A seal or a lint result written in the
  meantime is no difference. Two publishes of one draft at once answer `409` to the
  second, where it was `500`.
- **The production runbook's tamper check says what a correct installation does (#846).**
  It asked for a field to be changed in the database and expected `409` from the
  resolver. The database refuses that change, so the check failed on an installation
  with nothing wrong. It now gives the statements to run and the answer to each.
- **A battery can be declared recycled after its passport was corrected (#872).** A
  correction publishes a new passport, and the waste handover stays in the transfer chain
  of the one it replaced, so the declaration was refused with `422`. The chains of the
  passports it replaced are read too now, and an evidence dossier carries them.
- **A passport handed over twice passes its dossier's transfer chain check (#872).**
  A node signs both halves of a handover with its own key, and the verifier looked for the
  key of the first half in the outgoing operator's DID document. From the second handover
  on that is another company's document, so every dossier reported a broken chain. Both
  halves are checked against the node's DID, and the documentation says that both are the
  node's.
- **An amendment that stops half way names the passport it published (#872).** When
  the old passport was suspended or ended while the corrected one was being published, the
  answer was `409` "Only a published DPP can be amended", although the correction was live.
  It now names the published passport and says how to finish.
- **The node and the resolver stop cleanly when asked to (#843).** Neither handled
  SIGTERM, and in a container a process that does not is not ended by it: every
  `docker stop`, upgrade and reboot waited out the timeout and then killed them in the
  middle of whatever they were doing. On SIGTERM or Ctrl-C both now accept no new
  connection, answer the requests they have and exit 0. The node lets each outbox
  drainer finish the row it is on, so a stop does not deliver a webhook twice or buy a
  second seal, and the resolver sends the scan counts it still holds in memory. Both
  stop after 8 seconds at the latest, below the 10 seconds Docker allows. An import job
  that is still running is not waited for. The Compose file also sets `init: true` on
  both, for a signal that arrives while they are still starting; an installation
  scaffolded by `odal init` keeps its own copy of the file, so add that line there by
  hand.
- **An import job lists every row it rejected (#873).** Above 100 valid rows an import
  runs as a job, and the rows that validation had refused were counted in its event but
  missing from its `result.errors`. `odal passport import` reads that list, so it reported
  success for a file with bad rows. It also counted a row twice when the row failed two
  checks; it counts rows now, as for a small file.
- **`odal passport publish` and `odal passport validate` handle every draft (#873).**
  Both asked the node for drafts without a limit and got its first page, so they stopped
  after 20 and reported that as all.
- **The guided set-up asks before it moves a profile (#880).** `odal --reconfigure` with
  a profile for another node pointed it at this machine and deleted its API key before
  the first question, and a mistyped `--profile` overwrote the profile `default`. It now
  asks, and an unknown profile is an error. The console says why a set-up stopped, Esc on
  the last question no longer creates a facility or an operator identifier, and product
  names, key names and the node's error messages are printed without control characters.
- **Transfer-chain refusals no longer depend on core's error wording (#719).**
  Stored chains are classified through `dpp-domain`'s typed `ChainReadError`: a
  refused chain remains `409` on routes that cannot continue with it. For a
  battery declared recycled, EOL validation returns `422` only when its
  `lifeStatus` is not `waste` and the chain has no completed waste handover; a
  battery already at `waste` needs no completed handover.
  Malformed stored data remains an internal error. Dossier verification still
  reports a refused chain as a failed check and rejects malformed dossiers.
- **The API description says that `productGroupData` is replaced as a whole
  (#874).** `PUT /vault/api/v1/dpp/{dppId}` was described as a merge-patch, and an
  amendment as the same. A caller who sent only the corrected fact published a passport
  without all the others. The example of an amendment is one the node accepts now, and
  `PUT` is described for a draft only, the one state it works on.
- **The API description lists every status a seal can have (#874).** The node
  answers eight sub-indications and the description named two. `tryLater`, the ordinary
  one for a sound seal, was missing, so a client that checks answers refused it.
- **`SECURITY.md` says what a plugin can read (#874).** It said that random numbers
  are denied. They come from the host, on purpose, and the clock is fixed for each call.
- **The CLI refuses to remove its last profile (#802).** `odal profile remove` keeps
  the sole configured profile and explains that another profile must be created
  first; removing one of several profiles still selects a remaining profile when
  needed.
- **An amended passport keeps a responsible-operator statement naming another node (#754).**
  Publishing a successor no longer replaces that operator's identity with the
  publishing node's configuration; statements naming the publishing node are still
  refreshed from its current configuration.
- **A key store held by another process is logged as locked, not as tampered (#789).**
  A node that could not open its key store logged every failure under
  `KEYSTORE_INTEGRITY_FAIL`, which pages, including a store that another process still
  held open during a restart or on a second replica, and the standalone identity service
  logged no event code at all. A lock is now logged under `KEYSTORE_LOCKED`, which does
  not page; any other failure to open is logged under `KEYSTORE_INTEGRITY_FAIL` in both
  binaries, the identity service included.
- **`odal snapshot verify --key` reads an EC key (#776, #779).** The operator may
  supply a JWK for Ed25519 or an EC key on P-256, P-384 or P-521; a bare
  base64url key still means Ed25519, and one given for an EC-signed snapshot is
  refused before any check, saying to pass a JWK, not reported as a failed proof.
- **A `supersedesId` that names no stored passport is a `422`, and a NUL byte in
  a lookup filter is a `400` (#637).** `POST /vault/api/v1/dpp` let the insert
  fail on its foreign key and answered `500`, and the dry run,
  `POST /vault/api/v1/dpp/validate`, passed the body. Both now refuse it. The
  passport list, the identity lookup and the public GTIN lookup passed a NUL byte
  in a filter to PostgreSQL, which refused it, and answered `500`.
- **An `Idempotency-Key` sent with a method the path does not serve is a `405`,
  not a `400` (#637).** A served method that is not keyed still refuses the key.
- **An API key named like an existing one is a `422` (#741).** The unique
  constraint on the name answered `500`, as the insert's failure.
- **CLI key and webhook creation explain unrecoverable secret replays (#804).**
  When an idempotency replay confirms a secret was already delivered,
  `odal key create` and `odal webhook add` direct operators to inspect and remove
  the orphaned resource, then retry with a new key. `odal bootstrap` has no key
  to list with, so it says to run `odal bootstrap --force`, which mints a
  replacement under a new name with the admin credential.
- **`odal bootstrap --force` mints an additional key under a new name (#816).**
  On a bootstrapped node the command still sent `cli-bootstrap`, a name the first
  key keeps after a revoke, so every `--force` run was refused as a duplicate. An
  additional key is now named `cli-bootstrap-<suffix>`. The suffix is derived from
  `--idempotency-key` when one is given, so a keyed retry sends the same body; with
  no key it is time-ordered. The name follows the `--force` flag and not the node's
  state, so a retry after a lost response still sends the same body. A bootstrap
  without `--force` still uses `cli-bootstrap`.
- **The shared JSON extractor rejects NULs before they reach PostgreSQL (#747).**
  NULs in JSON string values or object member names are refused with `400` before
  a handler runs. This covers the vault's facilities, API-key, operator-identifier
  and discard-record routes; standalone identity requests use the same extractor.
  Integrator uploads use multipart request bodies.
- **`POST /vault/api/v1/plugins` no longer names a path on the node in a refusal
  (#743).** The answer carried the staged copy of the plugin under the plugins
  directory. It now names the file as the product group's, and the log keeps the
  path.
- **The API description lists the `415` every JSON route answers for another
  media type, and the `422` for JSON of the wrong shape (#744).** Fourteen
  operations lacked the first and two the second. JSON that does not parse is a
  `400`, which all of them listed.
- **`curve25519-dalek` 5.0.0 → 5.1.0, `sad-rsa` 0.10.4 → 0.10.6, and `async-nats`
  without its `nkeys` feature**, clearing RUSTSEC-2026-0620, -0621 and -0622,
  published on 28 and 29 November:
  - `curve25519-dalek`'s AVX-512 backend could compute a scalar multiplication on an
    attacker-chosen point wrongly. The node's own Ed25519 keys reach 5.0.0 through
    `dpp-crypto`. A second copy, 4.1.3, came only through the NKey support of
    `async-nats` and has no fixed release. The node never authenticates to NATS with
    an NKey, so that feature is now off, and the copy is gone with `nkeys`,
    `ed25519-dalek` 2 and `signatory`;
  - `sad-rsa`, which `xml-sec` uses for the seal crate's trusted-list signature
    checks, could panic verifying an RSASSA-PSS signature with an automatic salt
    length under a small public key, and its decryption took time that depended on
    the result. The node holds no RSA private key, so only the first was reachable.

  `pin-project-lite` moves 0.2.17 → 0.2.19, since 0.2.15 to 0.2.18 were yanked.
  Apart from the `async-nats` feature, only the lockfile changes. (#740) `xml-sec` 0.7.0,
  which this release has, no longer uses `sad-rsa`, and nothing else does. (#835)
- **`calamine` 0.38.0 → 0.39.0**, clearing RUSTSEC-2026-0628, published 24 November.
  A crafted `.xls`, `.xlsb` or `.ods` file could make calamine's legacy and
  OpenDocument readers panic or allocate without bound. The bulk import constructs
  calamine's XLSX reader only, so none of those three readers is reachable from an
  upload. `zip` moves to the 9.1 requirement that calamine 0.39 declares. Two
  calamine changes reach the XLSX import: a cell error value calamine does not name
  now reads as a blank cell, where it used to fail the whole sheet, and a workbook
  carrying an Excel 4.0 macro sheet now opens, so a data sheet listed before it
  imports. (#758) This release has calamine 0.40.0, whose fixes are in the same three
  readers. (#835)
- **`wasmtime` and `wasmtime-wasi` 50.0.3 → 50.0.4, `x509-verify` 0.4.8 →
  0.4.10, and `serde_json` 1.0.154 → 1.0.157**, clearing the reported Wasmtime
  advisories, RUSTSEC-2023-0071, and RUSTSEC-2026-0650. `rsa` moves from 0.9.10 to
  the fixed 0.10.0 line. `dpp-seal` converts CMS signature inputs across the
  verifier's updated X.509 types before checking public-key signatures.
  `serde_json` 1.0.157 also clears RUSTSEC-2026-0649, and `crypto-bigint` 0.5
  leaves the dependency tree, which clears RUSTSEC-2026-0387. (#761) This release has
  Wasmtime 51.0.2, as the entry on precompiled plugins under *Breaking* says.

## [0.17.0] - 2026-11-26

### Breaking

- **A passport states its responsible operator, and publish refuses a product
  group with a live passport obligation that cannot (#256).** ESPR Annex III
  point (k) asks for the name, contact details and unique operator identifier of
  the economic operator responsible for the tasks of Art. 4 of Regulation (EU)
  2019/1020 and its counterparts. `responsibleOperator` was served on every
  passport and written by nothing, so it was always absent.
  It is now stated from what the node holds (the legal name, the trade name where
  it differs, the address, the contact email, the country, the primary operator
  identifier with its scheme, and the node's DID) and from the two facts the node
  cannot know: the **role** the operator answers in and the **law** that makes it
  answerable. The operator states those once for the node, as `responsibility` on
  `PATCH /vault/api/v1/operator` (migration 0053), and may send its own with a
  create request for one passport, because core ties the basis to the pairing of
  operator and product, so one value for the node would make an operator with
  products under different laws sign one of them wrongly.
  **Role and basis are never defaulted.** A guessed basis is a false claim and
  not a missing one, and a published passport is corrected by a successor, not
  an edit. A draft states the operator at create when it can, and again at
  publish, so it takes the operator as it stands then and keeps the role and
  basis it was told. Where the product group's passport obligation is live (the
  test `missing_registry_identity` already uses), a statement that cannot be made
  is refused at publish with `422`, naming what the node lacks, and counted as
  `missing_responsible_operator` on `passport_publish_rejected_total`. A draft
  stated at create is stated again at publish from the operator as it stands, and
  one whose operator has since lost its name or country is refused by the route's
  incomplete-identity `422`, as before. The primary
  identifier is read once per create and once per publish and is the one the
  statement and `operatorIdentifier` both name. `POST /vault/api/v1/dpp/validate`
  refuses a body whose `responsibility` the node cannot state, as create does. Any other
  product group publishes without one, and its lint result carries the notice
  `operator.responsible_operator_unstated`. A role the basis cannot name is
  refused (under `marketSurveillanceArt4` only a manufacturer, an importer, an
  authorised representative or a fulfilment service provider can be named):
  `400` on the configuration, `422` on a create and on the dry run that
  previews it.
  **Migration:** state the role and basis once, before publishing a passport of a
  product group with a live passport obligation (a battery, for one):
  `PATCH /vault/api/v1/operator` with
  `{"responsibility": {"role": "manufacturer", "basis": "marketSurveillanceArt4"}}`.
  The basis is `marketSurveillanceArt4`, `generalProductSafety`, or
  `{"otherUnionLaw": {"citation": "..."}}`. A draft created before the statement
  existed takes it at publish. (#256, #722)

- **A battery CSV row without `placedOnMarketDate` is refused at import** wherever
  core's publish gate would refuse it: an EV or LMT battery, or an industrial battery
  over 2 kWh or with no stated `ratedCapacityKwh`, whatever its Art. 47 declaration,
  since core asks for the date before the declaration. A second-life battery is asked
  for one too, although publish would not need it: the importer asks core the same
  question and cannot read the second-life limb, which core infers privately. The
  battery templates mark the column `[REQUIRED]`. Such a row used to import as a draft
  that could never be published.
  **Migration:** add `placedOnMarketDate` (`YYYY-MM-DD`) to existing EV, LMT and
  industrial battery spreadsheets. An industrial row with no `ratedCapacityKwh` needs
  it too. A portable or starting-lighting-ignition battery, and an industrial one of
  2 kWh or less, need none. (#563)

- **`dpp-core` 0.24.0: a destruction says whether the product was unsold, cites a
  derogation as a point by its name, and must cite one only where the ESPR
  Art. 25(1) ban reaches the product.** Core now models the ban
  (`destruction_ban_applies`): it reaches an unsold consumer product with a CN
  code in Annex VII, from 19 July 2026, for an operator that is not exempt (micro
  and small enterprises, and medium-sized ones until 19 July 2030). A passport
  records neither whether the product was sold nor the operator's size, so
  `POST /vault/api/v1/dpp/{dppId}/eol` takes `unsold`, required with a
  `destroyed` reason, and the operator states `enterpriseSize` once in its
  configuration (migration 0049, `PATCH /vault/api/v1/operator`). An operator
  that states no size is treated as not exempt. The derogation is a point of
  Art. 2 of Delegated Regulation (EU) 2026/296 by its name
  (`"derogation": "damagedOrContaminated"`); the free-text
  `{"category": ...}` an earlier release took is refused with `422`, because
  core never counts it as a derogation, and a name that is not a point fails as
  the body is read. A destruction the ban does not reach needs no derogation,
  where every destruction needed one before. An event stored with the old form
  still reads. The OpenAPI `DerogationRef` schema is replaced by `Derogation`.
  The CLI's `odal passport eol` takes `--unsold true|false`, required with
  `--reason destroyed`, and `--derogation <point>`; `--derogation-citation` is
  gone, since a point carries no free text.

  **Migration:** send `unsold` with every destruction, cite a derogation by its
  point name, and set `enterpriseSize` (`micro`, `small`, `medium` or `large`)
  through `PATCH /vault/api/v1/operator` if the operator is exempt. (#600, #616)

- **`dpp-core` 0.24.0: a compliance determination is bound to the content it was
  computed over.** `complianceResult` gains `inputHash`, the content hash of the
  product group and `productGroupData` it judged, and core refuses a first
  publish whose determination is unbound or was computed over other content.
  Create, update, amend and publish now attach every determination through
  core's `attach_compliance_result`, and publish computes it again over the
  content it signs, so a draft stored before the upgrade is reassessed at
  publish rather than refused. A determination stored before still reads.
  (#600, #616)

- **`dpp-core` 0.24.0: a stored transfer chain that breaks the chain's
  invariant no longer reads.** Core checks a chain when it is read as well as
  when it grows, and refuses one that holds a record for another passport, a
  broken operator sequence, a record after a pending one, a record with more
  than one of `completedAt`, `rejectedAt` and `cancelledAt`, or a completion
  without both signatures. Nothing this node writes produces one: the transfer
  routes now move the pending record only through core's `complete_pending`,
  `reject_pending` and `cancel_pending`. An uploaded evidence dossier carrying
  such a chain fails to read. (#600, #616)

- **`dpp-core` 0.24.0: unsold goods is no longer a product group.** The ESPR
  Art. 24 disclosure is a module of its own in core. A passport this node stored
  under `unsold-goods` still reads, as an unknown product group with its payload
  as written, and `passport_doc_compat` keeps its frozen document to hold that.
  The fixture capture for the group is removed. The unsold-goods disclosure route
  is replaced in the same release, by the entry below. (#600, #616)

- **The unsold-goods disclosure line is replaced by discard records (#597, #632).**
  `POST /vault/api/v1/unsold-goods` and `GET /vault/api/v1/unsold-goods` are
  removed, with the one-line-per-category shape they stored and the CLI flags of
  `odal unsold-goods record` that carried it. The yearly disclosure is computed
  from one record per discard, not uploaded as lines. `POST /vault/api/v1/dpp`
  refuses `productGroup: unsold-goods`, which dpp-core 0.24.0 no longer has.
  **Migration:** record each discard through `POST /vault/api/v1/discard-records`
  or `odal unsold-goods record <file>`. Lines already stored stay in
  `odal.unsold_goods_report`, which this release neither reads nor writes.

### Added

- **An admin credential can store a record of personal data for a draft passport,
  and list what is held for any passport (#482).** The records a `held: outside`
  statement names could be erased but not created or found: nothing in the node
  called the store, so content could not get in through the API, and a record
  whose statement was never written, or whose identifier was lost, had no way to
  be found.
  `POST /vault/api/v1/dpp/{dppId}/personal-data` takes `{"field", "content"}`,
  holds the content and answers `201` with the record's identifier, field and when
  it was stored. `GET` on the same path lists every record held for the passport,
  present or erased, oldest first: identifier, field, state and the instant. No
  route returns a record's content, and neither logs it. A client creates the
  draft, stores the record, then patches the statement that names it into the
  draft.
  The store refuses a passport that is not a draft (`409`), a `field` the
  product group schema does not mark as able to hold personal data (`422`, naming
  the ones it marks: a statement could never name a record for it), `null` content
  (`422`) and a body over 64 KiB (`413`). A passport this node does not hold is
  `404` on both routes, which a listing with nothing in it (`200`) tells apart.
  The store judges the passport before it reads the body, so an unknown passport
  is `404` and one that is not a draft is `409` whatever the body holds, a body
  that is not the JSON object described included.
  Both are admin-scoped, like the erase route: the identifiers relate to whoever
  owns the item (GDPR Recital 26).
  **The store takes no `Idempotency-Key`**, and a key sent to it is refused
  `400`. The key store keeps a SHA-256 of the raw request body, which here is the
  personal data, so a hash of it would outlive the record's erasure. A retry
  stores a second record, and the listing finds the first. (#711)
  The refusal of a key on an unkeyed route used to say that repeating the request
  reaches the same state and to retry it directly, which is false for this route.
  It now says only that a key records nothing and that a retry is not protected
  by one.

- **Battery CSV templates carry the placing date and the due diligence columns.**
  Every battery template gains `placedOnMarketDate` (now required; see
  Breaking). A battery placed from 18 August 2027 also takes two columns: `dueDiligenceUrl`, the address of the report (Annex XIII
  point 1(d)), and `dueDiligenceOperatorScope`, the operator's Art. 47 declaration,
  `subject` or `belowTurnoverThreshold`. An unrecognised declaration is refused,
  naming its row. Neither column is asked for a battery placed before the date.
  The template gates accept a column that either placing date permits, since one
  template serves both. Until now a battery placed from that date could be
  imported but never published. (#563)

- **Dated-obligation notices: `dpp.obligation.effective` and
  `dpp.obligation.upcoming` (#501).** With `OBLIGATION_NOTICES=on`, the node
  announces the dated obligations in its calendar through its signed webhooks and
  its event bus: on the UTC day one takes effect, and at each lead time in
  `OBLIGATION_NOTICE_LEAD_DAYS` before it (default `90,30,7`). Only dates an
  adopted text fixes are announced, and the switch is off unless set.
  - **Each notice is recorded once.** A notice is written to a ledger
    (`odal.obligation_notice`, migration `0050_obligation_notice.sql`) in the same
    transaction that queues its deliveries, keyed by a name-based UUID of the
    obligation, its date, its kind and its lead time. A node down on the day
    announces it on restart, and two nodes over one database announce each notice
    once. A postponed date is a new notice.
  - **`GET /vault/api/v1/obligations?from=&to=`** lists the obligations in a
    window, each notice with whether and when it was announced, and the dates a
    signed ruleset overruled (`conflicts`).
  - Event payloads are in `docs/guides/WEBHOOKS.md`.

- **Discard records of unsold consumer products, and the evidence behind them
  (#597, #632).** `POST /vault/api/v1/discard-records` records one discard, checked as
  sent against dpp-core's discard-record schema, with the passports of the units
  it discards. `GET` lists a financial year's records. `POST
  …/discard-records/{id}/evidence` attaches a document under an evidence kind:
  stored once by its SHA-256, at most 25 MiB. `GET
  …/discard-records/{id}/missing-evidence` shows what a record still lacks against
  the operator's enterprise size. Records, passport links, documents and their
  attachments are append-only for the app role. The CLI gains `odal unsold-goods
  record`, `list`, `attach` and `missing`, and `odal passport eol
  --discard-record` names the record that documents a destruction. The join to
  the record commits in the same transaction as the destruction, and the audit
  entry of the destruction records the citation.

### Changed

- **A credential may be narrowed to a product category an earlier schema version
  allowed.** The category check now reads core's
  `ProductGroup::product_category_values_any_version`, so a credential narrowed
  to a withdrawn value such as electronics `laptop` is issued, matching the stored
  passports that state it. (#600, #616)
- **`dpp-core` 0.24.0: its whole-passport filter drops the root proofs for every
  audience, and no view this node serves changes.** Core removes them because none
  of them covers the filtered body beside it. The resolver serves the public view
  alone and re-attaches `publicJwsSignature`, the proof over it. A credentialed
  read, an authority's included, already carried neither `jwsSignature` nor
  `publicJwsSignature` and carries `disclosureJwsSignature`, the proof over the
  view it serves. (#600, #616)
- **The QR error-correction level is named, not left to the library default.**
  Both carrier renderers, the passport page's SVG and the resolver's PNG route,
  now pass M explicitly through one constant beside the quiet-zone constant. The
  level was already M, so a printed label does not change. (#474, #651)

### Fixed

- **`POST /api/v1/plugins` answers a body that is not multipart with a problem
  document.** Axum refused it before the handler ran, with a plain-text `400`
  ("Invalid `boundary` for `multipart/form-data` request"); it is now an
  `application/problem+json` `400`, like every other refusal on the route. The
  API description also documents the problem body of the route's `400`, `403`,
  `422` and `501`, of `POST /ruleset/reload`'s `403` and `501`, and a `400` for an
  id that is not a UUID on `GET /evidence/{id}` and `POST /evidence/{id}/verify`.
  (#708)

- **The API description now documents the redacted passport reads with a schema a
  served read satisfies, and vault test responses are validated against the
  description.** The public reads, the audience-scoped credential read and the
  resolver's JSON representation were documented with `PassportResponse`, which
  requires `retentionLocked`, a field core's redaction withholds from the public,
  so a public read served exactly as documented failed its own schema. They now
  answer with `RedactedPassportResponse`, whose `required` list is derived from
  core's disclosure policy for every product group, schema version and audience
  those routes serve: `just regenerate-redacted-required` writes it, and a test
  fails, naming the recipe, when it is stale. The full authenticated read keeps
  `PassportResponse` unchanged. `TestClient` in `dpp-vault`'s suites now checks
  each response against the schema the description documents for its method, path
  and status, and fails one the description does not document. A test opts out
  only by saying so with `unchecked()`, as the two do that talk to a stand-in
  server and to a removed route. The description was corrected where the check
  found it wrong:
  - a publish whose signing fails answers `500` and leaves the passport a `draft`,
    where it described signing as best-effort and `jwsSignature` as possibly
    null;
  - `manufacturer.didWebUrl`, `materials[].recycledPct` and
    `materials[].countryOfOrigin` may be `null`;
  - an operator that has not been configured yet reads with an empty `country`;
  - `GET /vault/health` and `GET /vault/ready` document their bodies, and an
    uploaded dossier's `422` documents its problem body;
  - the public reads' `200` documents the `{ passport, schemaView }` body that
    `?schema_view` answers with (`SchemaViewResponse`, its `schemaView` a
    `DerivedView`), which no schema described before.

  (#378, #635, #656)

- **The vault's `401` is served as `application/problem+json`.** The
  authentication middleware sent its problem document as `application/json`,
  although the description documents `application/problem+json` and every other
  vault error already used it, as RFC 9457 requires. The status, the body and
  `WWW-Authenticate` are unchanged; a client that matched the `401`'s content type
  exactly sees the new one. (#635, #656)

- **Two overlapping `PATCH /vault/api/v1/operator` requests no longer lose one of
  them.** An update read the operator config, patched it in memory and wrote the
  whole row back with nothing held in between, so a request that read before the
  other committed wrote the stale field back: a corrected `enterpriseSize`, which
  decides whether the ESPR Art. 25(1) destruction ban reaches the operator, could
  be restored to its old value by a branding change. The read, the patch and the
  write now run in one transaction that holds the row (`SELECT … FOR UPDATE`),
  and when no row exists yet the transaction creates it first, so two first
  updates cannot both start from "absent". `OperatorConfigRepository` gains
  `update` for this; `upsert` stays a whole-row write for seeding. (#619, #652)

- **A stored transfer chain that dpp-core 0.24.0 refuses to read no longer
  answers `500`, and an uploaded dossier carrying one no longer answers
  `422`.** Core now refuses a chain that breaks its invariants (a record for
  another passport, a broken operator sequence, a record after a pending one, more
  than one outcome on a record, or a completion without both signatures). The two
  verify routes, `POST /vault/api/v1/evidence/{id}/verify` and
  `POST /vault/api/v1/evidence/verify`, now report it as a failed `transfer_chain`
  check in a `200` report, naming the passport and the record core cited, with
  every other check reported as usual. Evidence generation, the four transfer
  actions, `GET /vault/api/v1/dpp/{dppId}/registry`, `GET /vault/api/v1/dpp/{dppId}/seal`
  and `GET /vault/api/v1/evidence/{id}` refuse with `409` and the same detail. An
  uploaded dossier is still a `422` when its `transferChain` is malformed in any
  other way, when a key repeats anywhere in it, or when the rest of it cannot be
  read as a dossier. `TransferStore::get_chain` and `EvidenceDossierRepository::get` return a
  `ChainError` in place of `DppError`, and the repository gains `get_document`.
  (#600, #648)

- **An end-of-life declaration whose `materialRecovery` holds a number dpp-core
  cannot hash is refused with `422` naming `/materialRecovery`, instead of a `500`.**
  dpp-core 0.24.0 refuses an integer too large for a double to hold exactly. The
  summary is free JSON that becomes audit metadata, and `PassportAuditEntry::chain_hash`
  panicked on the refusal, so the request ended in a panic, a `500`, and a rolled-back
  declaration. `chain_hash` now returns a `Result`: writing an entry that cannot be
  hashed answers `422`, and `verify_audit_chain` reports an entry that cannot be
  hashed as a break at its index, so a stored or uploaded one cannot panic it either.
  (#600, #650)

- **`wasmtime` and `wasmtime-wasi` 50.0.1 → 50.0.2**, clearing RUSTSEC-2026-0566
  to -0573. All eight were published on 16 November against a dependency tree that
  had not changed, and they cover:
  - a guest that can abort the host, through a stale GC heap base pointer or a GC
    heap reservation that is not a multiple of the page size;
  - aborts in builds without the `gc` or `threads` feature;
  - panics in `Caller::get_module_export`, and when a component cancels a stream
    or future copy on the wrong end;
  - unbounded host memory growth from empty writes in `wasmtime-wasi` and
    `wasmtime-wasi-http`.

  Only the lockfile changes. (#647)

- **A battery passport at schema 2.7.0 or later is now served from the resolver's
  JSON door with `batchId` and `serialNumber`, and its body matches its
  `publicJwsSignature`.** Those schemas open both envelope fields to the public, so
  the vault signs a public view that carries them. The resolver filtered the
  envelope with a policy that has no openings and dropped both fields, then
  attached the proof over the full view: the body it served failed verification.
  The resolver now takes the envelope policy from the same composition the vault
  uses, and its parity test runs at every battery schema version core embeds, so a
  schema that adds an opening is caught the day it ships. (#375, #653)

- **`wasmtime` and `wasmtime-wasi` 50.0.2 → 50.0.3, and `sad-rsa` 0.10.2 →
  0.10.4**, clearing RUSTSEC-2026-0587 and RUSTSEC-2026-0583, both published on
  19 November:
  - on Windows, a guest could leave its WASI filesystem sandbox through a path
    component carrying a drive prefix. The plugin host grants a plugin no
    directory, so there was none to leave;
  - `sad-rsa`, which `xml-sec` uses for the seal crate's trusted-list signature
    checks, could panic while constructing, validating or re-encoding an RSA
    private key.

  `crypto-bigint` and `ctutils` move a patch release with `sad-rsa`. Only the
  lockfile changes. (#655)

## [0.16.0] - 2026-11-14

### Breaking

- **`dpp-core` 0.23.0: a registration refuses an operator identifier with no
  EN 18219 clause 6 route.** *(Breaking for an operator whose primary identifier
  is a VAT or EORI number.)* Core now accepts an operator or facility identifier
  on a registration only under `lei`, `duns` or `gln`: an EU-wide VAT number has
  no ICD, none was found for an EORI number, and a DID is scheme 8 only with a
  credential a register has issued. Publish now asks the same question, through
  core's `ActorIdentifier::from_legacy`, before it queues a registration: where
  the product group's obligation is live it refuses with `422` and the reason
  `unregistrable_identity`, naming the scheme and the fix, and elsewhere it
  publishes without a registration, as it does when the identity is missing.
  Queued, such a registration would have been refused on every attempt, because
  its payload is fixed at publish. Only a passport that has never queued a
  registration is refused: one published before this release keeps its row, and
  its identifier cannot change, so a suspended one can still be re-activated. A
  VAT or EORI number is still accepted and stamped as the operator identifier.
  Facilities are added under a GLN and are not affected.

  **Migration:** make an LEI or a D-U-N-S number the primary operator identifier
  (`POST /vault/api/v1/operator-identifiers/{id}/primary`). Drafts, and the
  successor an amendment publishes, then take it; a published passport keeps the
  identifier it was signed with. A registration already queued under a VAT or
  EORI number is rejected by the drain the first time it is tried (see
  **Fixed**). (#561)

- **`dpp-core` 0.23.0: an EV, LMT or industrial battery publishes only with its
  placing date, and from 18 August 2027 with its due diligence declaration.**
  Core's content table answers the due diligence report (Annex XIII point 1(d))
  as of the battery's facts: from 18 August 2027 it is owed unless Art. 47
  exempts the battery. So the publish gate refuses such a battery that states no
  `placedOnMarketDate`, on the envelope or in `productGroupData`, unless it is
  second-life, and from that date one that does not carry
  `dueDiligenceOperatorScope` (battery schema 2.10.0). `PublishReadiness` says the
  count of mandatory data points grows by one from that date, and a test holds
  the sentence to the gate.

  **Migration:** send `placedOnMarketDate` on create, or in the import column of
  that name. The battery CSV templates have no column for `dueDiligenceUrl` or
  `dueDiligenceOperatorScope` yet, so a battery placed from 18 August 2027 cannot
  be imported into a passport that publishes. (#561)

- **`dpp-core` 0.23.0: an anonymous reader no longer receives a critical raw
  material's weight or country of origin** from a battery passport written at
  schema 2.9.0 or later, or an electronics passport written at 1.5.0 or later.
  Core labels both fields `restricted` from those versions. A passport written
  against an earlier version keeps its classes and the bytes its signatures
  cover; a new one is written against the new version. (#561)

- **A calculated CO₂e or repairability figure is no longer copied into
  `co2ePerUnit` or `repairabilityScore`.** *(Breaking for a client that read the
  calculated figure from either field.)* Create and `PUT /dpp/{id}` copied
  `complianceResult.co2eScore` and `repairabilityIndex` into the two fields
  whenever they were unset. A copied `CarbonFootprint` carries no methodology or
  provenance, so it could not be told from a declaration, and the AAS export
  reads both fields as the passport's own values. They now hold only what the
  operator declared, through create or `PUT`, and the calculated figures stay in
  `complianceResult`. A battery's or a textile's `co2ePerUnitKg` declared in its
  product group data is still carried to `co2ePerUnit` when a create states no
  top-level value, as before.

  **Migration:** read the calculated figures from `complianceResult.co2eScore`
  and `complianceResult.repairabilityIndex`. (#598)

- **A GS1 linkset now validates against GS1's linkset schema, and a redirect
  hands the query string on.** *(Breaking for a reader of the linkset.)* The
  linkset was a context with no `title` on any link and an `anchor` beside
  `linkset` at the top, so it failed the schema the standard holds it to. It is now
  one context, anchored at the request's uncompressed link, with a title on every
  link, exactly one `gs1:defaultLink` (also described as `gs1:pip`), and the links
  of every level from the one the label names up to the GTIN, nearest first. A
  redirect carries the request's query string on to its target. A `linkType`
  other than `gs1:pip`, `gs1:dpp` or `gs1:defaultLink` is now a `404` with a
  problem document, where it redirected to the passport for six types (among
  them `gs1:epil`, a patient leaflet, and `gs1:recyclingInfo`, which is not a GS1
  link type) and answered an ad-hoc JSON body for the rest. The linkset no longer carries the
  `predecessor` and `hasComponent` relations: GS1's schema matches a relation by a
  pattern with no room for the hyphen in `ref.odal-node.io`, so a linkset holding
  one is invalid. The lineage and the bill of materials are in the passport
  itself. A GTIN is validated at the edge with the check digit and each qualifier
  with the length and character set its Application Identifier allows, so a
  malformed label is a `400` before the vault is asked.

  **Migration:** read the linkset as one context anchored at the request's link;
  ask for `gs1:pip`, `gs1:dpp` or `gs1:defaultLink`, and treat any other
  `linkType` as not served; read the lineage and the bill of materials from the
  passport. (#477)

- **Publish refuses a second holder of a link or a DID whatever lot it states.**
  *(Breaking for a client that publishes one link or DID again under another
  lot.)* 0.15.0 refused a second published passport under one identification
  link or DID only when it stated the same lot as the first, because the holder
  was looked up by the passport's own batch and serial. So a create retried under
  another `batchId` went live beside the first. Publish now asks `dpp-core`
  0.23.0's lookup by the whole value, `find_by_product_identifier`, which this
  node answers from the existing identifier index, and two publishes of one link
  or DID take turns whatever lots they state. The second is still a `422` naming
  `/productGroupData/productIdentifier` and stays a draft, and an amendment chain
  still publishes. A draft retired without being published holds nothing, under
  any lot, as a draft holds nothing: it answers no label, by the same rule the
  public read and label resolution now apply (#570). One retired after it was
  published still holds what it named.

  **Migration:** give each published passport its own identification link and
  DID. To replace one, name it in the successor's `supersedesId`, as `amend`
  does, and the successor may hold what it held. (#498)

- **The node no longer issues an authority role under another spelling, and no
  longer accepts any category as the lawful basis of a destruction.**
  *(Breaking for a caller that issued such a role, or sent another category.)*
  `POST /credentials` refused the three authority roles by their typed names and
  issued `{"custom": "market-surveillance"}`, a role that reads like one, as a
  legitimate-interest credential. A custom role whose name is an authority
  role's, or the start of one's, is now refused with `422`; case, `-`, `_` and
  spaces are ignored, and a name that merely shares a word (`customs-broker`)
  still issues. `POST /dpp/{id}/eol` accepted any derogation category on a
  destruction and left the passport `Deactivated`, which is terminal, with that
  string as its lawful basis. The category must now be a point of Art. 2 of
  Delegated Regulation (EU) 2026/296, by the names core gives them (for example
  `dangerousProduct`), or the request is refused with `422` before anything is
  written.

  **Migration:** name a custom role so that it neither equals nor starts an
  authority role's name; an authority's standing is conferred by its member
  state, not by this node. Send a destruction's derogation category as one of the
  Art. 2 names. (#604)

- **The local admin credential is refused from another origin.** *(Breaking for
  a browser page that sends the local admin credential.)* A state change arriving
  with a cross-origin `Origin` header and a Basic credential is refused before the
  credential is read. Bearer keys are unaffected.

  **Migration:** call state-changing routes from a page with an API key, or from
  the CLI, which sends no `Origin`. (#576)

- **Imports need a write-scoped key.** *(Breaking for an import made with a
  read-scoped key.)* A read-only key is refused with `403` before any job or
  report is recorded.

  **Migration:** import with a write- or admin-scoped key. (#576)

- **`odal` sends no credential over plain HTTP to a remote host.** *(Breaking for
  a profile that points at a remote node over `http://`.)* An API key, and the
  admin password that `odal bootstrap` and guided setup send, go only over HTTPS,
  or over plain HTTP to `localhost`, `127.0.0.1` or `[::1]`. Anything else is
  refused before a request is made.

  **Migration:** point the profile at the node's `https://` address, or run the
  command on the node's own host. (#576)

### Added

- **The resolver describes itself at `/.well-known/gs1resolver`, decompresses an
  EPC binary link, and its record against the GS1 Conformant Resolver Standard is
  written down.** The standard (release 1.2.1) asks for a description file served
  from that path, valid against GS1's schema, that lists the primary keys the
  resolver supports: it lists the GTIN (`01`) and no other. A compressed link
  whose last segment is `eh` and hexadecimal, or `ex` and URI-safe base 64, holds
  an EPC binary string; SGTIN-96 and SGTIN-198 are decoded and resolve like the
  label they stand for, and the linkset names the uncompressed link. A trailing
  slash on a Digital Link is tolerated, `OPTIONS` is answered, and every response
  carries CORS headers. All 25 criteria of the standard's section 5 are assessed
  in `docs/architecture/GS1_RESOLVER_CONFORMANCE.md`, with tests in
  `crates/dpp-resolver/tests/gs1_conformance.rs` for every criterion except 3
  (TLS, met by deployment), and the standards register has
  its first row for a non-IETF standard. **Conformance is not claimed:** SGTIN+,
  DSGTIN+, SGTIN++ and DSGTIN++, and every EPC scheme for a key the resolver does
  not serve, are not decoded, and the register says so. (#477)

- **An authenticated node health route reports what an operator pages on.**
  `GET /vault/api/v1/node/health` returns `signals`, the outcomes of the node's
  own work that leave no other trace, and the registry-sync outbox's pending,
  submitted, stalled and rejected counts. Two signals so far: `signing` (signing
  a passport at publish) and `rulesetLoad` (loading the ruleset from its
  channel; a failure is a channel that could not be read or a bundle that was
  refused). Each reports `failing`, whether its latest outcome was a failure,
  which is the field to alarm on; `failures`, a count that never resets; and
  `lastFailedAt` and `lastSucceededAt`. They are kept in the database
  (`odal.node_signal`) and survive a restart; the Prometheus counters on
  `/metrics` still reset on one. A monitor that cannot scrape `/metrics` can read
  the route with an API key, and the unauthenticated `/health` still answers
  liveness only. A load that fails through `POST /vault/api/v1/ruleset/reload` is
  now counted on `ruleset_load_failures_total` too; before, only the boot load and
  the poller counted one. (#138, #590)

- **An authority or a person with a legitimate interest can read the passport
  as it stood at a past moment.** EN 18221:2026 clause 4.2 expects the version of
  a passport at a past moment to be retrievable by authenticated, authorised
  actors, and the archive was read only through the operator's API key, which
  these readers deliberately do not hold. `GET /vault/credential/dpp/{dppId}`
  now takes `?asOf=<RFC 3339>` and serves the version that was current then, as
  the payload that reader's audience's publish-time proof covers, with that proof
  attached and `disclosureSet` naming the classes: byte for byte what the same
  credential was given live before the change, and verifiable against the
  operator's key. A published passport's views are frozen when it is signed, so
  a version carries exactly the classes it was published with. A moment after the
  last change is answered by the live record, one before the passport existed is
  `404` and one in the future `422`; a moment it was a draft is `404` and one it
  was suspended `410`, as on a live read. Every version served is recorded to the
  audit trail with the instant asked for (`asOf`) and the archived version that
  answered (`archivedVersionId`).

  **Anonymous readers do not get a past version.** Without a credential, or with
  one that grants nothing beyond the public view on that passport, `asOf` is
  `401` and `403` rather than the public view the route answers everything else
  with. The public proof is frozen at publish, so it is the same bytes for every
  version of a published passport: serving it for a past instant would answer a
  question about the past with the present passport, and open an unauthenticated
  way to read when a record was published. A node that cannot verify credentials
  answers `401` too, and says so.

  **A moment is answered the same way whenever it is asked**, here and on the
  operator's `GET /vault/api/v1/dpp/{dppId}/versions?asOf=`. A change stamps the
  version it replaces inside its transaction, and the version is visible only
  once that commits, so a moment between the two was answered with the record
  before the change and, asked again, with the record after it; and the live
  record and the version were two reads a change could fall between. Both are
  now read together under the passport's lock, after any change in progress
  commits, and "the future" is measured by the database's clock, which stamps
  the versions: a moment past it is `422` on both routes, where the operator's
  route answered it as covered by the live record. (#470)

- **A lost submission handle is found again.** A replayed idempotency key is
  answered with the conflict and not the submission, so a node whose first
  attempt got through and whose record of the answer was lost, by a crash
  between the `POST` and the row write or a failed write, held a `submitted` row
  it could never poll. The drain now calls `dpp-core` 0.23.0's
  `find_submission`, which reads the dashboard and matches the passport by the
  unique product identifier it was submitted under, the one thing the registry
  reports each passport against, and answers with the handle and the ruling
  together, so a recovered passport is registered in the same pass. It does not
  guess: an identifier is not unique to a passport, since a successor can be
  submitted under its predecessor's, so more than one submission reporting it is
  `Ambiguous`, listed for a person, and a task still being checked reports no
  passport, so not finding one while any is on the list is never read as the
  registry holding none, and a single match is taken only from a search that
  read every task. A row that is not found is backed off and counted as an
  attempt, so it reaches the stalled count instead of sorting to the head of the
  queue, and so is one whose recovered handle could not be written down.
  A finished task's result is kept in a bounded cache once it refuses or names
  every registration, because the lookup repeats every pass; one that does not
  yet is read again. A task the list shows twice is one candidate. (#484)

- **A registration waiting for a person says why, and a person can settle it.**
  The drain recovers a lost submission handle itself where it can, and leaves
  three cases alone because choosing would give a passport another passport's
  registration: several submissions report its identifier, none could be placed,
  and an adapter that cannot look a submission up. Such a row stayed `submitted`
  and said nothing: the candidates and the reason were in a log, and nothing
  could record the right handle.

  *The reason is on the row.* `message` now holds why the row is waiting, and
  `GET /vault/api/v1/dpp/{dppId}/registry` shows it: the candidates of an
  ambiguous lookup, that the handle was not found and whether all of the task list
  was read, or a submission state this node has no name for.
  `mark_submitted` still clears it; a new `mark_submitted_noting` backs the row off
  and counts the attempt as it does, and keeps the message.

  *A person can record the handle.* `POST /vault/api/v1/dpp/{dppId}/registry/handle`
  (admin scope; `odal registry handle <passport-id> <correlation-id>`) takes the
  correlation identifier read off the registry's own interface. It does not take
  the operator's word for it: the submission it names is read back from the
  registry through `dpp-core` 0.23.0's `confirm_submission`, and the request is
  refused with `422` unless that submission reports the unique product identifier
  this passport was submitted under. The refusal says what the registry did show:
  another passport's identifier, none, a submission still being checked, or no
  such handle among the tasks read. It writes only to a `submitted` row that
  holds no handle, in one conditional statement, so a handle the registry gave is
  never overwritten (`409`) and a row already ruled on is not touched. The
  attempts start again, so the row stops reading as stalled while the new poll
  runs. The ruling is not applied by the route: the drain applies it on its next
  pass, which keeps what a registration, a refusal or an unnamed state does to a
  row in one place. Recording the same handle again is a `200` that changes
  nothing, so a retry after a lost response does not fail on its own success. The
  write is audited as `registry_handle_recorded`, with who recorded which handle
  and what the registry reported (migration `0045` admits the action). (#487)

- **A registration the registry never accepted can be abandoned, once the
  registry is shown to hold nothing for it.** A `pending` row is retried with
  backoff for as long as the passport stays published, so a payload the registry
  refuses every time, or a product withdrawn before it was ever registered, kept
  the queue asking forever and left a database edit as the only way off it.
  `POST /vault/api/v1/dpp/{dppId}/registry/abandon` (admin scope;
  `odal registry abandon <passport-id> --reason "…"`) ends the row as the new
  `abandoned` status.

  *The danger is what it can be wrong about.* A `pending` row whose first attempt
  got through and whose reply was lost looks exactly like one that never did, and
  abandoning it would leave a registration the registry may grant that the node
  believes it dropped. So the route does not take the operator's word for it: it
  reads the registry's task list through `find_submission`, and refuses unless
  **all** of it was read and none of it reports the unique product identifier the
  passport was submitted under. A submission the registry does hold is a `409`
  naming its correlation identifier or its candidates. A list too long to read in
  full, a task still being checked, and an adapter that cannot look are each a
  `422`, because none of them shows the registry to hold nothing.

  *It cannot race the drain.* The write is one conditional statement that takes a
  row only while it is `pending`, has been tried at least once, and is backed off
  (`next_attempt_at` in the future). A row being attempted is still due, and only
  a finished attempt pushes it out, so an abandon cannot land between the drain
  reading a row and submitting it. And nothing the drain writes can move a row out
  of `abandoned`: its updates carry `status <> 'abandoned'`, and the due set never
  offered it.

  *What it ends.* The queue row, not the passport: the passport stays published,
  the rollup counts the registration as `abandoned` (and the
  `registry_outbox_abandoned` gauge) so it is not read as still owed, and it
  stops counting as stalled. Publishing the passport again, or re-activating a
  suspended one, queues it afresh, as it does a rejected one. A reason is
  required and kept on the row; the write is audited as `registry_abandoned` with
  who, why, how many attempts, and what the row had been saying. Abandoning an
  already-abandoned row is a `200` that changes nothing. Migration `0046` admits
  the status and the action. (#489)

- **This node issues category-scoped credentials.** `POST /api/v1/credentials`
  accepts `productCategories`, so an operator that places both EV and LMT
  batteries can vouch for a repairer of one and not the other. Until now every
  credential minted here covered whole product groups. The read route already
  enforced a category list; issuance never set one. A list that cannot work as
  written is refused with `422` before anything is signed; minted, it would be
  found by its holder, from reads that come back public. A list needs
  `productGroups`. Each value must be one a named group's passports can state.
  Each named group must admit at least one of the values. The legal values come
  from `dpp-core` 0.23.0's `ProductGroup::product_category_values`, read from
  each group's current schema, so this node lists no vocabulary of its own.
  `odal credential issue` gains `--product-categories`. (#502)

- **A credential served only the public view is told why.** `GET
  /credential/dpp/{dppId}` answers a valid credential that does not cover the
  passport with a `200` and the public view, and now adds
  `X-DPP-Credential-Out-Of-Scope`: `product-group`, `product-category`, or
  `no-product-category` when the credential names categories and the
  passport's group states none. Until now a credential for the wrong group and
  one for the wrong category looked the same to its holder. The reason is a
  header because the body is the public view byte for byte, the payload its
  proof signs. The group is checked first, so a credential missing both is
  reported for the group. CORS exposes the header to browser clients. The
  route's description now states the whole scope rule: both axes are checked,
  out of scope is a `200` and never a `401`, and the read is still audited.
  `VerifiedCredential::audience_for` returns `Result<Audience, OutOfScope>`.
  (#502)

### Changed

- **The node and resolver images are hardened.** No file in either image keeps a
  setuid or setgid bit, `apt` and `dpkg` are removed (`/var/lib/dpkg/status`
  stays, so a vulnerability scan still lists the Debian packages), the `odal`
  service user's home is `/nonexistent`, and the binaries are built without a
  symbol table: the resolver's shrinks from 18.9 MB to 14.6 MB, and its
  `cargo auditable` dependency graph survives. A panic still prints its message
  and source location; a backtrace no longer names the functions. The hardened
  node image was checked healthy as uid 1000 with a read-only root filesystem.
  CI's image job now fails if any of these is lost. (#602)

- **The vault's registry rollup counts a row as stalled at the node's threshold
  of eight attempts, not five.** `GET /vault/api/v1/registry`, and the `stalled`
  flags on a passport's registry view, reported a registration or a transfer
  notification stalled from its fifth attempt, while the node's gauges and alarms
  waited for the eighth. The two now agree on one constant. A row with five to
  seven attempts is no longer reported as stalled, so the rollup's `stalled`
  counts can fall. (#589)

- **The registry's task list is asked for newest first, and read from the front
  once the first page shows it came back that way.** The adapter read a long list
  from both ends because the registry's order was not known: a task just
  submitted is at the front of a newest-first list and at the back of an
  oldest-first one. The registry's own client was read again on 2026-10-20 and
  sends `sort` as `submittedAt,desc` on every read, so the adapter now sends the
  same, `dpp-core` 0.23.0's `TASKS_SORT_NEWEST_FIRST`.

  *What was asked for is not trusted.* The first page's `submittedAt` times are
  read, and the list is treated as newest first only when at least two are
  readable, none is newer than the one before it, and at least one is strictly
  older. Then a long list is read from the front, all twenty pages, which reaches
  twice as far into the recent past as splitting the budget with the back did,
  and the back is never asked for. Anything else (a registry that ignored the
  sort, a page too short to compare, equal times, a time that is not an RFC 3339
  time, a run that is not monotonic) leaves the order unknown and the list is
  read from both ends, as before. A list that fits the cap is read in full
  whichever way it came.

  Nothing about what a search *covers* changes: a long list is still never
  reported as read in full. (#490)

### Fixed

- **`odal profile create --force` removes a profile's API key when its vault URL
  changes.** The credentials store is keyed by profile name, and overwriting a
  profile replaced its URLs and kept its key, so a profile re-pointed at another
  node sent the previous node's key with its next request. The key is now kept
  only when the normalised vault URL stays the same. Otherwise it is removed
  before the profile is written, and the command says so and names
  `odal key use`. The check compares URLs: a different node answering at the
  same URL still receives the key. Creating a profile also removes a key left
  under its name with no profile, since nothing says which URL it was used
  with. (#612)

- **An XLSX import no longer copies a shared string into every cell before its
  byte budget is checked.** The importer read the first worksheet with calamine's
  `worksheet_range`, which gives every cell its own copy of a shared string and
  builds the whole range before the retained-bytes budget is counted. A workbook
  could pass every pre-scan check (100,000 cells in one column, one 32 KiB shared
  string, a small decompressed size) and still allocate about 3 GiB before the
  budget refused it, for any caller holding a write-scoped key. Cells are now read
  through the borrowed range, so a string is counted before it is copied, and that
  workbook is refused having allocated a fraction of that. The header row is
  counted the same way: a row of header cells naming one large string was copied
  per cell before any count, and a workbook with no data rows was never checked at
  all. A normal workbook parses as before. (#605)

- **CLI: seven defects an end-to-end run found, and five documentation gaps.**
  - `odal verify` reads the file `odal passport evidence -o` writes: it was the
    stored record, which the node's verify route refused ("unknown field
    `actor`"). A file holding the record is now verified as the dossier in it.
  - `odal passport validate` takes its verdict on a stored draft's
    product-group data from core's `validate_product_group_data`, the first
    step of the publish gate, instead of its own list of required fields. The
    list demanded `co2ePerUnitKg` of a battery, which the node does not, so a
    draft that publishes exited 1.
  - `odal passport import --product-group <key>` imports a CSV that has no
    `productGroup` column, which is what `odal template` writes. A flag that
    disagrees with the file's own column is refused.
  - A node that does not answer is reported one way by every command: `could
    not reach the node at <origin> (<reason>)`, in place of the HTTP library's
    own error from `whoami` and a bare "unreachable" from `status`. It suggests
    `odal up` only when the profile names a node on this machine.
  - `odal passport list | head -n 1` exits quietly when the reader closes the
    pipe, with status 141 as a writer whose reader has gone does, instead of
    panicking with exit code 101. A command cut short that way never exits 0.
    `key create --use` saves the new key before it prints the secret.
  - Registering a facility under a GLN with a wrong check digit is refused in
    words (the node's `422`), not as `InvalidCheckDigit { .. }`.
  - `odal key create --scope read|write|admin` mints the scope asked for. Without
    it the key is still an admin key, now stated in `--help`, and the request
    carries the scope instead of leaving it to the node.
  - Documented: `publish` publishes a suspended passport again; `webhook remove`
    leaves the subscription listed as inactive; `retire` is refused until the
    product group's retention period has passed, which `--retention-policy-days`
    does not change; `verify` proves consistency with the dossier's embedded DID
    document, not that it is the issuer's current one; `--status` lists all six
    statuses. (#603)

- **A published passport is signed with the compliance determination of the
  content it is published with.** A draft was signed with the determination
  computed when it was created: `PUT /dpp/{id}` recomputed one in memory and
  never stored it, and publish computed one for its violation gate and dropped
  it. So a draft created with one `productGroupData`, edited and then published
  carried the violations, warnings and receipt of data it no longer had, and so
  did one published after a ruleset reload. Publish now computes the
  determination once, over the content it signs, and that one value is judged by
  the gate, covered by the signatures and stored. Where the computation fails and
  no obligation is live (nothing registered to evaluate the product group, or an
  evaluator that cannot assess the data) the passport is published with no
  determination, not the earlier one. A draft stores the determination of the
  content it holds at every `PUT`, or none when it cannot be made, in the same
  statement as the edit. A stored determination could not be replaced by none
  before: the update merged the document over the stored one, which kept a key
  the passport no longer carried, and `assessed_at` and `ruleset_version` were
  kept on their old values; both now follow the passport. A re-publish keeps the
  determination its first publish stored, since a published passport's content
  is frozen and its determination with it. (#598)

- **A draft retired without being published gives its carrier serial back.** A
  draft holds the serial it was created with, so that two creates under one GTIN
  cannot both attribute it. `retire` is how an operator gives up on a draft, but
  one retired that way kept the serial for ever: creating a passport with the
  same GTIN and `carrierSerial` answered `409`, and so did the dry run
  (`POST /vault/api/v1/dpp/validate`), with advice a draft that never published
  cannot follow, to declare a successor with `supersedesId`. Create, the dry run
  and the publish-time check now count such a draft as holding nothing. A draft
  still holds its serial, and so does a passport that was published and then
  retired, since the product its label was printed on is still out there.
  (#583)

- **Two transfer steps that overlap no longer overwrite each other's chain.** A
  passport's transfer chain was read, changed in memory and written back whole,
  with a signature in between, and the write had no condition. Two initiations
  started together on one published passport both found nothing pending and both
  signed a handover; the second write replaced the first, so both callers got a
  record, both left an audit entry and a `dpp.passport.transferred` event, and
  the chain held one. An accept, a reject or a cancel racing another step on the
  same chain lost an update the same way. Each write now names the revision of
  the chain row it read (`odal.passport_transfer.revision`, migration `0047`) and
  is refused when the row has moved on: the request that loses answers `422`,
  writes nothing, and can be sent again, and the chain keeps the step that won. A
  trigger moves the revision on every update, so a node still running the
  previous release beside this one, whose upsert never names the column, cannot
  write a chain under a step that read the old one. A chain stored before this
  release starts at revision 0. (#535)

- **A draft retired without ever being published answers `404` on its public
  read, not `500`.** Core allows `Draft → Retired`, and `retire` applies the
  retention guard only to a passport that has a `published_at`, so an operator
  can close a draft that will never publish. `serves_publicly` decided from the
  status alone and served every `Retired` passport, on the reasoning that the
  status is reachable only after a publish's retention period. That draft has no
  `publicJwsSignature`, so `GET /vault/public/dpp/{dppId}` failed closed on it
  and answered `500`, where a draft that was never retired answers `404`; the
  resolver's `/dpp/{dppId}` reads the same route. `serves_publicly` now takes
  the passport, and a retired one with no `publishedAt` is not served. The
  continuity tier's snapshot drain decides through it too, so it removes such a
  snapshot instead of failing to build one on every pass.

  `GET /vault/public/dpp/by-gtin/{gtin}` answered `500` for it as well, and a
  closed draft broke more than its own label. Label resolution skipped drafts
  but read a retired one as a current passport, so beside a live passport under
  the same GTIN (which create allows) it made the label name two records that
  are not one amendment chain, and the lookup refused to choose: the live
  passport's label answered `500` for as long as the closed draft existed. A
  record that was never published, a draft or a retired draft, now answers no
  label. A retired passport that was published is unchanged and still serves its
  signed view. (#570)

- **`odal bootstrap` names the admin credential when the node refuses it.** A
  wrong `ADMIN_USERNAME` or `ADMIN_PASSWORD` was reported as the node being
  unreachable, with the refusal printed only under `Caused by:`. A `401` or
  `403` from the node's state read now says to check both variables against the
  node's, and a node that does not answer is still reported as unreachable.
  (#572)

- **An archived version is the passport as it was stored.** Every change to a
  passport archives the version it replaces (EN 18221 clause 4.2), and the
  archive was taken from a reading of the passport rather than the stored
  record. Every read upcasts through `dpp-core`'s lens chain, which since core
  0.22.0 reads a stored `productGroupData.gtin` as a `productIdentifier`, so a
  version archived from a passport stored before that upgrade held a shape it
  was never published in. The passport store now copies the stored document
  into the archive under the row lock, in the transaction of the change, for
  every writer: the repository, the state-change log, and the registry outbox's
  publish, which a service with no state-change log uses and which archived
  nothing. A refused change now leaves no version behind, where it used to leave
  one identical to the live record. `GET /vault/api/v1/dpp/{dppId}/versions`
  serves such a version in its stored shape. Its `supersededAt` is the
  database's clock once the change holds the lock, where it was the clock of the
  process that made the change, so versions order as their changes did whichever
  process made them. (#571)

- **An API key's idempotent replays belong to that key.** Every Bearer key used to
  share one replay namespace, so a read-scoped key could replay an administrator's
  cached response. Retries made with a rotated key now re-execute. A retry, sent
  after the upgrade, of a request that completed before it also runs again once,
  whether it was made with an API key or with the local admin credential: replays
  are now keyed `key:<id>` or `user:<id>`, the earlier record sits under the bare
  user id, and it is not consulted, so that no credential can be answered with
  another's response. Such records expire 24 hours after they were written. (#576)

- **Seal and trust checks.** A seal must cover the dossier's own full view, a CA
  path must pass through certificates that may sign certificates, the list of
  trusted lists is verified before its pointers are used, and a verified copy older
  than 14 days is reported unchecked. (#576)

- **Guarded outbound requests** disable system proxies, refuse redirects for
  address literals, and refuse 198.18.0.0/15. Status lists are fetched through the
  pinned helper. (#576)

- **Plugin artifacts** are verified and loaded from the same bytes, and a guest's
  log text is escaped in the host's log output. (#576)

- **Dossier and tree verification** refuse a URI that is referenced with two
  different pins, and a node listing more than 256 children. (#576)

- **Command-line and script hardening:** verify and import take only well-formed
  identifiers and keys, the credential file and exports are owner-only from creation,
  and terminal output is stripped of control characters. The refusal of plain HTTP
  to a remote host is under **Breaking**. (#576)

- **The guided setup, pointing a profile at this machine's node,** clears the
  credential the previous node issued, so the next request does not send it to a
  node that never issued it. (#576)

- **A workbook's namespace-prefixed cells** are measured with the same dense-range
  check as unprefixed ones, and a declared shared-string count is capped. (#576)

- **A draft is published under the operator's primary identifier as it stands
  at publish.** It kept the one stamped when it was created, and an amendment's
  successor the one its predecessor was signed with. So an operator that changed
  its primary, as moving off a VAT number requires, went on publishing under the
  old one, and a registration built from a value the primary no longer had named
  no scheme, which the registry was bound to refuse. A draft is not signed yet
  and create takes no identifier, so nothing an operator chose is overwritten. A
  re-publish keeps the identifier the passport was signed with. (#561)

- **The core candidate run checks the plugin SDK ABI against the candidate's
  SDK.** `.cargo/config.toml.example`, which `just core-local` and the run
  apply, did not patch `dpp-plugin-sdk`, which only the ABI guest uses. So the
  guest resolved the published SDK, and the run checked that one while 0.15.0's
  notes said it checked the candidate's, until a guest pinned to an unpublished
  release could not resolve at all. The override now patches it. (#561)

- **A registration or transfer notification the adapter refuses before sending
  is rejected, not retried for ever.** Both registry drains read every error as
  transient, so a payload the adapter's own checks refused backed off and was
  tried again with no end. It can never pass: a registration's payload is fixed
  when the passport is published, and a notification's when the transfer is
  accepted. Such a row is now marked rejected, with the reason, as a corrupt
  payload already was; if that write fails, the row backs off rather than being
  checked again on every pass. Only the adapter's checks report a `Validation`
  error; a registry that cannot be reached, or that answers with a failure, is
  still retried. (#562, #561)

- **A transfer notification is sent under a stable key, and only an answer that
  says the registry took it closes it.** `dpp-core` 0.23.0's registry port
  answers a transfer notification with a `TransferReport`, whether the registry
  took it, rather than a record's status. The notification now carries the
  transfer's own identifier as its `Idempotency-Key`, which is what makes sending
  it again the same notification: a reply that is still processing, or a state
  this node has no name for, keeps it open and sends it again, and a conflict
  naming the replayed key is read as already held and closes it. That answer says
  the registry holds the notification, not that it applied the handover, and no
  route to ask has been seen. A refusal is recorded with the registry's reasons.
  Before, a reply reporting the record suspended or deactivated closed the row as
  notified. The transfer route's reply is unobserved, so only `registered` is read
  as an acceptance. (#561)

- **The resolver's JSON-LD defines a term for every product group field.** It
  carries `dpp-core` 0.23.0's context, so a JSON-LD processor no longer drops a
  product group's data when it expands the document. The context names withheld
  fields too, as terms; their values are not served, and the tests that scan the
  body for a withheld field now read it without its `@context`. (#561)

- **A submission past the first thousand tasks on the dashboard is found.** The
  dashboard's task list was read from the front for twenty pages, so once an
  operator had more than a thousand tasks a new submission on an oldest-first
  list was never found and was polled forever. The first page says how long the
  list is (`totalElements`), and a longer one is read from the front when the
  first page shows it came back newest first (see **Changed**), and otherwise
  from both ends, interleaved. A search that ran out says so instead of
  reporting the registry as still working. (#484)

- **An access credential that fails authentication is told which of seven
  things to fix:** a token that is not a compact JWS, no key for its `kid`, a
  signature that does not verify, a header or signature that cannot be read, a
  token not typed as a VC-JWT, a payload that is not a credential, or an issuer
  other than its document's. They read the same before, so an issuer whose
  tooling had not yet set `typ` was sent to debug a sound signature. The
  presenter's own `kid` and issuer are not echoed. A bad signature keeps its old
  sentence. (#484)

## [0.15.0] - 2026-11-03

### Breaking

- **`dpp-core` 0.22.0: a key is named by its own thumbprint, and a token
  signed before this release no longer verifies.** Verification methods were
  named by position, so after a rotation `#key-1` named a different key. They are
  now named by the key's RFC 7638 thumbprint in RFC 9278 URI form, and every
  signature carries the absolute URL of the method that made it as its `kid`.
  The DID document is `JsonWebKey` with the Controlled Identifiers context, and
  a token that names no key is refused rather than checked against a default.

  **Migration:** sign again what can be signed again: snapshot proofs, access
  credentials and signed ruleset bundles. The proof of a passport that is
  already published is frozen with the record and cannot be re-signed. It no
  longer verifies, and the resolver answers that passport's own URL with `409`:
  a proof whose `kid` the operator's document does not name is unverifiable for
  good, not unreachable. `amend` issues a successor signed under the new naming,
  and the product's label resolves to it.
  `POST /internal/keys/rotate` now answers `new_key_id` as
  `did:web:…#urn:ietf:params:oauth:jwk-thumbprint:sha-256:…` instead of
  `…#key-1`, and a reader of the DID document finds the current key at
  `authentication[0]`. The demo dossiers are
  regenerated.

- **`dpp-core` 0.22.0: an access credential is typed as a VC-JWT.** The
  `X-DPP-Credential` verifier now goes through core's
  `authenticate_access_credential`, which requires `typ: vc+jwt` and `cty: vc`
  and binds the credential to the issuer document it was checked against. A
  signature of the issuer's key that is not typed as a credential, such as a
  passport proof, no longer passes for one. Credentials issued before this
  release must be issued again.

- **`dpp-core` 0.22.0: a submission to the EU registry is acknowledged with a
  correlation identifier, and the registration identifier comes later.** The
  registry accepts a submission for checking and rules on it afterwards, and
  only a successful ruling generates the registration identifier (IR (EU)
  2026/1778 Art. 8(7) and 8(8)). The adapter used to treat the answer to the
  `POST` as a registration and polled by this node's passport id, a value the
  registry never received. `register` now returns the correlation identifier,
  and `check_submission` finds the submission's task on the registry's
  dashboard and reads its result; `check_status` and `notify_transfer` take the
  registration identifier.

  The outbox row's `registry_id` holds the correlation identifier while the row
  is `submitted` and the registration identifier once it is `registered`, so a
  transfer notification waits for `registered` and never sends a correlation
  identifier as a record id. A submission the registry already holds, answered
  to a replayed idempotency key, carries no handle: the row stays `submitted`
  and is not polled until the identifier is recovered. A state the node has no
  name for keeps the poll going and is never read as a refusal. The drain no
  longer reports a `deactivated` outcome, because a submission's ruling is not
  a record's state.

  An item-level registration is made under the serial the carrier prints, and
  carries its batch, where it used to name the item by the passport's own id.

- **`dpp-core` 0.22.0: the battery rules follow the Commission's guidance
  v2.0.** `co2ePerUnitKg` is optional, and it and the four recycled-content
  shares are not applicable to electric-vehicle, LMT and industrial batteries.
  The battery import template stops asking for them, `co2ePerUnitKg` is an
  optional import column, the demo passports and the demo dossier drop them,
  and the mandatory-field counts quoted in the API description are now 41, 40
  and 33.

- **`POST /dpp/{dppId}/archive` is now `POST /dpp/{dppId}/retire`, the status it
  sets is `"retired"`, and the event it emits is `dpp.passport.retired`.**
  *(Breaking across six surfaces: the route, the `retireDpp` operationId, the
  `PassportStatus` wire value, the event subject, `trustMode.archive` →
  `trustMode.backup` on `GET /node/state`, and `odal passport archive` →
  `odal passport retire`. `"archived"` is **refused** on input, not aliased.)*

  **Migration:** call `/retire` instead of `/archive`; expect `"retired"`
  wherever you matched `"archived"`; resubscribe webhooks and NATS consumers
  filtering `dpp.passport.archived`; rename `ARCHIVE_S3_*` to `BACKUP_S3_*`.
  Migration `0041_retired_status.sql` rewrites stored statuses on upgrade.

  **Why.** The word named three different things here. **EN 18221:2026 clause
  4.2** — one of the six standards cited by Commission Implementing Decision (EU)
  2026/1736 — uses "archiving" for the retention of historical versions of a
  passport that is **still live**, which this node does in `passport_version`
  and serves at `GET /dpp/{dppId}/versions`. A terminal lifecycle status is not
  that, and neither is the **ESPR Art. 10(4)** back-up copy held by an
  **Art. 2(32)** independent provider. While all three wore the word, anyone
  mapping this system onto EN 18221 by name ticked a box that was not ticked —
  which is how the clause 4.2 gap survived unnoticed: the name looked taken.

  *Different*, not unrelated, and the difference matters when reading the
  back-up: clause 4.2 expects archived versions to be held by the back-up
  provider **as well as** by this node, so a provider is not exempt from the
  clause. What separates the two here is shape — `BackupCopyPort` carries one
  copy per passport and no series at all — so no arrangement with a provider
  wires `passport_version` for us, and nothing here should be read as saying a
  provider owes no history.

  **Nothing was removed.** Archiving keeps the word and now means only what the
  standard means by it. The status is `retired`; the Art. 10(4) copy is the
  back-up copy. `scripts/vocabulary-check.sh`, in `just check`, refuses any new
  route path, `api/paths/` file or event subject containing "archiv".

  **The audit trail is not rewritten.** `action`, `prevStatus` and `newStatus`
  are inside the hash chain, so `0041` only *widens* `passport_audit`'s CHECK —
  `retired` is added and `archived` stays legal. An entry saying `archived`
  records a transition performed while that was the word, and editing it would
  make every later entry read as tampered.

  Pins dpp-core **0.21.0**, which carries the status rename and renames the
  back-up port with it (`ports::archive::ArchivePort` → `ports::backup::BackupCopyPort`,
  plus `ArchiveReceipt`/`ArchiveStatus`/`ArchiveVerification`/`GhostArchive`).

- **A production or sandbox node refuses `ALLOW_UNSIGNED_PLUGINS=true`.**
  *(Breaking: a node started with `NODE_PROFILE=production` or
  `NODE_PROFILE=sandbox` and that variable set to `true` no longer boots.
  Remove the variable and set `PLUGIN_SIGNING_KEY` to the plugin publisher's
  Ed25519 public key.)* The variable was documented as development-only — in
  the node's own refusal message, the loader's warning and `.env.example` — and
  nothing enforced it: a production node with it set loaded unsigned Wasm,
  which can forge a `Compliant` determination. The refusal names both settings.
  It holds whether or not a key is set and whether or not any plugin is
  present, because a set key leaves the flag one blanked variable away from
  taking effect: `PLUGIN_SIGNING_KEY=` reads as unset.

  Sandbox refuses it too. A sandbox node rehearses production against test
  authorities, and the plugin signing key is not one of them: it runs the same
  signed plugins production does, so admitting unsigned ones would leave
  signature verification as the one path the rehearsal never runs. Development
  is unchanged.

  **Unsigned plugins no longer count toward compliance trust.** A plugin loaded
  without signature verification now counts as no plugin when the node rates
  its `compliance` port, so a development node running unsigned builds reports
  `ghost` at boot and on `GET /vault/api/v1/node/state` where it reported
  `live`. `ghost` rather than `sandbox`, because `sandbox` means a real
  authority's test instance and no authority stands behind an unsigned file.
  Both enforcing profiles refuse `ghost`, so the tier would now stop an
  unsigned node booting there on its own, even without the check above.
  `LoadedPlugin::signature_verified()` records the fact where the loader
  establishes it.

- **Product group data carries a `productIdentifier`, not a `gtin`.**
  *(Breaking for every request and response body carrying `productGroupData`:
  `"gtin": "09506000134352"` is now
  `"productIdentifier": { "scheme": "gs1", "gtin": "09506000134352" }`.)*
  dpp-core 0.21.0 accepts any EN 18219 clause 5 scheme — a GS1 GTIN, an
  identification link (`scheme: identificationLink`, `url`) or a DID
  (`scheme: did`, `did`) — where it required a GTIN, and a GTIN needs GS1
  membership that the self-issuing schemes do not. Stored documents are not
  rewritten: a signed record cannot be, and a stored `productGroupData.gtin`
  still reads. The demo passports in `ops/demo/passports/` and
  `ops/demo/samples/` are migrated, and `odal passport validate` checks for
  `productIdentifier`.

  **`GET /vault/api/v1/dpp/by-identity` takes `identifier`, not `gtin`**, the
  identifier's value under whichever scheme issued it. `batteryPassportNumber`
  is no longer mandatory battery content (core 0.21.0). With core 0.22.0's
  guidance v2.0 (above), the mandatory set in this release is 41 fields for an
  EV battery, 40 for an LMT one and 33 for an industrial one.

- **The GS1 carrier follows the passport's stated level.** *(Breaking for
  anything that parses `qrCodeUrl`.)* A model-level passport prints
  `/01/{gtin}`, a batch-level one `/01/{gtin}/10/{batch}`, and an item-level one
  or one that states no level `/01/{gtin}/21/{serial}`. The lot is no longer
  printed beside a serial. A GTIN with AI 21 is a serialised GTIN, which GS1
  defines as one individual item, so a serial on a carrier printed on every
  unit of a model or batch gave all of them one "individual" identity. The
  serial is the passport's **carrier serial**, now served as `carrierSerial`
  where one was attributed; absent, it is derived from the passport id as
  before. Publish refuses a serial or lot GS1 would reject
  (`passport_publish_rejected_total{reason="carrier_invalid"}`) rather than
  printing it. A passport identified by a link or a DID gets the
  `{base}/dpp/{id}` carrier.

- **A registration is never queued with values the passport lacks.**
  *(Breaking: where the product group's passport obligation is live, publish
  answers `422` with reason `missing_registry_identity` for a passport with no
  product identifier, where it used to queue a registration the adapter then
  completed with an invented one.)* Core's
  `RegistrationRequest::from_published_passport` now names every missing field —
  the operator identifier, the facility, the carrier and the product
  identifier. Where the obligation is live the refusal comes before anything is
  persisted and the passport stays a draft; where it is not, the passport
  publishes with no registration and `GET /registry` counts it under
  `unregisteredPublished`. The EU-registry adapter registers the passport's
  own product identifier, where it used to scrape a GTIN out of the carrier URL
  and fall back to the internal passport id under an invented `passport_id`
  scheme; a queued registration without an identifier is refused rather than
  completed with one. The envelope carries core's `submission` array in place of
  a single `payload`.

- **The AAS door serves any passport with a product identifier.** A passport
  identified by a link or a DID used to answer `406` because it carried no
  GTIN; it now gets an AAS environment keyed on its own identifier. A passport
  with no identifier at all still answers `406`.

- **A node that serves its snapshots must name who hosts them.** *(Breaking: a
  node with `SNAPSHOT_PUBLIC_BASE_URL` set and `SNAPSHOT_PROVIDER_NAME` unset no
  longer boots. Set `SNAPSHOT_PROVIDER_NAME` to the legal name of whoever hosts
  the back-up, or unset the URL to declare no back-up link.)* dpp-core 0.21.0
  refuses a registration that declares a back-up link and names no digital
  product passport service provider, because ESPR Art. 10(4) makes the copy
  available *through* one. Publish set the link and never the provider, so every
  registration of a node serving its snapshots was refused and then retried
  hourly, which reads as a registry outage. The refusal now comes at boot, where
  the operator is looking, and the provider is declared on every registration,
  link or not.

  Only the name is required — Annex III(l) mandates no identifier scheme and none
  is assumed. `SNAPSHOT_PROVIDER_SCHEME` and `SNAPSHOT_PROVIDER_VALUE` (both or
  neither) and `SNAPSHOT_PROVIDER_COUNTRY` are optional, and are checked at boot
  with the registry's own rules rather than on the first registration.

- **`GET /vault/api/v1/seal`: `unsealedPublished` counts live passports only;
  retired, superseded and deactivated ones are `unsealedTerminal`.** The count
  and the repair sweep shared one condition that looked at no status, so a
  passport published unsealed and since retired stayed in the number for good,
  and an operator could not tell a live product from a record that ended last
  year. The two are now reported apart. The sweep still seals terminal
  passports, deliberately: they keep serving at their public URL, so a seal on
  one is a seal on something a verifier can fetch, and `unsealedTerminal` falls
  as the sweep works through them.

  **Migration:** a reader that took `unsealedPublished` to mean every unsealed
  published passport adds `unsealedTerminal` to get that figure back, which is
  always present. `SealOutbox::unsealed_published_count` is now
  `unsealed_published_counts` and returns both. `odal seal status` prints both.

- **A `NODE_PROFILE` that is not a profile refuses to start.** `Production`,
  `prod` and `production ` with a trailing space used to boot as
  `development`, the profile that allows stub trust ports and honours
  `ALLOW_UNSIGNED_PLUGINS=true`, so a mistyped production deployment ran the
  permissive profile without a word. The accepted values are exactly
  `development`, `sandbox` and `production`; the error quotes what it found.
  Unset and empty are unchanged and still mean `development`.
  `NodeProfile::from_env` now returns a `Result`, and `NodeProfile::parse` is
  the same check on a raw value.

  **Migration:** a deployment that sets `NODE_PROFILE` to anything else fixes the
  spelling, or unsets the variable to keep `development`.

- **A node runs at most two imports at once, and says `429` to a third.**
  Nothing bounded the number of concurrent imports, so each one fanned out
  `BATCH_CONCURRENCY` rows at the vault and held up to 5 MiB in memory.
  `IMPORT_MAX_CONCURRENT` (default 2, at least 1) is checked once the caller is
  authenticated and before the upload is read; an import that finds no free slot
  gets `429` with `Retry-After`, counted in
  `import_rejections_total{reason="busy"}`. A `429` is not recorded under an
  `Idempotency-Key`, so a retry with the same key runs. An import over 100 rows
  keeps its slot while its background job runs, so the `202` does not free it,
  and an upload that has not arrived after 120 seconds is refused with `400` and
  gives its slot back. An upload over 5 MiB is refused with `400` as it is read.
  A request that carries an `Idempotency-Key` is admitted the same way: its token
  is checked, its slot taken and its upload read, under the same deadline and
  size limit, before the idempotency layer sees the body. A keyed upload is
  therefore bounded as an unkeyed one is, and an import turned away never
  claims its key. Because admission runs first, a retry under a key is checked
  against the vault like any other import, so a revoked key can no longer fetch a
  stored import outcome, and the product group is looked up after the caller is
  authenticated: an unknown group answers `401` to a caller the vault does not
  recognise and `404` to one it does. This bounds imports, not request rates:
  set those at the proxy (the runbook says how the node and the proxy divide the
  work).

  **Migration:** a client that runs more imports at once than
  `IMPORT_MAX_CONCURRENT` allows (2 unless set) retries a `429` after its
  `Retry-After`, or the operator raises the limit. An upload has to arrive within
  120 seconds.

- **A field that can hold personal data is refused on the write that would store
  it unless the operator says what is held.** ESPR Art. 10(1)(e), Reg. (EU)
  2025/2509 Art. 20(10) and Reg. (EU) 2026/405 Art. 22(h) forbid storing customer
  personal data in a passport without consent, and a draft is stored. Create,
  every draft update and the draft an amendment builds now run core's
  `check_personal_data` before the write and answer `422` naming the field.
  `personalData` is accepted on create, patchable on a draft through
  `PUT /dpp/{dppId}` and `amend`, served back on the authenticated read, and
  frozen at publish. The schema marks the fields: battery
  `usageHistory.negativeEvents` and `usageHistory.operatingConditions[].note`,
  and textile `repairHistoryUrl`. This node never reads what a field says.

  **Migration:** a client that writes one of these fields adds an entry for it to
  `personalData`, keyed by the field's dotted path: `{"held": "nothing"}`, or
  `{"held": "outside", "lawfulBasis": …, "record": …}` when related personal data
  is kept in an erasable record outside the passport. `POST /dpp/validate`
  answers with the same `422`, so a body can be checked before it is sent.

### Added

- **A dpp-core release is tested against the engine before it is published.**
  A published crate cannot be taken back, and dpp-core cannot find out alone that
  a release breaks a node: it has no database and no passports an earlier release
  stored. The 0.15.0 upgrade defect came in through exactly such a repin.
  `.github/workflows/core-candidate.yml`, dispatched on the repin branch with a
  core commit, patches onto that commit and runs `just lint`, `just test` and
  `just test-integration`, including the upgrade from every captured release,
  and the plugin SDK ABI test against a guest built with the candidate's SDK.
  `docs/governance/RELEASE.md` gains *Repinning dpp-core*, which makes a green
  run a precondition of the core release. (#569)
- **Every pull request records itself in this file, or says why it does not.**
  Of the 81 pull requests merged between 0.14.0 and 0.15.0 that Dependabot did
  not open, two were cited here by number, so nothing could show that every
  merged change was described, or that every entry described a change that
  merged. A pull request now adds an entry under `[Unreleased]` citing its own
  number or an issue its body closes. A change that needs none carries the
  `no-changelog` label and a `No changelog: <reason>` line in its body.
  `.github/workflows/changelog.yml` enforces this and re-runs when a label
  changes, and `scripts/changelog-check.test.sh` proves each refusal in
  `just check`. (#568)
- **Onboarding a fresh node and upgrading from a release are tested on every
  pull request, with the real binaries.** Both were release checklist items done
  by hand, and the upgrade found a defect the day it was done (under **Fixed**:
  a passport published before an upgrade could not change status).
  `crates/dpp-node/tests/operator_paths.rs` starts the `dpp-node` binary the
  way a deployment does. One test onboards it with the `odal` binary:
  `bootstrap`, `whoami`, a facility and an operator identifier, a passport
  published with the minted key, and a second `bootstrap` refused. The other
  loads a database a real release wrote, boots this build over it so its
  migrations run, and requires every public view to come back byte for byte,
  every published passport to suspend, re-activate and amend, and none of the
  product group data they were signed over to change. The databases are
  captured from each tagged release's own binaries by
  `just capture-upgrade-fixture`, starting with 0.14.0, and a release pull
  request fails when the release before it has none. (#567)
- **The node serves its own DID document at the root, where `did:web`
  resolves.** The node signs as a pathless `did:web:<host>`, which the did:web
  method resolves to `https://<host>/.well-known/did.json`, and the document was
  served only at `/identity/.well-known/did.json`, so the node's own DID did not
  resolve without a proxy rewrite. `GET /.well-known/did.json` now serves it at
  the node root (`getRootDidDocument`), beside the existing path. (#518)
- **An import job says how it ended.** `dpp.import.completed` and
  `dpp.import.failed` were defined and never published, and every job ended
  `completed`, so an import that could not finish said nothing. An apply import
  now publishes `dpp.import.completed` when its batch finished, with `jobId`,
  `productGroup`, `totalRows` and the `created`, `updated` and `failedRows`
  counts, or `dpp.import.failed` with a `reason` when it could not. Such a job is
  marked `failed` with that reason, which `GET /imports/{jobId}` reports. (#531)

- **Bulk import and CSV templates reach `electronics` and `detergent`.** Both
  reasons recorded for leaving them out were wrong. Electronics'
  `productCategory` and `energyEfficiencyClass` already deserialise from a
  string in `dpp-domain`, so the row parses them with core's own types and a
  refused device type names core's accepted set. `EnergyEfficiencyClass`
  catches any unknown string as `Other`, which the schema then refuses, so the
  row refuses it first and says which row. Detergent `surfactants` is a JSON
  array in one cell, the convention textile's `fibreComposition` already
  taught, and is checked by core's `validate_surfactants`.

  `unsold-goods` is the one product group still out, because it is not a
  passport: an Art. 24 disclosure is recorded through the vault's own
  `unsold-goods` route, and importing it needs a different target and a
  document with a header section.

- **The records a `held: outside` statement names have a store of their own, and
  an admin credential can erase one.** A published passport is signed, frozen,
  archived and copied to the back-up provider, so personal data it is not
  required to carry is held in a record that can be erased instead, and a
  withdrawn consent (GDPR Art. 7(3)) obliges erasure (Art. 17(1)(b)). Core's
  `PersonalDataPort` is now implemented on PostgreSQL in its own table,
  `odal.personal_data_record` (migration 0043). It is not a column of the
  passport, and the archive of past versions, the audit chain, the snapshots, the
  outboxes and the back-up copy never see it. No route reads a record.

  `DELETE /vault/api/v1/personal-data/{record}` erases one and answers the
  receipt: the record, the passport and field it belonged to, and when it was
  erased. Erasing a record already erased answers the first receipt again, so a
  caller that lost the answer asks again. A record this node never held is `404`.
  It needs an admin credential, like every other route that removes something.
  It does not touch the passport or the statement in it, which keeps naming the
  record, so a reader learns that the record is gone rather than that it never
  existed. The store lists every record a passport has, erased ones included, so a
  record whose identifier was lost on the way back from `store` can still be
  found through the port.

  **What a tombstone keeps, and why it needs a basis.** Erasure drops the
  content and keeps the row: the identifier, the passport and field, and the
  instant. None of the content, but a passport identifier can relate to whoever
  owns the item, and information that can be linked to a person is personal data
  (GDPR Recital 26). So the tombstone is protected like the passport's
  individual-item data, and the operator needs a basis for keeping it. Showing
  that it erased (Art. 5(2)) is one. Nothing here deletes it, and the database
  role cannot. Erasure overwrites the content in place; the database's own
  write-ahead log, replicas and backups hold earlier row versions, and how long
  those live is the operator's retention.

  Not yet done: no route stores a record, so nothing in this node calls `store`
  or lists a passport's records. An operator who keeps records in this store
  writes them through the port.

  `POST /dpp/validate` now runs the checks create runs on the draft create would
  store: core's own invariants (`Passport::validate`), then the personal-data
  check. So it refuses a field with a value and no statement, and a battery whose
  two placing-on-market dates disagree, where it used to pass both. Because it
  now builds that draft, it also refuses a malformed `commodityCode`, which
  create refused and the preview passed. The erase route logs which credential
  erased a record, since the tombstone does not say.

- **The GS1 resolver accepts a consumer product variant (AI 22) and a
  third-party extension (AI 235).** A label printed elsewhere may carry either
  after its GTIN, and the resolver answered it with the router's own `404`
  before any lookup. The value takes no part in the lookup, because this node
  holds no record at either level, so the label resolves as it would without it.
  The node still never prints one. Five routes serve them:
  `/01/{gtin}/22/{variant}` with an optional lot and serial, and
  `/01/{gtin}/235/{extension}`, which stands alone because GS1 allows no
  qualifier after it.

  **Any other path under `/01/` is a `400`.** Qualifiers out of order, repeated,
  not ones a GTIN takes, or empty cannot be a Digital Link, and the resolver
  standard answers that with `400`, keeping `404` for a valid label it knows
  nothing about. Nothing is looked up. A path outside `/01/` that no route
  serves is still the plain `404`, and a wrong method on a served route is still
  `405`.

- **The audit renews archive timestamps that are due.** A `B-LTA` seal stays
  verifiable after its signing certificate expires because of its archive
  timestamp, and that timestamp's own authority certificate expires too. The
  audit already found the seals due; with `SEAL_TIMESTAMP_SOURCE` set it now
  **renews** them in the same pass — a new `archive-time-stamp-v3` over everything
  the seal carries, including the previous one, so the chain is unbroken. It costs
  a timestamp and not a seal, needs no key, and changes nothing else: the
  signature, its certificate, the covered digest and the signature timestamp are
  untouched. Off unless asked, and a seal renewed in a pass is not counted as due.

  Two sources, and no provider-specific code. `local` is this node's development
  authority, for exercising the whole path (refused at boot under
  `NODE_PROFILE=production`, since it can never be qualified). `rfc3161` is any
  authority speaking RFC 3161 over HTTP at `SEAL_TIMESTAMP_URL` — `https` only,
  no redirects, a capped answer, and the token's signature, imprint and **nonce**
  are checked before it is used. Core's `SealPort` is not extended: a renewal is a
  property of the stored bytes plus an authority, not of a sealing backend.

  **What is checked before anything is stored.** The returned token is verified as
  an archive timestamp *of this seal* by the same reader the audit uses, before the
  seal is touched; a stamp whose authority's certificate ends no later than the one
  it replaces is refused (a renewal that gains nothing would otherwise be bought
  again on every pass); an authority whose clock is more than ten minutes from this
  node's is refused; the renewed seal is read back and must say what was expected,
  with its signature covering the same digest and verifying exactly as before;
  and under `NODE_PROFILE=production` the authority must be one the held Trusted
  Lists name as a qualified timestamp authority when it stamped, so a node that
  holds no lists renews nothing rather than storing protection that only looks like
  protection.

  **The due set arrives as a wall** — every seal stamped under one authority
  certificate expires the same day — so at most 20 stamps are bought per audit
  pass, and a failure every seal would share (unreachable, refused, no gain, or a
  stamp that cannot be used, such as one from a clock that disagrees with the
  node's) pauses renewals for an hour. A seal that cannot be renewed at all is
  refused before any stamp is asked for, and does not count against the 20. The write is a compare-and-swap on the stored seal
  (`SealOutbox::replace_seal`), so a renewal made from a seal that was re-published
  or repaired in the meantime writes nothing. No outbox row is touched: a renewal
  buys no seal, and `sealed_digest` stays what the original was bought over.
  Counted on `seal_archival_renewal_total{outcome}`.

  **Found on the way: the timestamp reader could parse only what this crate's own
  writer made.** Three separate defects, none findable with a test double. `TSTInfo`
  stopped at `genTime` on the stated reasoning that trailing fields are ignored —
  DER decoding refuses them — and the serial was a `u64`, so a real token's 160-bit
  serial, `accuracy`, `nonce`, `tsa` name or fractional-second `genTime` made it
  unreadable; it now follows RFC 3161 §2.4.2 in full. A token's `messageDigest` and
  a signature timestamp's imprint were checked against SHA-256 alone, where real
  authorities sign with SHA-384 and SHA-512; both now hash under the algorithm the
  structure names. And a CMS signer may name only `rsaEncryption` and leave the hash
  to its `digestAlgorithm` (RFC 3370 §3.2), which the verifier answered with
  `Unknown OID` — so no RSA token from such a signer could verify. A real authority's
  clock can also read a second behind the machine that made the seal, so a renewal
  that stamps *before* the stamp it renews is now an explicit refusal.

  **Exercised against two real public authorities**, by hand: Sectigo (RSA,
  SHA-384) and FreeTSA (ECDSA P-384, SHA-512) both answer, their tokens verify, and
  each renews a due seal end to end. A real Sectigo token is kept as an offline
  fixture, asserted stage by stage. Neither authority is qualified, so what this
  establishes is the reader, the source and the renewal path, not the qualification
  match against a real qualified token. A survey of the published Trusted Lists
  found Italy listing only self-signed root CAs for qualified timestamps and France
  listing the timestamping units themselves (three with no extended key usage), so
  both legs of the authority matcher are exercised by real entries; every listed key
  is one this build verifies.

- **An operator can state the serial a passport's GS1 carrier prints.**
  `carrierSerial` on `POST /dpp`, and a `carrierSerial` column in every import
  template, name the AI 21 value the label carries. Omitted, the carrier prints
  the default derived from the passport id, as before. Art. 77(3) of Reg. (EU)
  2023/1542 puts the choice of this identifier on the economic operator, and
  until now nothing here could carry it: every carrier printed the default, so
  an operator that already serialises its units could not make the label match
  the serial the unit carries.

  One to twenty characters of GS1's CSET 82 set, `422` otherwise, and `422` on
  a passport with no GTIN, since only a GTIN has a GS1 carrier. It is
  create-time only: the carrier is stamped at publish, and an amendment carries
  it forward. A `PUT` or an amendment that names a different serial is a `422`
  naming `/carrierSerial`. Other create-time fields are ignored there, but this
  one is what the label prints, so ignoring it would answer `200` to a caller
  whose label will not change. The same value is accepted.

  **A serial is unique under its GTIN.** A label that names two passports
  resolves to neither, so a serial another passport already holds is refused
  with `409` naming `/carrierSerial`, and `POST /dpp/validate` says the same. The
  passport named in `supersedesId` is the exception, because one label names a
  whole amendment chain. That passport keeps the label until it is superseded,
  and the successor takes it over then. A successor that is published first does
  not make the label ambiguous in between, which also holds for the step inside
  an amendment between publishing the successor and superseding the original.

  Create's check is not a constraint: two requests that arrive together can
  both pass it. So publish checks again, where the label goes live, and holds
  the label from that check to its write, so two publishes of one label cannot
  both check before either has written. Whichever of the two drafts publishes
  first keeps the serial; the other is a `422` naming `/carrierSerial` and stays
  a draft, which answers no label. Without that, both could publish, and the
  pair could not be repaired, since neither declares the other and
  `supersedesId` is fixed at create. The hold is per node process, which is how
  the node runs: one process per operator.

  **In an import,** the column is blank by default and attributes nothing. A
  serial GS1 would reject is a row error naming the row. So is a serial repeated
  within one file under one GTIN, naming the row that stated it first, because
  rows are created concurrently and both could pass the check. A serial the vault
  refuses as taken is a row error naming the column. A re-imported row that
  states a serial its matched passport does not carry is not reported unchanged:
  for a draft the update is refused, since the serial is fixed at create, and
  for a published passport it is a conflict. The committed templates and the
  generated battery templates carry the column last; an older file without it
  still imports.

### Changed

- **Rust 1.99.1, and every dependency at its newest release that the rest of
  the graph allows.** The toolchain moves from 1.96.0 to 1.99.1, the latest
  stable release, and both images build on `rust:1.99.1-slim-bookworm`, so what
  ships and what CI tests are still one compiler; `rust-version` is 1.99. Six
  dependencies move a major version: `wasmtime` and `wasmtime-wasi` 49 → 50
  (which needs Rust 1.97 or later), `xml-sec` 0.1 → 0.4, `async-nats` 0.50 →
  0.51, `calamine` 0.37 → 0.38 and `rfd` 0.16 → 0.17. Two groups stay where they
  are because the crates they share types with have not released: `der` 0.7,
  `x509-cert` 0.2 and `const-oid` 0.9, which the newest `cms` (0.2.3) and
  `x509-verify` (0.4.8) still require, and `testcontainers` 0.27, which the
  newest `testcontainers-modules` (0.15.0) requires.
  - **`xml-sec` is built to verify and nothing else.** It was compiled with its
    default features, which include XML encryption. Now only `xmldsig` is
    compiled, on the same `xmloxide` backend. Its `xslt` feature executes a
    stylesheet named in a `Reference` transform, and it is not compiled, so no
    trusted list can make the node run one; 0.2.0 is the release that began
    executing them.
  - **`rfd` 0.17 drops `ashpd` and `zbus`**, the D-Bus stack behind the CLI's
    optional file picker. The three "unmaintained" advisories registered against
    that stack in `.cargo/audit.toml` (RUSTSEC-2026-0370, -0371 and -0372) are
    removed with it, and so is the `wayland-client` dependency that existed only
    to load its Wayland library at runtime.

### Fixed

- **A passport published before an upgrade can change status again.** A status
  change loads the passport, sets the status and writes the whole document
  back. What it loads is this build's reading of the record rather than the
  record: `productGroupData` upcast through the lens chain to the current
  schema, and `null` for any envelope field added since the passport was stored.
  On a published passport, writing that back is a change to content its
  signatures commit to, and the retention guard refuses it. So on a node
  upgraded from 0.14.0, whose dpp-core 0.20.0 stored a bare `gtin` that 0.22.0
  reads as a `productIdentifier`, no passport published before the upgrade
  could change status: `suspend` returned `500`, and `amend` published the
  successor and then failed to supersede the predecessor, leaving both live. A
  write to a retention-locked passport now carries only the fields the caller
  changed, compared with a fresh reading of the row under its lock, so the stored
  record stays as it was signed. A change to its content is still refused, and a
  write built from a reading taken before a concurrent publish can no longer
  clear the passport's retention lock. (#566)
- **Retention is counted in calendar years, and `retire` keeps the deadline
  sealed at publish.** The deadline was `published_at` plus 365 days a year, at
  publish and again in the `retire` guard. That ends a day early for every
  29 February in the period, so a ten-year period ended two or three days before
  its anniversary and `retire` let a passport go inside it. It is now counted in
  calendar months (`retention_deadline`). `retire` also recomputed the deadline
  from the current catalog period and ignored the `retentionUntil` sealed at
  publish, so a later dpp-core that shortened a period would have let a passport
  go early. It now enforces the later of the two (`retirement_deadline`).
  (#519, #520)
- **A state change commits its webhook deliveries and its registry status with
  it.** Webhook deliveries were enqueued after the passport write committed, best
  effort, and nothing swept for them, so a node stopped between the two had
  changed a passport and told no subscriber. Suspend, retire and end of life
  recorded the status the EU registry is owed the same way. Every state change
  now commits in one transaction: the passport write and the version it
  replaces, the transfer chain, the registry rows and status intent, the audit
  entry and the webhook deliveries. Only the event-bus publish still follows the
  commit. (#529, #530)
- **A status change rechecks its transition under the lock, and two writers can
  no longer fork an audit chain.** Suspend, retire, deactivate and supersede
  checked `can_transition_to` on a read taken before the transaction, so a change
  committed in between could be undone. The write now rechecks on the locked row
  and refuses with `InvalidTransition`. The audit chain's head was read with no
  lock, so two changes that write no passport row, such as a transfer and a bare
  audit append, could both link to the same head. Appends to one passport's chain
  are now serialised. (#538)
- **The standalone vault names the operator's DID as a credential's issuer.**
  `IdentityHttpClient::sign_passport` wrapped every JWS in a credential whose
  issuer was the hard-coded `did:web:identity.odal-node.io:operators:{operator_id}`,
  a DID no document this deployment serves. The issuer is now the DID of the
  signing key's `kid`. Only the standalone `dpp-vault`, with a separately run
  `dpp-identity`, reaches this client; `dpp-node` signs in process and was not
  affected. (#533)
- **A registry dashboard task without a `taskId` no longer hides every verdict,
  and `odal snapshot verify` reports a stripped proof as absent.** The dashboard
  lists all of the operator's tasks in a shape that is not published, and one
  entry without a `taskId` made the whole list unreadable; the field now
  defaults. With `--did-url`, a snapshot whose `snapshotJwsSignature` had been
  removed fetched the DID document and failed with "no verification method is
  named"; it now says the proof is absent. (#492)
- **`just build-plugins` and `just check-plugins` use the `product-group-<name>`
  crates.** They still built and checked `sector-<name>`, so a plugin built this
  way was named `sector-<name>.wasm`, which the loader skips, and the node took
  the passthrough path without a word. (#537)
- **The steel, aluminium and tyre import templates use sample names.** The
  templates `GET /integrator/api/v1/templates/{productGroup}` serves named real
  companies and products, with CO2e and recycled-content figures beside them
  that nothing sourced. They now name samples, such as `Sample Stahlwerk GmbH`.
  (#428)
- **`odal --help` says what each command does, and carries nothing meant for
  maintainers.** `passport transfer initiate --help` and `snapshot verify --help`
  printed notes written for the next reader of the code. `template --help`
  listed product groups that no longer matched the templates. `update --help`
  said it pulls the latest images, where inside a clone it rebuilds from source
  and outside one pulls `ODAL_VERSION`. Each is corrected, and
  `no_help_text_carries_a_note_for_maintainers` checks every command's help.
  (#522, #523, #524, #525)
- **The resolver's metrics can be scraped from the shipped stack, and
  `CACHE_TTL_SECS` and `RATE_LIMIT_RPM` do what `.env.example` says.** The
  metrics listener binds `127.0.0.1:9101` by default, which in a container is
  the container's own loopback, and the resolver service published no port for it:
  neither the host nor another service could connect, so
  `rate_limit_rejections_total` and every other resolver series were out of
  reach, and the scrape example in `docs/ops/METRICS-PLAN.md` (`resolver:9101`)
  pointed at nothing. The Compose file now binds it to `0.0.0.0:9101` inside the
  container and publishes it on the host's `127.0.0.1:9101` only. `CACHE_TTL_SECS`
  was listed in `.env.example` but never passed to the container; Compose now
  passes it with its default of 30. `RATE_LIMIT_RPM` fell back to 120 when it was
  not a number, so an operator who wrote `6,000` believed a limit was in force
  that was not the one they set; the resolver now refuses to start on a value that
  is not a whole number, or is `0`, which would refuse every request.
  `.env.example` also claimed the resolver reads `LOG_FORMAT`; only the node
  does, and the standalone services always log plain text. The node's own
  listener is untouched and still unpublished.

- **A request that outlives its lease can no longer overwrite or delete the
  claim of the request that reclaimed its key.** A claim on an idempotency key
  becomes reclaimable once its 60-second lease runs out, and recording an
  outcome or releasing a claim matched the row by key and `in_flight` state
  alone. A request that ran past its lease then recorded its response over the
  newer claim's row, so later retries replayed the superseded response, or it
  released that row, which let a third request run while the second was still
  going. Each claim now carries a token, minted by the store and replaced when
  the key is reclaimed, and an outcome or a release names the token it was
  granted: once the claim is no longer its own, nothing is written. The
  response goes out as before and a warning is logged. The handler may still
  have run twice by then, which is what a lease that expires on a live request
  means; this keeps the second run's record intact. The store port changes:
  `claim` returns the token, and `complete` and `release` take it and report
  whether they applied. The table gains a `claim_token` column, which needs no
  grant change.

- **A database that stops answering no longer holds keyed requests for as long
  as it stays silent.** The idempotency layer makes four calls to its store (a
  claim, recording an outcome and two kinds of release) and nothing bounded any
  of them, so a request carrying an `Idempotency-Key` waited on a hung store
  without limit, and an import held its slot while it did. Each call now gets 10
  seconds. A claim that does not answer in time is refused with the `503` an
  unreachable store already gets, and the request is not run. An outcome or a
  release that does not answer is logged, and the response goes out as it would
  have without the timeout: unchanged, or with an empty body when it was too
  large to buffer, which is what a failed release already does. A call given up
  on may still have committed, so a retry can meet `409` until the key's
  60-second lease runs out, which is the window a store error already leaves.

- **With `TRUST_FORWARDED_FOR=true`, the resolver counts the last
  `X-Forwarded-For` entry, not the first.** The first entry is the one a client
  writes. Behind a proxy that appends to the header, as Caddy does once
  `trusted_proxies` covers the client and nginx does with
  `$proxy_add_x_forwarded_for`, a client could send a different first entry on
  every request and take a fresh rate-limit bucket each time: 200 requests from
  one client all passed, against 120 allowed. The last entry is the one the proxy
  in front of the resolver added, whether it replaced the client's value or
  appended to it, so a proxy that replaces the header (Caddy's default) behaves as
  before. A proxy that adds its entry as a separate header line is read from the
  last line, and an entry that is not an address falls back to the peer's bucket.
  Behind a chain of proxies the last entry is the nearest proxy's address, so the
  visitors who reach it share one budget.

- **The resolver's rate limit can be configured from `.env`, and the reference
  topology no longer shares one limit across every visitor.** The resolver reads
  `RATE_LIMIT_RPM` and `TRUST_FORWARDED_FOR`, but its Compose service passed
  neither and reads no `env_file`, so a value in `.env` never reached it. The
  limit then counted the TCP peer, which behind the reverse proxy is the proxy:
  three clients sending 100 requests each against a Caddy-fronted resolver shared
  one 120-request budget, and the third was refused every request. Compose now
  passes both, with the binary's defaults (`120`, `false`), and the runbook sets
  `TRUST_FORWARDED_FOR=true` for the reference topology. That is safe only with
  the resolver bound to loopback and a proxy that replaces `X-Forwarded-For`; the
  runbook says how to check both. A test now fails when the resolver reads a
  variable that Compose neither passes nor lists as not passed.

- **With `WEBHOOK_ALLOW_PRIVATE_TARGETS` set, a webhook URL must still be
  `http` or `https`.** The opt-out was meant to admit private hosts and plain
  `http`. It skipped the scheme check entirely, so `POST /api/v1/webhooks` stored
  `file:`, `ftp:` or any other scheme with a host: a subscription the drain's
  HTTP client can never deliver to. For `file:` the stored form did not even
  read back the same: `file://h//z:/` was stored as `file://h/z:/`, which has
  no host. Such a URL is now refused with `422`. The new `url_guard` fuzz
  target found it on its first run.

- **A `Cargo.lock` that had drifted from the manifests passed CI.** No step
  built with `--locked`, so a build that found the lock out of step re-resolved
  in the runner and discarded the result: every check passed and the committed
  file stayed wrong, while `cargo audit` read that file. Every CI step that
  resolves the workspace now passes `--locked`, as do `just lint` and the deny
  step of `just audit`. The flag is left off while `.cargo/config.toml` exists,
  because the `[patch]` onto a sibling `dpp-core` that `just core-local`
  installs rewrites the lock by design; `just core-published` brings it back.
  The duplicate-versions comment in `deny.toml` gave a Windows figure from
  `cargo tree -d`; it now gives one taken on Linux with the command CI runs.

- **The resolver no longer says it conforms to the GS1 Conformant Resolver
  Standard.** The handler's documentation and the description of `GET
  /01/{gtin}` called the route a "GS1-conformant resolver", and nothing backed
  the claim: no revision was named, no test named the standard's criteria, and
  two required criteria are unmet (a description of the resolver served from
  `/.well-known/gs1resolver`, and decompression of a compressed Digital Link).
  The text now describes the behaviour and says it has not been assessed against
  the standard. A conformance claim, if one is made, comes from assessing every
  criterion; that work is tracked in #477. (#469)

- **Webhook delivery no longer follows redirects.** The drain's shared client
  kept reqwest's default policy, which follows up to ten. The address guard
  pins a named host to the addresses it approved, but hands the shared client
  back unchanged for an IP-literal target and for the
  `WEBHOOK_ALLOW_PRIVATE_TARGETS` opt-out. So a receiver on an approved public
  IP could answer `302` to `169.254.169.254` and be followed there, an address
  the guard never checked. A redirect is now the receiver's answer: a non-2xx
  delivery, retried with backoff like any other, so a subscription must name
  the URL its receiver answers on (`WEBHOOKS.md` says so). The client is built by
  `webhook_drain::delivery_client`, where a test drives it against a
  redirecting receiver. The build also no longer falls back to
  `Client::default()`, which follows redirects, if it fails.

- **A credential's product-category scope is enforced.** `GET
  /credential/dpp/{dppId}` downgraded every credential that named a product
  category to the public view, because a passport was thought to have no
  category to compare against. Core's `ProductGroupData::product_category`
  supplies one: a battery's `batteryType`, an electronics `DeviceType`, a
  steel `productCategory`, a tyre `tyreClass`, a construction `productFamily`, a
  furniture or detergent `productType`. A credential whose categories include
  the passport's now grants its audience. One that names other categories, or
  is read against a group that states none (aluminium, textile, mattress, toy,
  unsold goods, an unmodelled payload), still gets the public view: never a
  `401`, and still recorded in the audit trail. A credential naming no category
  is unaffected. `VerifiedCredential::audience_for_product_group` is replaced
  by `audience_for`, which takes the passport's category as well.

- **The contract gate sees a scope extractor's `403`.**
  `documented_error_codes_are_the_ones_handlers_return` finds the codes a
  handler can emit by matching tokens in its source, and its `403` tokens were
  the calls `require_write(` and `require_admin(`. The routes that take a body
  moved those checks into the `RequireWrite` and `RequireAdmin` extractors, so
  the scope gate runs before the body is read, and the tokens could not see a
  type. Those routes stopped reporting `403` to the gate, and a spec that lost
  its `403` would have passed. Every such route documents one today. The gate
  now matches both extractors. With `403` removed from
  `POST /dpp/{dppId}/eol`, it fails naming `eol_handler`, where it used to
  pass.

- **`just check` linted less than CI did.** `just lint` ran clippy without the
  `integration-tests` features, so a lint that existed only in a Docker-gated
  suite passed the local gate and failed after the push; the compile-only
  `check-integration` was the one step that touched those suites, and it does not
  lint. `just lint` now runs the command CI ran, features on, and CI's Clippy
  job runs `just lint`, so the command has one home and the two cannot drift.
  `just lint-integration`, `just check-integration` and
  `scripts/check-integration.sh` are removed: clippy type-checks the same
  targets. `just check` still cannot *run* the gated suites, which need Docker;
  the developer guide says which command does.

- **Publish refuses a second holder of an identification link or a DID, and of a
  model or batch label.** Publish asked one question, whether another published
  passport already prints this carrier serial, and returned early for any
  identifier that is not a GTIN. So two passports carrying one link or one DID
  both went live (`200` for the second), and so could two that state model level,
  or batch level for one lot, under one GTIN: the serial those derive from their
  own id is shared by no other passport, while their label, the GTIN or the GTIN
  and the lot, is printed by every other one at that level. The second publish is
  now a `422` naming the field (`/batchId`, or
  `/productGroupData/productIdentifier`, with `/carrierSerial` unchanged) and
  stays a draft, an amendment chain still publishes, and the lock that serialises
  two publishes of one claim is keyed on the claim rather than on the serial.
  The model and batch cases cannot occur through this API yet, which never states
  a level; the check is in place for when it does. A link or DID holder that
  differs only in its lot is not found until dpp-core's lookup by the whole value
  (`find_by_product_identifier`) is released and pinned.

- **`odal` runs the published images outside a clone of this repository.** The
  guided setup, the console's Start and `odal update` decided whether to build
  from the profile kind, and every self-hosted node infers `dev` because it is
  reached over localhost, so every install was sent down `docker compose up
  --build`. Outside a clone the compose file's build context does not exist, and
  the build failed before any service started. They now decide the way `odal up`
  already did, by whether the install carries the engine source. `odal update`
  rebuilds and restarts inside a clone and pulls the images for `ODAL_VERSION`
  anywhere else; the console's Update images does the same.

  Every path that starts the stack (`odal up`, `odal update`'s rebuild, guided
  setup, the console's Start and Update) now runs the same checks through one
  function, `preflight_start`. Before, only `odal up` had all three: the
  production `.env` preflight, the refusal of an install missing a bind-mounted
  file, and the refusal to recreate a deployment started from another install
  root, which would have reused that install's signing-key volume.

  `odal init` also writes `.env.example`, never `.env`. It documents
  `ODAL_VERSION`: image tags are the release number without the git tag's
  leading `v` (tag `v0.14.0` is image `0.14.0`).

- **The node and resolver images carry their licences.** Each runtime image now
  ships the engine's `LICENSE` (BSL 1.1, Additional Use Grant included) and a
  `THIRD-PARTY-NOTICES` file at `/usr/share/licenses/odal-node/`. The notices are
  generated by `cargo about` from the image's own package, features, target and
  committed `Cargo.lock`, and the build fails on a licence it cannot read. CI's
  image job fails when either file is missing. The release labels now say
  `org.opencontainers.image.licenses=BUSL-1.1` instead of `NOASSERTION`, and
  link the README at the release tag rather than at `main`. The production
  runbook no longer says the engine pins an unpublished core and that a compose
  `pull` fails; it says how to pin `ODAL_VERSION` (no leading `v`) and record
  the digest deployed.

- **Boot no longer logs the database password.** `dpp-node` logged
  `DATABASE_URL` as configured on "connecting to PostgreSQL" and "PostgreSQL
  connected", and the standalone `dpp-vault` on its own connecting line, so the
  app role's password reached the INFO log on every start. All three now go
  through `redact_url_credentials`, which `NodeConfig`'s `Debug` and the
  resolver already use: host, port and database stay in the line, and the
  field is still called `url`. A node whose logs were shipped anywhere should
  rotate the `odal_app` password.

- **Trusted lists verify on the released `xml-sec`, and only with the key the
  chain authorised.** The workspace no longer carries an `xml-sec` fork. It
  existed to raise one constant, the 65 536-entry node-set ceiling that the
  French, Czech, Italian and Spanish lists exceed. Upstream raised it in 0.1.17
  (`structured-world/xml-sec#158`), and `dpp-seal` took 0.1.20 from crates.io.
  This release then moves it to 0.4.1, built to verify and nothing else (see
  **Changed**). Italy's and France's published lists verify on 0.4.1 end to end.

  Since 0.1.18 `xml-sec` refuses to verify with a key just because the document
  carries it. The verifier now hands it the one certificate this node already
  decided to trust as an exact pin: for the LOTL, the certificate the Official
  Journal anchor authorises; for a national list, the one its LOTL pointer
  names. A signature is therefore checked against that key and no other, by
  `xml-sec` itself. Before, `xml-sec` chose its own key from the document, and
  the two agreed only because a document with more than one certificate was
  refused first. A genuine list checked with a different real certificate
  pinned is refused (`the_signature_is_checked_only_against_the_pinned_certificate`).

  The guard on the resolved dependency now fails if the build resolves a release
  before 0.1.17 or a git source. Germany's list is still refused, on a separate
  ceiling of 100 000 XML nodes per document that the fork never touched.

- **The integration tier no longer hangs on the request after a `publish`.**
  `publish_serve_cycle`, `textile` and `suspension` stalled about once in a
  thousand runs on the request sent straight after `POST …/publish`, until the
  client timeout fired. It was never in the vault: the router had not received
  the request, and the client's socket held the unread tail of the previous
  response.

  The publish response is about 10 KiB and `hyper` reads a socket 8 KiB at a
  time, so when its headers arrived some two kilobytes were still unread and the
  response owned its connection until they were. The tests asserted on
  `resp.status()` and wrote `let resp = …` for the next call — and **a shadowed
  binding is not dropped**, so the first response lived to the end of the test.
  In a narrow race the pool handed that same busy connection to the next request,
  which queued behind a body nobody was going to read while the test waited for
  it. Nothing was running anywhere.

  `TestClient` now reads every response to the end before returning it, so a
  test cannot hold a response that still owns a connection; the response it
  returns is an ordinary `reqwest::Response`, and no test changed. Its timeout
  note no longer says "the server accepted the request and never answered" — a
  total timeout cannot know that, and here it was the opposite of true. The
  connect has its own ten-second timeout, and a stalled request now reports what
  the router had in flight and the last requests it answered.

  Other suites build their own shared clients the same way
  (`dpp-node/tests/smoke.rs`, `dpp-resolver/tests/resolver_e2e.rs`) and are not
  covered by this.

- **A seal's timestamp is only believed when its authority is a qualified one.**
  `attestedSealedAt` was checked for its own signature, its imprint and its
  authority's validity window, and never for *who* the authority was — so a seal
  could carry a genuine token from a key made that afternoon, and that token
  decided whether an out-of-window certificate was a failure or an open question.
  A certificate that had expired when the seal was made, stamped by an authority
  nobody lists, reported `totalFailed` / `expired` with a proven moment behind it
  that nobody had reason to believe.

  `GET /dpp/{dppId}/seal` now serves **`timestampAuthority`**, the Trusted Lists'
  answer for the `TSA/QTST` service type (Reg. (EU) No 910/2014 Art. 42 and
  Art. 41(2)): `qualifiedAtStamping`, `notQualifiedAtStamping`, `selfIssued`,
  `notListed` (with the `consulted` / `unchecked` counts that say how wide an
  absence is), `chainIncomplete`, `signatureNotFromListedAuthority`,
  `pathUnverifiable` and `noAttestedTime`. A unit's own certificate may be the
  listed one, so it is matched directly as well as through a verified path to a
  listed CA, and the status is read **at the stamp's own `genTime`**.

  **Behaviour change:** `certificate.judgedAt.attested` is `true` only for
  `qualifiedAtStamping`. Any other standing — including a node that holds no
  lists — judges the certificate against this node's clock and reports it as
  unproven (`indeterminate` / `outOfBoundsNoPoe`) where it used to report
  `totalFailed` / `expired`. The time itself is still served, and the CLI shows
  both. `certificate_standing` in `dpp-seal` now takes the moment the caller is
  willing to trust as an argument, so there is no entry point that reads the token
  without asking the lists. The stored-seal audit now reads through the same
  inspector the seal route holds and the trusted-list refresh publishes into,
  where it used to build its own with no lists, which would have left it unable
  to find a proven certificate failure once the gate existed. Archive-timestamp
  authorities are not asked here.

- **Registrations are posted where the registry listens, under the key it
  reads.** The adapter posted to `/registrations`, a path that was invented and
  that core now records as wrong; it posts to `/dpp-registration-requests`, taken
  from core's constant, as do the status and transfer routes. It also sends the
  request's key in the registry's `Idempotency-Key` header. The key had travelled
  only in the body as `requestId`, which the registry does not read, so a
  submission that reached it and whose reply was lost was registered again on the
  next attempt.

  **A replayed key is not a failure.** A `409` naming the key means the registry
  already holds the submission, so the row moves to `submitted` and the drain
  polls for the verdict instead of posting it again. No registry id is recorded
  for it, since the registry returned none — the column stays empty rather than
  holding an empty string. Any other `409` is still a refusal. A `2xx` whose body
  this node cannot read is still an error, but now says the submission may have
  been accepted: the retry carries the same key and comes back as that `409`, so
  it converges instead of registering the product twice.

  **A refusal names the registry's trace id.** The registry's error body carries
  a `subCode` and a `traceId`, the only handle a conversation with its support
  has. The row's `message`, which `GET /dpp/{dppId}/registry` returns, now reads
  `<message> [<subCode>] (registry trace id <id>)` where the raw JSON body was.
  A body that is not that shape is kept as it came.

- **A printed label resolves to the passport it was printed for.** Core 0.21.0
  removed the by-GTIN lookups, and they had been wrong: they returned *a*
  passport carrying the GTIN, with no ordering, so once a product had a passport
  per batch or per unit, all but one of its labels resolved to another's
  passport. The resolver dropped the label's batch and serial and looked up the
  GTIN alone.
  The resolver now forwards them to `GET /vault/public/dpp/by-gtin/{gtin}` as
  `batch` and `serial`, and the vault resolves the passport the label names: by
  its carrier serial when a serial is present, whatever its level; by its lot at
  batch level; otherwise the model-level passport. A serial or lot with no
  passport of its own resolves to the level above it, ending at the model, as a
  GS1 resolver answers a granular identifier, so a unit whose serial the
  manufacturer's own system stamped still reaches the passport of its model.
  `404` now means nothing is on record at any level the label names, and a
  recalled unit is still `410`, never its model's passport. Each inherited
  answer is counted in `label_inherited_total{requested,resolved}`, the only
  trace a forged or mistyped serial leaves. Migration
  `0042_passport_identifier_index.sql` indexes the identifier and the carrier
  serial, so none of these is a table scan. A malformed GTIN answers `422` from
  the vault, as the route's description already said, and `400` from the
  resolver, which keeps it apart from a valid GTIN it knows nothing about
  (`404`). A check digit the vault refused used to surface there as a `502`.

  **A label keeps working after an amendment.** The successor carries its
  predecessor's carrier serial, so the object's label names both records and
  the current one is served; a superseded passport whose successor predates
  that is followed forward. A draft is never the answer — an amendment whose
  publish was refused leaves one behind, and following it would turn a working
  label into a `404`.

- **The QR image printed an unverified carrier.** `GET /dpp/{dppId}/qr` checked
  the passport's signature and then built the code from the served JSON beside
  it. It now prints the `qrCodeUrl` inside the verified payload — the carrier
  the node signed at publish — so a code cannot disagree with the signed
  record. The passport page shows the same value.

- **A battery Art. 77(1) does not reach is no longer asked for its category's
  content.** The mandatory-content gate runs inside core's `transition_to`,
  and until dpp-core 0.21.0 it fired regardless of scope, so an industrial
  battery at or below 2 kWh was asked for everything a passport the article
  requires must carry; the readiness note admitted it. Core now asks the
  article first: a record it provably does not reach (`notCovered`,
  `belowThreshold`, `notYetBinding`) is not gated, and an undeclared capacity
  or placing date still is. The readiness note on `POST /dpp/{dppId}/lint` says
  so instead of apologising for the difference.

- **The demo dossiers presented as passports a payload no node could issue.**
  Their views were a hand-built object whose content mixed a few battery fields
  with keys and numbers put there to test canonicalisation (`"b"`, `"B"`, `"é"`,
  `"€"`, `"😀"`, `"\u{FF21}"`, `"hugeNumber"` and others). No battery schema
  declares any of them, so a real node would refuse the passport at create, yet
  01 to 09 showed them to a reader as a genuine passport's data. Those
  dossiers now carry a real light-means-of-transport battery passport, holding
  only schema-declared fields and every data point core's publish gate requires
  for its category. The generator publishes it with core's own
  `transition_to` and publish's own retention and carrier-URL stamping, which
  moves to `stamp_publish_obligations` so publish and the generator share one
  copy, and takes the public view from `public_view`, core's redaction. The
  canonicalisation keys move to a new `11-canonicalisation-vectors.json`, which
  verifies and says in its README row that it is no passport.
  `demo_dossiers_verify.rs` gains `every_example_passport_is_one_a_node_would_publish`
  (the typed validation, the strict schema and the mandatory-content gate) and
  `every_public_view_is_cores_redaction_of_its_passport`; the UTF-16 ordering
  test now reads 11. Every verdict is unchanged apart from 09's parse-error text.

- **A dossier's readable payloads listed their keys in a different order from
  the one they were signed in.** A dossier carries each signed view twice, as
  the JWS and as a readable copy of its payload, and the audit trail's
  `published` entry carries two more. The copies are `serde_json::Value`, whose
  map sorts keys by code point, while the signatures cover RFC 8785 bytes,
  sorted by UTF-16 code unit. They agree for almost every key, but not for
  `"😀"` beside `"\u{FF21}"`, so a reader comparing the readable copy with the
  signed bytes saw the very ordering mistake that pair is there to catch.
  `DossierV1` now writes every JSON member through `SignedKeyOrder`, so the
  export lists each object's keys in signed order, and the demo generator writes
  its files the same way. The regenerated dossiers change only in the order of
  that pair; every hash, signature and verdict is unchanged, since all of them
  are taken over canonical bytes. `demo_dossiers_verify.rs` gains
  `every_dossier_file_lists_its_keys_in_signed_order` and
  `each_readable_view_is_its_signed_payload`, and `dpp-types` gains
  `a_dossier_writes_each_payload_copy_in_the_order_it_was_signed`.

- **The demo dossiers' canonicalisation keys could not tell UTF-16 order from
  code point order.** The signed payload carries keys meant to catch a verifier
  that sorts them wrongly, but every one of them sorts the same under both
  orders, so a verifier sorting by code point or by UTF-8 bytes would still have
  verified all ten files. The payload gains `"\u{FF21}"` (fullwidth `Ａ`, the
  single UTF-16 unit `0xFF21`) beside `"😀"` (the pair `0xD83D 0xDE00`): the
  emoji sorts first by code unit and last by code point. The dossiers and
  `expected.json` are regenerated, so every hash and signature in them changes;
  no verdict does. `demo_dossiers_verify.rs` gains
  `the_signed_full_view_orders_keys_by_utf16_code_unit`, which fails if the pair
  leaves the corpus or the signed bytes stop putting the emoji first.

- **The demo evidence dossiers were no longer dossiers.** Every file in
  `ops/demo/dossiers/` predated `manifest.coreVersion` becoming required, so the
  verifier refused all ten as malformed, the four meant to verify included. Their
  transfers also carried an acceptance signed over the initiation payload, which
  fails `transfer_chain` now that the acceptance signs its own. The README named
  a generator in a crate that no longer exists, so nothing could rebuild them.

  `crates/dpp-vault/examples/generate_demo_dossiers.rs` now builds them from the
  engine's own types (`DossierV1`, `compute_content_hashes`,
  `PassportAuditEntry::chain_hash`, `TransferRecord::signing_payload`,
  `acceptance_payload`) with fixed keys, ids and timestamps, and records
  `verify_dossier_json`'s verdict on each in `expected.json`. Same ten scenarios
  and file names; 07 now flips `nodeAcceptanceAttestation`, not `toSignature`.
  `tests/demo_dossiers_verify.rs` holds the committed files to those verdicts
  and to the README table's exit codes and failing checks, so the next format
  change fails the build rather than the demo. The README also stops calling
  `odal verify` stateless: it uploads the file to the connected node.

- **The regenerated demo dossiers still carried a history no node writes.**
  Their audit entries said `create`, `publish`, `transfer_completed` and `eol`
  (to a status `end_of_life` that does not exist). The node writes `created`,
  `published`, `transferred` and `deactivated`, and the dossier assembler reads
  its inputs by those names: the signed views from the last `published`
  entry's `fullViewPayload`/`publicViewPayload`, the `eolEvent` from the
  `deactivated` entry's metadata. The corpus's `published` stand-in carried
  neither view, and its `eolEvent` was a different object from its EOL entry's
  metadata, in neither case the shape of core's `EolEvent`. The verifier checks
  none of this, so every verdict was right while no node could have exported
  the files.

  The generator now writes each entry as the service that owns it does — action,
  statuses, metadata, the `api-key` actor and a request id — and reads the views
  and `eolEvent` back out with `published_views` and `declared_eol`, the two
  lookups lifted out of the assembler for it. A completed transfer is two
  `transferred` entries, one per leg. `demo_dossiers_verify.rs` gains
  `every_dossier_is_one_a_node_could_have_assembled`, which applies those same
  lookups to every committed dossier. Every verdict is unchanged but for the
  line number in 09's parse error, since the file grew; the README's
  **Expected** and **Fails** columns stand as they were.

- **CI could not pull its S3 test server, so nothing could go green — again.**
  `docker.io/minio/minio` was removed on 2026-09-13 and the pin moved to
  `quay.io/minio/minio`; on 2026-09-24 that repository stopped granting
  anonymous pulls. Its anonymous token carries an empty `actions` list, while a
  control repository on the same registry grants `pull`, so this is the
  repository closing rather than the registry failing. Every run failed at the
  server's start, before a test ran.

  The S3 suites now run against **RustFS 1.0.0** (`rustfs/rustfs`, Apache-2.0)
  in CI and locally, pinned at the same three sites. Same shape — port 9000, an
  access-key pair, `/data`. RustFS fetches `version.rustfs.com` at every start,
  and `RUSTFS_CHECK_UPDATES=false` does not stop it in 1.0.0, so every container
  resolves that host to loopback: the test double makes no outbound call. The
  tests' own containers wait on `/health/ready` rather than a log line, because
  RustFS logs to a file inside the container, and every probe carries its own
  timeout. The `minioadmin` key pair the suites carried is gone: a container a
  test starts gets a random pair, and the shared CI server's pair is generated
  per run and passed as `ODAL_TEST_S3_ACCESS_KEY`/`_SECRET_KEY`.

  **A new test pins what made the swap safe.**
  `an_anonymous_read_is_refused_until_the_bucket_policy_allows_it` checks that an
  unauthenticated read fails before the public-read policy is applied and
  succeeds after. Every other snapshot test reads anonymously only after that
  policy, so a server that let anyone read anything would have passed them all
  while proving nothing about the policy the production bucket depends on — the
  exact risk in replacing the server under them.

  **The snapshot store's delete now runs against a real server too.**
  `S3SnapshotStore::remove` holds the node's only `delete_object` call, and no
  suite had ever sent it to a server — under MinIO or RustFS — nor
  `put_public_html`, the page it removes first.
  `a_removed_snapshot_is_gone_from_the_bucket_and_removing_again_is_fine` stores
  both representations, removes them, confirms each is gone, and removes again:
  `SnapshotStore::remove` promises a missing object is success, and a retired
  passport depends on the static tier stopping serving its copy. Absence is read
  with the server's credentials, because a public-read policy that grants
  `GetObject` alone may answer `403` rather than `404` for a missing key.

- **The API description listed a node profile no node has, and omitted one
  every sandbox node serves.** `NodeState.profile` on
  `GET /vault/api/v1/node/state` was documented as
  `development | staging | production`. `NodeProfile` serialises
  `development | sandbox | production`, so a sandbox node answered with a value
  the description called invalid, and a client generated from it as a closed
  enum would reject the response. `staging` never existed in the code.

  The enum is now its own schema, `NodeProfile`, and the OpenAPI contract test
  checks it against the profiles `posture_json` actually serves. Written inline
  on the property, it was checked by nothing: the enum check reaches only named
  schemas, and the object check compares key names and JSON types — `profile`
  is a string on both sides, and the fixture's one value was `production`,
  which the description did list. Against the old list the new check reports
  both halves: `sandbox` emitted and undocumented, `staging` documented and
  never emitted.

- **`wasmtime` and `wasmtime-wasi` 48.0.2 → 48.0.3**, clearing RUSTSEC-2026-0314
  to -0316, published on 24 September. -0315 lets `call_ref` and an exception
  `catch` drop fuel accounting, which is what bounds every product-group plugin.
  -0314 lets a guest panic the host through a filesystem datetime overflow.
  -0316 lets dynamic record lifting allocate beyond the hostcall fuel limit. The
  existing requirement already permitted the patch. (#426)
- **`wasmtime` and `wasmtime-wasi` 48.0.3 → 48.0.4**, clearing RUSTSEC-2026-0321
  to RUSTSEC-2026-0327. All seven concern the sandbox sector plugins run inside:
  the WASI preview 0 `poll_oneoff` circumvents fuel consumption (-0321), a guest
  with no stdio makes the host allocate excess memory (-0322), `fd_readdir`
  copies uninitialised struct padding into guest memory (-0323), a pre-epoch
  filesystem timestamp panics the host on wasip3 (-0324), and three
  memory-corruption faults in `wasmtime` itself — mis-typed tag imports (-0325),
  missing GC rooting across `try_call` (-0326), and an unvalidated
  async-lifted callback result count (-0327). Which of them a plugin can reach
  here has not been established, and the sandbox is what they are about, so the
  bump is not left waiting on that. The existing `wasmtime = "48"` requirement
  already permitted the patch, so no manifest changed.

  Recorded here because the security audit was already failing on `main` and the
  registry-contract change could not pass it otherwise. It is its own commit,
  and the only lockfile change in that branch.

- **`wasmtime` and `wasmtime-wasi` 49.0.2 → 49.0.4**, clearing RUSTSEC-2026-0352
  to RUSTSEC-2026-0364 and RUSTSEC-2026-0378 and -0379, which had turned the
  security audit red on `main`. The one that matters most is in `wasmtime-wasi` (-0352): renaming a symlink whose
  name ends in a slash lets a guest step out of a directory it was given. It is
  listed for macOS and FreeBSD hosts only, and this host preopens no directory
  (see `runtime::build_store`), so a plugin here has no directory to step out
  of. The other twelve are in `wasmtime` itself and are mostly host panics in the
  component-model and async paths (-0353 to -0358, -0360, -0361), plus a stack
  overflow dropping a long chain of recursive types (-0359), an async-entrypoint
  requirement that is not enforced (-0362), component-model handle tables
  capped per instance and charged to no limit (-0363), and exception tags that
  can leave host data structures unaligned (-0364). Two more were published
  after 49.0.3 and need 49.0.4: a host panic lowering a host-created
  component-model stream into a guest that expects a different payload type
  (-0378), and, rated critical, the Cranelift aarch64 backend jumping to the
  wrong target on a large `br_table` (-0379), which is listed for aarch64 only.
  The host runs plugins
  synchronously as `wasm32-wasip1` modules, which keeps it away from most of
  those paths, but which of them a plugin can reach has not been established
  for each, and the sandbox is what they are about, so the bump is not left
  waiting on that. The existing `wasmtime = "49"` requirement already permitted
  the patch, so no manifest changed for wasmtime. Nothing else moved for it
  except the `cranelift`, `pulley` and `wiggle` crates that release pins to.

  **`calamine` 0.36 → 0.37 and `zip` 8.6 → 9**, clearing RUSTSEC-2026-0367,
  -0368 and -0369, which `zip` 8.6.0 carries (symlink and permission handling
  while extracting an archive; fixed from 9.0.0). calamine 0.37.0 is the release
  that moves to `zip ^9.0`, so the integrator's own `zip` dependency moves with
  it, which keeps one `zip` in the build (it is version-matched to calamine's for
  the XLSX bomb pre-scan). The integrator never extracts an archive, so those
  three were not reachable through its own code. The one API change is that
  `ZipFile::name` now returns a `Result`; `precheck_xlsx` refuses an entry whose
  name cannot be read, as it does for every other entry error. In 9.0.5 that
  case cannot occur, because a name that is not valid UTF-8 is decoded as CP437
  instead, and the test `a_non_utf8_entry_name_does_not_dodge_the_scan` pins that
  such an entry is still classified and scanned. `zip` 9 brings in `nix`, which
  the lockfile did not have.

- **`wasmtime` and `wasmtime-wasi` 49.0.4 → 49.0.5**, clearing RUSTSEC-2026-0420,
  -0422, -0423 and -0424, published on 29 October against a tree that had not
  changed: a wasip3 UDP `send` that can reach an address allowed only for
  receiving, typed functions with `i31` or `nullref` arguments that can panic, a
  cross-engine type confusion with host-created struct types, and unchecked
  memory use when borrowed resources move between components. The lock has since
  moved to 50.0.1 (see **Changed**). (#550)
- **`rustls` 0.23.45 → 0.23.46**, clearing RUSTSEC-2026-0346 to -0349, published
  on 14 October, which turned the security audit red on `main`. `rustls` carries
  every TLS connection the node makes. (#476)
- **`quinn-proto` 0.11.16 → 0.11.19**, clearing RUSTSEC-2026-0338 to -0342,
  published on 12 October against 0.11.16, which turned the security audit red on
  `main`. Lock only. (#454)
- **`ctutils` 0.4.2 → 0.4.6 and `crypto-bigint` 0.7.5 → 0.7.10**, clearing
  RUSTSEC-2026-0385 (non-constant-time mask generation and `u128` comparisons)
  and RUSTSEC-2026-0387 (operations meant to be constant-time could branch on
  secret values), published on 23 October. (#516)
- **`rustls-webpki` 0.103.15 → 0.103.16, and `webpki-roots` and
  `webpki-root-certs` 1.0.9 → 1.0.10**, clearing RUSTSEC-2026-0382, -0381 and
  -0383, published on 19 and 20 October, which turned the security audit red on
  `main` with no change of ours. -0382 lets certificate verification accept a
  distrusted intermediate, and the other two are the bundled root stores
  trusting the distrusted emSign intermediates. `rustls-webpki` verifies every
  TLS connection the node makes through `reqwest`, `sqlx` and the NATS client,
  so this one is reachable. The existing requirements already permitted the
  patches, so no manifest changed for them.

  **`async-nats` is declared without its `websockets` feature.** A fourth copy,
  `webpki-roots` 0.26.11, was first reported under the same -0381. It came only
  through `tokio-websockets` 0.10, which `async-nats` pins. The node reaches NATS
  over `nats://` and nothing here configures `ws://` or `wss://`, so the
  transport is switched off and the crate is in no build. A WebSocket NATS URL is
  no longer supported by the client. The RustSec database has since classified
  that copy as unaffected (21 October): it holds no roots of its own and
  re-exports those of the 1.x copy, which must stay at 1.0.10 or later. With
  `async-nats` 0.51 (see **Changed**), neither `tokio-websockets` nor the 0.26
  copy is in `Cargo.lock` any more; the feature stays off for the reason
  `Cargo.toml` gives.

- **Six guard scripts ran in `just check` and in no workflow, and one CI check
  was a different check from its script.** `grants-check`, `harness-check`,
  `migrations-check`, `no-rsa-private-key`, `outbound-check` and
  `vocabulary-check` had no CI job, so a pull request that broke one passed CI
  and was stopped only if its author had run `just check`; each now has its own.
  `migrations-check` could not simply be added: a CI checkout tracks one ref, so
  it never had `origin/main` and printed "skipping" with exit 0 on every pull
  request. It now fetches the tracking ref by name, treats a missing base as an
  error in CI, no longer swallows a failed diff, and has a self-test that builds
  the checkout shapes CI hands over. The `debug-prints` job carried its own copy
  of `debug-check` and listed eight of the twelve crates, so a `println!` in
  `dpp-types`, `dpp-render`, `dpp-seal` or `dpp-factor-data` passed it; that job
  and the `subjects-check` and `mod-rs-check` jobs now run the scripts.
  `just ci-guard-check`, in `just check` and a CI job of its own, fails for a
  script in `scripts/` that no workflow runs, unless it is listed as local-only
  with the reason. `check-plugins` is local-only by nature: it compares file
  modification times, which a fresh checkout does not have.

- **The code cited RFC 7807 and RFC 7235 after both had been obsoleted, and
  nothing recorded which RFCs it cited.** RFC 9457 replaced 7807 and RFC 9110
  replaced 7235. They were cited in thirty-seven places and two, while the
  resolver already cited RFC 9457 for the same error shape, so one concept went
  by two numbers. Neither change alters behaviour: the `application/problem+json`
  media type and the case-insensitive auth scheme are the same in the successors.
  The citations are corrected, and each section reference was re-read in the
  successor rather than renumbered. The API description changes in two
  sentences, so both OpenAPI bundles were regenerated.
  `docs/architecture/STANDARDS.md` is a register of the twenty-eight RFCs the
  repository cites, with each one's status, the date it was read, where it was
  read, and where the code uses it, and `crates/dpp-node/tests/standard_citations.rs`
  fails a citation with no row, an obsoleted specification still cited without a
  `kept:` reason (RFC 2822 is the one, because it names chrono's parser), a draft
  cited without its revision, a row nothing cites, and a row without a dated
  status. It proves a citation has a status somebody read, not that the status
  is current, so re-reading the register is now a step of the release checklist.

- **No tool had read the workflows, and two kinds of finding sat in all of
  them.** `workflow-lint.yml` now runs zizmor (security) and actionlint
  (correctness) on every pull request, on `main`, weekly and on demand, each
  downloaded at a pinned version and checked against a recorded SHA-256. What
  they found is fixed: every `actions/checkout` step kept the job's token in the
  checkout, and none needs it, so each now sets `persist-credentials: false`;
  `release.yml` granted `packages: write` to the whole workflow and now grants it
  to its one publishing job; `dtolnay/rust-toolchain` was pinned to a commit on a
  branch that has diverged from upstream's `master`, and `Swatinem/rust-cache` to
  a commit one past its last release, so the first now pins `master` and the
  second the release, and each version comment beside a pin names the exact
  release. Dependabot waits seven days before proposing an update. No job's
  effective permissions widened. (#552)

### Known limitations

- **Two transfers started at the same moment on one passport keep only one in
  its chain.** `initiate_transfer` reads the transfer chain without a lock and
  writes the whole chain back, so two initiations that overlap both pass the
  check for a pending transfer, both return a `TransferRecord`, and both write
  an audit entry and a `dpp.passport.transferred` event, while the chain holds
  only the second. Transfers initiated one at a time are not affected. The fix
  is scheduled for 0.16.0 (#535).

## [0.14.0] - 2026-09-24

### Breaking

- **`RESOLVER_BASE_URL` is required, by the node and the resolver, and the
  resolver now receives it.** *(Breaking: a deployment that never set it no
  longer starts. Set it to the public origin your resolver serves at —
  `.env.example` ships `http://localhost:8003` for a laptop — and both services
  read that one line.)* Both binaries fell back to `https://id.odal-node.io`,
  which does not resolve, and the compose file handed the resolver an explicit
  environment with no `env_file` — so it **never saw the operator's value**.
  Measured on a stack configured exactly as the demo runbook said: the node
  signed `http://localhost:8003/01/…/21/…` into every carrier, and the resolver
  answered that very URL with a `307` to the dead host, as did the AAS
  response's canonical `Link`. Every scanned QR code went nowhere while the
  node's own configuration looked right.

  The value now has one reader, `dpp_common::config::resolver_base_url`, which
  both binaries call: required, an absolute `http`/`https` URL with a host, no
  credentials, query or fragment, returned without a trailing `/`. The compose
  file passes it to both services with `${RESOLVER_BASE_URL:?}`, so `odal up`
  refuses before anything starts; under a production profile, `odal up`'s
  preflight also refuses any value naming this machine — `localhost`, a
  loopback or unspecified address, IPv4-mapped included, however spelled. It
  judges the value compose will actually interpolate: a variable exported in the
  shell overrides `.env`, so a stale export was what got signed while the file
  read fine — true of every key the preflight checks, not only this one. A
  refusal never echoes a password, query or fragment from the value. A default here was a guess about where
  another component lives — which is exactly what neither binary can know, and
  a wrong guess is signed into labels that cannot be recalled.

  **A standalone vault requires it too.** *(Breaking for `dpp-vault` run as its
  own binary, which no image or compose file ships.)* It never read the
  variable: it built its passport service through a constructor that defaulted
  to the same dead host, so every carrier it signed pointed there whatever the
  environment said. It now reads the value through the same reader, and the
  constructor takes it as an argument with no default, so no caller can build a
  service that signs carriers without being told where they resolve.

- **The redaction moved to `dpp-domain`, and two things it does differently are
  visible on the wire.** *(Breaking for **newly published** passports only.
  Every public and audience route serves the payload decoded out of the stored
  proof, never a fresh redaction, so no already-published record changes shape
  or stops verifying. Migration: none for stored data; a client that reads
  `productGroupData` must treat an absent key the same as `null`.)*

  `dpp-vault`'s `audience_view` resolved a disclosure policy, ran the filter,
  stripped the proof fields and applied its own fail-closed backstop — a second
  correct implementation of a rule that has one correct implementation in
  `dpp_domain::access::redact_passport`. It is now a call to that function, and
  the policy resolution, proof strip and backstop are deleted rather than kept
  alongside. `public_view`, `audience_view` and `sign_disclosure_views` take a
  `&Passport` instead of a JSON value plus a product group key and schema
  version, because the record carries both and a caller can no longer supply the
  wrong one.

  The two differences were measured across both fixtures and all three audiences
  before the swap, not assumed:

  1. **A passport carrying no `productGroupData` no longer serves
     `"productGroupData": null`** — the key is absent. Reachable, because
     publish does not require product-group data: its whole validation block
     sits inside `if let Some(..)`.
  2. 🚨 **A `productGroupData` key the declared schema version does not declare
     is now dropped instead of defaulting to `Public`.** This is the defence in
     depth this crate never had. Battery v1.0.0 annotates 11 fields and v2.6.0
     annotates 68, so a passport declaring the older version previously served
     publicly every field the newer table holds back — `stateOfHealth` among
     them, the field of a past disclosure defect. A test pinned that leak as
     expected behaviour; it now pins the drop. This narrows, but does not close,
     the coherent-but-wrong-label hazard in `create.rs`'s
     `the_label_must_match_its_payload`.

- **`publishReadiness.passportScope.status` reports six answers where it
  reported three.** *(Breaking: `voluntary` is gone. A record the article does
  not reach now answers `notCovered`, `belowThreshold` or `notYetBinding`
  depending on **why**, and an industrial battery with no declared capacity
  answers `capacityUnknown` instead of `required`. A client matching on
  `voluntary` sees a value it does not know; one treating anything but `required`
  as "no duty" is still correct.)*

  Art. 77(1) was modelled twice — once in `dpp_rules::batteries::passport_scope`
  and once in this repository, under a note calling itself a core candidate
  parked here "so the two repositories are not edited in the same breath". Core
  owns it now, so the copy is gone and this side keeps only what core's function
  cannot decide: whether the record is a battery at all, which date to hand it,
  whether the content gate runs, and what to tell an operator.

  **The two copies had already drifted, and one of them was wrong.** The local
  rule read only the product-group data, so it never saw `placedOnMarketDate` —
  and Art. 77(1) reaches batteries placed on the market **from 18 February
  2027**. A battery placed before that was reported as in scope. It now answers
  `notYetBinding`.

  The wider vocabulary is the point rather than a side effect. "This category
  never owes one", "this unit is under the threshold", "we cannot tell" and "not
  yet" are four different sentences to put in front of an operator, and only some
  of them describe something they can change. Collapsing them into one
  `voluntary` reported an exemption the Regulation grants for reasons it does not
  distinguish.

  An unstated `placedOnMarketDate` is read as **inside** the binding period —
  the same fail-closed direction an undeclared capacity gets. A draft being
  prepared today for a product that will be placed on the market later has no
  date, and answering `notYetBinding` would tell its operator they owe nothing on
  the strength of an unfilled field.

  Unchanged: this node still applies the category content gate to a passport the
  article does not reach, and still says so. Narrowing that gate is core's
  change — `check_mandatory_content` runs inside `Passport::transition_to` and
  this side calls it and cannot skip it.

  **A battery category this build does not recognise stays in scope**, which
  taking the rule from core would otherwise have reversed. Core is handed
  `battery_type.wire_str()` and matches on the name, folding every name it does
  not know in with portable and SLI — so `NotCovered` means both "the article
  does not name this category" and "I do not recognise this name", and the
  second would read as an exemption. `BatteryType` is `#[non_exhaustive]`, so a
  later `dpp-domain` can add a category this workspace takes without a code
  change. `scope_of` checks the typed enum before delegating, because only the
  typed enum can tell the two apart, and reports an unrecognised one as in scope
  with a log line — the same direction an undeclared capacity takes, and the
  same one `wire_status` already took for an unrecognised `PassportScope`.

- **A gate now connects `passportScope.status` to its published enum.** The field
  crosses the API as a plain string, so the object check compares its *type* and
  the enum check cannot reach it at all — that one enumerates Rust enums. A stale
  value survived exactly that gap while this change was being written: the
  contract fixture went on emitting `voluntary` after the vocabulary widened, and
  every existing check passed.

- **`parentPassportRef` is gone; second-life lineage is `derivedFrom`.**
  *(Breaking: `CreatePassportRequest.parentPassportRef` and
  `PassportResponse.parentPassportRef` are removed. The replacement is
  `derivedFrom`, an array of `{ reference, operation }` where `operation` is a
  required `SecondLifeOperation`. A caller sending `parentPassportRef` no longer
  has it read — the field is not renamed, it is replaced by a differently shaped
  one. Migration: send `derivedFrom: [{ reference: <the old value>, operation:
  <which of the four Art. 77(7) operations occurred> }]`.)*

  Two things were wrong with one nullable reference. Regulation (EU) 2023/1542
  Art. 77(7) is plural on both sides — "linked to the battery passport **or
  passports** of the original battery **or batteries**" — so a unit built from
  several predecessors could not be recorded at all. And the article attaches
  different legal consequences to each of the four operations it defines, so an
  edge that does not say which one occurred records less than the article asks
  for.

  **There is deliberately no default for `operation`.** Picking one to migrate
  the old field automatically would invent a legal claim about a unit nobody
  made, which is why the field is required rather than optional with a fallback.

- **A `componentRefs` entry is now a `ComponentRef`, not a bare `PassportRef`.**
  *(Breaking for writers: the reference moves under a `reference` key, alongside
  optional `quantity` and `role`. **Not** breaking for readers — both shapes are
  accepted on the way in, and the two are disjoint, so accepting both requires no
  guessing.)*

  A bill of materials could say what a product is made from and not how much of
  it, which is the question a BOM exists to answer.

  The read tolerance is not politeness. `componentRefs` is part of the **signed
  public view** that other operators' nodes fetch to verify a bill of materials.
  Those passports belong to someone else and are signed: they cannot be
  rewritten, by anyone, ever. Nodes here are independent per-operator
  deployments, so version skew is the steady state rather than a migration
  window.

- **`SEAL_CONFORMANCE_LEVEL` now defaults to the backend's own level — `LTA`
  for all three backends — where 0.13.0 defaulted to `LT`.** *(Breaking for a
  node that leaves it unset: every seal it buys now carries an archive
  timestamp. Set `SEAL_CONFORMANCE_LEVEL=LT` to keep 0.13.0's behaviour.)* Why
  the default follows the backend is under Added, with the local backend that
  now emits the whole `B-LTA` structure. Nothing yet renews an archive
  timestamp before it lapses; the seal audit's `archivalDue` and
  `archivalLapsed` make the window visible in the meantime.

### Fixed

- **🚨 The publish-time compliance gate could vanish, and did.** The gate that
  refuses to sign a passport carrying binding violations was written as
  `if passport_obligation_live(..) && let Ok(determination) = compute(..) && ..`.
  An `Err` from `compute` makes that whole condition **false**, so a failing
  evaluator did not fail the publish — it silently skipped the check. There was
  no log line, no metric, and no difference on the passport between "evaluated,
  no violations" and "never evaluated".

  It was not hypothetical, though it was not seen on the core this release pins.
  Built against core's next schemas, where product identity moves to
  `productIdentifier`, every Wasm plugin still requiring a bare `gtin` began
  returning an error, and passports across nine product groups published with no
  determination and no violation check at all. Core 0.20.0's schemas still carry
  `gtin`, so this release was exposed to the gate vanishing, not to that cause.

  A `compute` failure is now a publish refusal under a new
  `compliance_unavailable` reason, distinct from `compliance_violations` —
  a determination that never came back is not a determination that found
  nothing. `UnknownProductGroup` stays permissive and is logged: nothing being
  registered to evaluate a product group is a deployment shape, not a broken
  evaluator, and refusing there would break every node running without that
  plugin rather than catch anything. The same distinction now logs a warning on
  the draft-creation path, which silently left `complianceResult` empty.

- **🚨 A plugin is no longer handed schema versions it does not support.** Every
  plugin declares a `schema_version_range` and **nothing ever read it**. The one
  call to `check_compatibility` is the load-time ABI gate, which passes `None`
  for the requested version — and `None` skips the schema comparison entirely.
  Its own comment deferred dispatch-time schema selection as "a separate
  concern"; that concern was never implemented, so the declarations were
  decorative and a plugin could fall behind its product group without a word.
  Against the catalog this release pins (core 0.20.0), one had: **furniture**
  declares up to `1.1.0` while furniture is served at `1.2.0`, so this release
  refuses to dispatch to it. The other nine match — measured from each plugin's
  declared range at core `v0.20.0` against that tag's catalog.

  `compute` and `generate_passport_payload` now check the plugin against the
  catalog's current schema version before dispatch, and refuse with
  `plugin_schema_unsupported_total` and an error-level log. The version compared
  is the catalog's rather than the passport's because that is what the data
  actually is by then: stored `productGroupData` is upcast through the lens
  chain on read. A product group the catalog does not know is **not**
  second-guessed — the key came from the data, and refusing an unknown one would
  break the untyped forward-compatibility path rather than protect it.

  🚨 **An empty `supported_schemas` means "declared nothing", not "supports
  nothing", and is dispatched with a warning rather than refused.** That is the
  value `LoadedPlugin::from_file` synthesises for a plugin with no `describe()`
  export, and it lets such a plugin through deliberately so unversioned fixtures
  still run. Refusing it here would not tighten the gate against the defect it
  exists for — a *declared* range that has drifted — it would silently break
  every plugin built before ranges existed. The trust boundary for an
  undeclaring plugin is the publisher signature checked at load, not this check.

- **A printed carrier now keeps working after the passport behind it is
  amended.** `GET /public/dpp/{dppId}` on a `superseded` passport serves the
  record that replaced it, rather than the superseded one's frozen view.

  ✅ ESPR Art. 9(1): the data carrier links to *the* digital product passport for
  the product. A carrier is printed on a physical thing and cannot be recalled,
  so the record it lands on has to stay the current one across an amendment.

  🚨 **This door answered differently from the one beside it.** A passport
  carrying a GTIN gets a GS1 Digital Link carrier, and every `/01/{gtin}` route
  resolves on the GTIN alone — so an amended product's printed label already
  landed on the successor. A passport with **no** GTIN falls back to `/dpp/{id}`,
  and that one served the predecessor: a document describing the superseded
  product, saying `"status": "active"`, pointing nowhere.

  The `active` was not a bug in the status field. The body served on this route
  is the decoded payload of `publicJwsSignature`, verbatim, so every field in it
  was frozen at publish — `status` included, whatever happened to the passport
  afterwards.

  **Which is why the fix is the successor's body and not a status field beside
  it.** An unsigned `currentStatus` could not be trusted — an unauthenticated
  claim on a page whose whole value is that it verifies, behind a resolver cache
  — and could not be reached, since the resolver re-attaches exactly one named
  field from the served body. The successor needs none of that: it is published,
  separately signed, current, and its own `supersedesId` names the passport that
  was scanned. The reader gets the pointer inside a document they can verify.

  A successor that is **not yet published** is not an answer — it has no public
  view, so sending a scan there would move the `404` one step along. Until it
  publishes, the predecessor's own view is the best there is, which is what this
  route served before.

  *(⚠️ Not reached: a passport retired with **no** successor — `archived` at the
  end of retention, `deactivated` at end of life — still serves a frozen view
  whose `status` reads as it did at publish. There is nowhere to send a reader
  and no authenticated way to say "this is over" inside a payload signed before
  it was. That residue is #236.)*

- **An archive timestamp from another seal was accepted as archiving this one.**
  `cades::archival_freshness` verified the token's own signature and its
  authority's window, and never checked that the token was a timestamp of *this*
  signature. An unsigned attribute is covered by nothing in the enclosing
  signature, so a genuine token — real authority, real signature, internally
  consistent — could be pasted in, and the passport reported archival protection
  until somebody else's authority certificate expired.

  ✅ COMPLIANCE-PIN: ETSI EN 319 122-1 V1.3.1, clauses 5.5.2 and 5.5.3. The new
  `ats` module builds and checks the imprint the clause specifies: a
  concatenation of the content type, the signed-data hash, six fields of the
  `SignerInfo` and an `ats-hash-index-v3` naming exactly which certificates,
  revocation entries and unsigned attribute values were covered.

  **The local backend moved with it**, and had to. It emitted an imprint over the
  signer's encoded form and no index at all — documented as a deliberate
  departure, on the reasonable argument that conformance is wasted on a validator
  that rejects a self-signed certificate on its first check. What changed is that
  **the reader in this workspace is now that validator**: left alone, the backend
  would have produced seals its own node correctly reported as unarchived.

  🚨 **The index is checked by containment, not equality**, and the difference is
  the design of the attribute rather than a detail. It lists what was present
  *when the timestamp was requested*, and the clause exists precisely so later
  additions do not invalidate it — the archive timestamp is itself such an
  addition, so an equality check fails on the very signature it was built for.
  Recomputing and comparing wholesale looks stricter and is wrong; it is what the
  round-trip test reported first.

  The rule is `claimed ⊆ present`: an index may name less than is there, and may
  never name **more** — that is how one would go on claiming to protect
  validation material somebody removed after stamping. Both directions are
  pinned, and the removal case is tested in isolation, because the borrowed-token
  case above would be refused on the signer's fields even if index validation
  never ran.

  The hash algorithm is tied down at both ends: an index naming anything but
  SHA-256 is refused rather than compared against hashes computed under a
  different one, and the timestamp's own `messageImprint` algorithm must equal
  the index's before the digest bytes are compared at all.

  A token that cannot be tied to this signature now contributes no date, so a
  seal carrying only such tokens reports `unknown` rather than `current` —
  present, and unreadable *as this seal's*.

  What this does **not** do is prove conformance. The round trip proves this
  workspace's writer and reader agree; if both misread the clause they would
  agree and both be wrong. What is checked against the standard is the code, by
  reading it — not by interoperating with an independent implementation, which
  nothing here can currently do.

- **The published evidence-dossier JSON Schema rejected every dossier carrying a
  seal.** `docs/architecture/evidence-dossier-v1.schema.json` is published as the
  machine-readable description of the format and sets
  `"additionalProperties": false`, which makes an omission a **rejection** rather
  than a documentation gap. It listed ten members; `DossierV1` emits twelve.

  Missing were `qualifiedSeal` — present on every dossier for a sealed passport,
  and the one member carrying an Art. 35(2) presumption — and `componentGraph`,
  present whenever the passport has a bill of materials. So the artifact an
  authority is handed failed validation against the schema this repository
  publishes for validating it, in the two cases that matter most.

  **Nothing ran it**, which is why it drifted while the OpenAPI description of
  the same artifact stayed current: that half is compared against the Rust types
  by the contract suite, and this half was referenced only from a "See also"
  line. `the_published_dossier_schema_lists_every_member_the_dossier_emits` now
  compares it against `DossierV1` in both directions — a member emitted but not
  described, and a member described but never emitted.

  Generating one description from the other was the alternative and was rejected:
  the OpenAPI side marks `QualifiedSealMember` `UNCHECKED` because the dossier
  holds that member as an untyped `serde_json::Value`, so generating from it
  would propagate that hole into the file an outside verifier reads. Giving
  `qualified_seal` a real type would close this, that marker, and the reason the
  new gate can compare only names and not shapes.

  `EVIDENCE-DOSSIER.md`'s Members table had the same two gaps — it did not
  mention a seal at all — and now lists both.

- **A stalled integration test now says which request stalled.** `TestClient`
  used `reqwest::Client::new()`, and **`reqwest` sets no request timeout by
  default** — so a request the server never answered parked until nextest killed
  the test at 120 seconds, with no assertion, no panic and nothing naming the
  call. `publish_serve_cycle::published_passport_is_served_as_the_payload_its_proof_signed`
  failed CI twice that way, each time costing a full integration cycle and each
  time telling nobody anything.

  The client now carries a 30-second timeout — far above what a local container
  needs, far below the harness ceiling — and every request that fails panics with
  its method, its URL and the cause, saying explicitly when the server accepted
  the request and never answered.

  🚨 **This does not fix the stall.** It makes the next one diagnosable, which is
  what the previous two were not. The root cause is still open, and the wider
  surface is untouched: `dpp-node/tests/smoke.rs` builds bare
  `reqwest::Client::new()` in ten places with the same property.

- **A certificate authority mid-rotation was reported as not having signed the
  seal.** `cades::check_path_to` climbs the seal's embedded chain, and at each
  link it took the **first** certificate carrying the issuer's name and returned
  that certificate's verdict. A CA rotating its key publishes the old and the new
  together under one subject name so relying parties do not break at the cutover,
  and a CAdES seal made in that window legitimately carries both.

  Pick the wrong one and the walk returned `NotSignedByThisIssuer`, which
  `qualification::standing` turns into `SignatureNotFromListedCa` — the variant
  this crate reserves for *this CA did not sign it* and documents as the one that
  is an accusation, as against `PathUnverifiable`'s *we could not check*. So the
  failure was not a missed detection. It was a false statement about a provider
  who did nothing wrong, intermittent, and only during a rotation.

  Every certificate under a matching subject is now tried, and the link is
  accepted if any of them verifies. `NotSignedByThisIssuer` is reserved for the
  case where none does, and a candidate whose key cannot be read yields
  `Unverifiable` rather than convicting the CA that holds the other one.
  `qualification::find_issuer_candidates` already worked this way on the
  **listed** side of the same question; this is the embedded side, and the two
  now agree.

  The test builds a real three-level chain — root, intermediate, leaf — with a
  second intermediate under the same subject name that signed nothing.
  🚨 A CMS `certificates` field is a DER `SET OF`, ordered by encoding rather
  than insertion, so which one the walk meets first is decided by bytes nobody
  chooses; left to chance the test would pass about half the time against a
  broken walk. Decoys are generated until one sorts **before** the real
  intermediate, making the adversarial order certain.

- **`no-rsa-private-key` could pass while finding exactly what it looks for, and
  never looked in `cli/tests`.** The gate enforces the claim that suppresses
  `RUSTSEC-2023-0071` — that this workspace holds no RSA private key and performs
  no RSA private-key operation.

  `grep` exits **2** on a path error and **1** on no match, and `if grep …; then`
  reads both as "nothing found" while `2>/dev/null` hid the reason. Bash expands
  `crates/*/tests` only to directories that exist, so a layout where none did
  would have handed grep a literal glob and the whole source check would have
  gone green **while printing its matches to stdout**. Observed against a fixture
  tree with no `tests/` directory: it found a planted `RsaPrivateKey`, printed
  it, and exited 0.

  The status is now read explicitly — 0 found, 1 clean, anything else the scan
  did not run, which exits 2 rather than passing. `cli/tests` joined the scanned
  roots, which is a real gap rather than a hypothetical one: the directory
  exists.

  **The gate now proves it can fail, on every invocation.** `--self-test` plants
  an `RsaPrivateKey` in each root that must be scanned and a direct `rsa`
  dependency in a manifest, and fails if either is not caught. It runs before the
  real scan, because a gate that has not demonstrated it can fail has not
  demonstrated anything.

  🚨 The self-test's list of roots is **written out rather than taken from the
  scan's own list**, and that is the difference between a self-test and a
  tautology. Derived, dropping a root would stop the scan looking there and stop
  the self-test planting there, and the gate would pass — blind to precisely the
  regression it exists to catch. The first version of this fix had that defect
  and it was found by dropping `cli/tests` and watching the gate still pass.

- **The trusted-list fetch cap refused the two documents the vendored `xml-sec`
  fork exists for.** *(No node has run this path yet — the reader is not wired
  into anything — so nothing was broken in the field. What was broken is that the
  two features contradicted each other and no test could notice.)*

  The fork raises a compile-time node-set ceiling so Italy and France verify;
  they carry 65 540 and 65 541 entries against a limit of 65 536. The fetch cap
  was sized at one mebibyte from a survey of "roughly 140 KiB to over 600 KiB" —
  a range that excluded those same two lists, which are 2.72 MiB and 2.43 MiB.

  So `fetch_trusted_list` refused both before verification was ever attempted,
  and the fork's entire purpose was unreachable through this crate's own path.
  Neither feature was exercised: the chain tests read fixtures via `include_str!`
  and never call the fetcher, and the cap was asserted nowhere.

  The cap is now 8 MiB, sized against **every** list the LOTL points at rather
  than against a sample — Germany, the largest, is 5.11 MiB. Asserted against a
  dated measurement of the published set rather than against the repository's own
  fixtures, because sizing it from those would be the original mistake with a
  different sample.

- **A refreshed trusted-list set now reaches a node that is already running.**
  The seal inspector held the lists it was handed at boot and had no way to be
  given a newer set, so a completed refresh pass reached a running node's
  verdicts not at all — only the next restart.

  🚨 That made the feature inert by default rather than in an edge case. The
  first pass runs a minute *after* boot, so on a fresh deployment the set read at
  startup is always the empty one: `TRUSTED_LIST_REFRESH=on`, wait a day, and
  every seal still answered `consulted: 0` with the lists sitting in Postgres the
  whole time.

  The held set is now swappable and a clone shares it, so the composition root
  keeps one handle for the read path and gives another to the refresh task, which
  publishes after each **completed** pass. The read path clones a snapshot and
  drops the lock before any ASN.1 or signature work, so no lock is held across a
  verdict. Both halves of the set — the verified lists and the unchecked
  territories — travel in one struct and can no longer be replaced independently.

- **A cache write that failed was counted as a refresh.** `RefreshStats` was
  incremented before `TrustedListStore::put` was attempted and the error was
  dropped, so the counters described what a pass intended rather than what the
  cache holds — and it is the cache a verdict is answered from. A pass whose
  every write failed still reported a full, healthy refresh.

  🚨 It also left the stale copy the fail-closed rule exists to drop. A territory
  that verified last week and fails today keeps its `Verified` row when the
  `Unavailable` write fails, and since a completed pass now republishes by
  re-reading the cache, that stale row would reach served verdicts with nothing
  in `unchecked` naming it.

  Counting now happens after the write; a failed one increments `unwritten` and
  names the territory, the publish step drops those territories from the
  consulted lists and admits them as unchecked, and a pass that could not write
  comes back in fifteen minutes rather than a day — a failed write is this node's
  own database, which is the most retryable failure in a pass.

- **A product group that contradicts its payload is refused.** A create body
  could carry an explicit `productGroup` and a `productGroupData` whose internal
  tag said something else, and nothing compared them: the explicit value became
  the stored product group and chose `schemaVersion`, while the payload was
  schema-validated against its own tag, so both halves passed.

  🚨 The stored label is what picks the disclosure table the public view is
  filtered and signed under. A coherent-but-wrong label resolves, so the
  fail-closed backstop — which keys on the policy failing to resolve — never
  fired, and every payload field the label's table does not name fell to
  `default_disclosure`, which is `Public`. Battery's table names neither
  `svhcSubstances` nor `disassemblyInstructions`; textile's marks both
  `restricted`. Textile data under a battery label therefore published the REACH
  Art. 33 substance declarations, signed into `publicJwsSignature`.

  Both doors are closed: `POST /dpp` refuses a contradiction with `422`, and
  `PUT /dpp/{dppId}` refuses a patched payload whose group differs from the
  passport's — `productGroupData` is patchable and `productGroup` is not, so
  without that a patch reached the same state by a route that never names a
  product group.

- **The images are compiled by the toolchain their provenance names, from the
  committed lock.** Both Dockerfiles said `FROM rust:1.98-slim-bookworm`, and
  both shipped binaries were built by **rustc 1.96.0** — read out of the
  node binary's own `.comment` section. `rust-toolchain.toml` reached the build
  context, so rustup fetched the channel it names over the base image mid-build:
  the SLSA provenance recorded a base image whose compiler built nothing, and
  the compiler that did was recorded nowhere. The builders now use
  `rust:1.96.0-slim-bookworm`, the toolchain file is kept out of the context so
  the base image's compiler is the only one, and a step in CI's images job
  fails when the tag and `rust-toolchain.toml` disagree — tested in all three
  directions, including its own patterns no longer matching. Dependabot no
  longer proposes `rust` bumps on its own, which is how the tag drifted.

  The published builds also run `cargo auditable build --locked`. The crate
  graph that step embeds is the SBOM's crate list, so it must be the committed
  `Cargo.lock` rather than whatever cargo would have re-resolved in the
  builder.

- **🚨 `odal` erased every stored API key when its key store failed to parse,
  and every profile when its config did.** Both files were read with the parse
  error discarded, so an unterminated string from a hand edit read as "no keys"
  or "no profiles" — and each command that saves then wrote that empty state
  over the file: `odal bootstrap`, `init`, `key create --use`, `key use`,
  `profile create`. Exit status 0, nothing printed, and the real values gone
  from the one place they were kept. Present since the CLI's first release.

  A file that does not parse is now an error naming it, both where it is read
  and at the five places that loaded, fell back to an empty default and saved.
  A missing or empty file is still a fresh install, and a legacy flat
  `config.toml` still migrates — but one that does not parse is an error rather
  than an empty profile set, since saving over it is the same erase one branch
  further down. Nor is a store that cannot be read taken as "no key" when a
  command looks one up, which sent an operator chasing a `401` while the key
  sat intact in the file.

### Added

- **Both published images now carry an SBOM and SLSA provenance.** Read them
  with `docker buildx imagetools inspect ghcr.io/odal-node/<image>:<tag>`. The
  provenance is `mode=max` — source commit, the workflow that built it, the base
  images and the build arguments. The SBOM lists the Debian runtime packages
  *and* the Rust crates, because the Dockerfiles now build with
  `cargo auditable`, which embeds the `Cargo.lock` graph into the binary where a
  filesystem scanner can recover it. `cargo audit bin` reads the same graph
  straight out of a pulled image, so "is the thing I am running affected by this
  advisory" is answerable against the artefact rather than against a lockfile
  someone says matches it.

  🚨 **The two halves only work together.** A plain `cargo build` produces a
  binary that records nothing about itself, so the attestation would be an SBOM
  that is accurate about the base layer and silent about the application — and
  nothing fails when that happens: the image builds, the push succeeds, the
  attestation is still produced. CI now builds both images on any change that
  reaches them and refuses one whose binary carries no dependency graph, which
  is the only thing standing between that silence and a release.

- **`odal snapshot verify <path|url>` — the one check that needs no node.** A
  continuity snapshot carries a signed `validUntil` that the drain re-signs on a
  cadence, and nothing could read it back: `dpp-vc` has shipped
  `verify_snapshot_bound` since 0.20.0 and this repository called it zero times.
  An operator had no way to ask whether what is in their public bucket is still
  good, and the first sign that the drain had quietly stopped would have been a
  consumer reporting an expired copy for a passport that is perfectly live.

  Exit 0 the bound is proven and current, 1 it is not, 2 the check could not be
  made at all. Verifies the **outer** proof only — content served from a snapshot
  still owes the publish-time `publicJwsSignature` check, and the command says so
  in both its rendered and `--json` output.

  🚨 **A missing proof is reported as unverifiable, never as valid.** Stripping
  `snapshotJwsSignature` while leaving the dates behind yields `Absent`, not
  `Expired` — an unproven `validUntil` is not a bound. On a live read `Absent` is
  normal; on a copy off the static tier it means the bound was removed, and only
  the caller knows which it fetched. This command is only ever pointed at the
  latter, so it resolves that ambiguity to "unverifiable" and exits non-zero.

  🚨 **The key is an argument, not a discovery.** `--key` or `--did-url`, exactly
  one required. Reading it from the configured identity URL would have been the
  obvious design and would fail in precisely the outage the static tier exists to
  survive: on the single-binary node, the `did:web` document is served *by the
  node*. `--did-url` remains for deployments where identity is genuinely hosted
  elsewhere.

  🚨 **A key beginning with `-` is a key, not a flag.** The public key is
  base64url, whose alphabet includes `-`, so about one key in sixty-four starts
  with a hyphen and clap read it as an unknown flag — exit 2, on a command the
  operator typed correctly, unfixable by retrying. Intermittent by
  construction: it depends on the operator's key, not on anything they did.

  🚨 **`--did-url` requires HTTPS, on every redirect hop, unless it is loopback.**
  The DID document *is* the trust anchor. Over plaintext, an on-path attacker who
  can rewrite both responses substitutes the snapshot and the key that checks it,
  signs the forgery with their own, and this command prints `CURRENT` — signature
  verification cannot save a check whose anchor the attacker supplied. The
  snapshot's own URL is deliberately **not** restricted: its bytes are checked
  against a key obtained elsewhere, so tampering there shows up as a failed
  verification. Both fetches also cap the body they will buffer, because neither
  `bytes()` nor `json()` bounds one on its own.

- **And now it fills them.** New `TRUSTED_LIST_REFRESH=on`, a daily pass that
  verifies the EU list of trusted lists against the pinned Official Journal
  anchor and then fetches and verifies every Member State's list it names,
  writing each into the cache below.

  ✅ Reg. (EU) No 910/2014 Art. 22, reached for seals by Art. 40 — whether the
  certificate behind a seal was issued by a *qualified* trust service provider is
  a question only a trusted list can answer, and until now nothing supplied them
  at runtime. `qualify` has always taken the lists to consult as an argument.

  🚨 **Off unless asked, and not inferred from `SEAL_PROVIDER`.** A pass reaches
  around thirty external hosts and pulls tens of megabytes, every day, for ever
  — not something to start doing to an operator who has not asked. A node with it
  unset reports that no list was consulted, which is a stated answer rather than
  a claim that an issuer is unlisted. It is not derived from the configured
  backend because the lists answer questions about seals a node *holds*,
  including ones restored from a backup or made under a provider since dropped;
  the seal route's `origin` makes the same argument for reading the stored bytes
  rather than the configuration.

  **A pass is the unit, not a territory**, because completeness is what
  `notListed` claims. So the list of trusted lists is established first and its
  failure abandons the whole pass, leaving the cache exactly as it was — stale
  and honest about its width beats fresh and silent about what is missing.

  **A Member State that cannot be read is recorded, not skipped.** Skipping
  leaves it *absent*, and absent means the list of trusted lists never named it —
  so a country that went down would become invisible rather than unchecked.

  ⚠️ **Any failure to re-verify records the territory unavailable**, including a
  fetch that merely timed out. Keeping the previous copy would mean answering
  from a list this node can no longer confirm is current, and a provider whose
  status was withdrawn yesterday would still read as qualified. The cost is that
  a transient blip narrows the verdict until the next pass; the verdict says so.
  Every named territory is also given a row **before** any of them is read, so a
  node booting mid-pass — or after an interrupted one — reports the ones not yet
  reached as unchecked rather than omitting them. A partial cache would otherwise
  answer `unchecked: 0`, which reads as "as complete as the list of trusted lists
  allows".
  The refinement that would soften it is honouring each list's own `NextUpdate`,
  which the parser does not read yet.

- **The seal route now answers the Art. 32(1) question it was built around.**
  `GET /api/v1/dpp/{dppId}/seal` gains `qualification`: what the EU Trusted Lists
  say about the certificate's issuer, and what the certificate declares about the
  device that held its key.

  ✅ Reg. (EU) No 910/2014 Art. 32(1)(a)–(b) and (f), applied to seals by Art. 40
  — the two legs an ordinary AdES validation does not reach. `qualify` has
  existed since the qualification work landed and **nothing called it**: the
  route could report *who* issued a certificate, which needs no list, and never
  whether that issuer was qualified.

  🚨 **Read `consulted` and `unchecked` before reading `standing`.** `notListed`
  is the only verdict claiming an *absence*, and an absence is only as wide as
  what was looked at. `consulted: 0` means no list was loaded — the answer is
  about nothing, and it is what a node with the trusted-list refresh switched off
  reports for every provider seal, qualified or not. Even at its widest this is
  not "not qualified in law": a provider can be qualified and its Member State's
  list wrong.

  **The lists are read once, at boot.** The inspector is called from read
  handlers, and one that could reach the database — let alone the network — would
  put that work on the path of a request somebody is waiting on. The cost is that
  a refresh landing afterwards does not reach a running node's verdicts until it
  restarts, which every verdict makes visible by reporting how many territories
  it consulted.

  `IssuerStanding`, `SealQualification` and `UncheckedTerritory` moved from
  `dpp-seal` into `dpp-types`, joining `SealOrigin`, `SealBinding`,
  `CertificateStanding` and `ArchivalFreshness` — which were already declared
  there and computed in the seal crate. `dpp-vault` serves these and reaches the
  seal crate through one trait, so the shapes had to sit below both. The logic
  did not move.

  *(⚠️ The lists are questioned about `sealedAt` — this node's clock when the
  backend answered, not an attested time. Feeding the seal's own timestamp token
  in would make the verdict stronger and is the other half of the
  timestamp-authority work.)*

- **A battery passport can now be created with its life status.** `lifeStatus`
  on `POST /dpp`, accepting `original`, `repurposed`, `re-used` and
  `remanufactured`.

  ✅ Annex XIII point 4(c) of Reg. (EU) 2023/1542, which enumerates the literal
  values the status is "defined as".

  🚨 **It could not be set by any means before this.** The field is in core's
  `PROTECTED_PATCH_FIELDS`, so `PATCH` refused it; the create body had no field
  for it; and the handler wrote a literal `None` under a comment saying the value
  was "set by the life-status transitions" — of which there were none. So every
  passport this node produced carried `None` permanently: the read route served a
  field nothing could fill, the OpenAPI documented it, and core's lineage rule
  that checks its consistency had nothing to check.

  **A create-time field rather than a transition**, because Art. 77(7) makes each
  operation produce a *new* passport — a repurposed unit is created as
  `repurposed`, with a `derivedFrom` edge naming the operation that produced it.
  There is nothing to transition: the predecessor keeps its own record and its
  own status.

  ⚠️ **`waste` is refused at create.** It is the one value that happens to a
  record which continues, and under Art. 77(7)'s second subparagraph it moves
  responsibility as well — so it belongs to a versioning event on the passport
  becoming waste, with an audit trail, rather than to the creation of a fresh
  record. That route does not exist yet; accepting the value here would have let
  a caller record the end of a life this node never saw.

  Refused for every product group but battery: only Reg. (EU) 2023/1542 defines
  this vocabulary, and a textile passport asserting `original` would borrow a
  battery term for a question its own instrument does not ask.

  **Omitting it stays lawful, and publish does not refuse it.** For a battery it
  reads as *not stated* rather than *not applicable*; the lint result says so
  instead. A default would put a claim about a unit onto a record that is about
  to be signed, and a published passport is corrected by a successor rather than
  edited.

  The importer sends `None`, for the same reason it sends no `derivedFrom`: a CSV
  column cannot express a cross-operator predecessor, and core's lineage rule
  asks that a status be supported by a derivation edge — so an imported
  `repurposed` would be exactly the defect that rule catches.

- **Every change to a passport is now archived, and the version that was current
  at any past moment can be read back.** New `odal.passport_version` (migration
  `0040`), `dpp_types::audit::PassportVersionStore` + `PassportVersion`,
  `PgPassportVersionRepo`, the `ArchivingPassportRepo` decorator, and
  `GET /api/v1/dpp/{dppId}/versions` (with `?asOf=<RFC 3339>`).

  ✅ EN 18221:2026 clause 4.2, one of the six standards cited by Commission
  Implementing Decision (EU) 2026/1736, and so one of the six that carry the
  ESPR Art. 10(4) presumption of conformity.

  🚨 **This is not what `status = "archived"` means, and the two were never
  related.** That status is a terminal lifecycle state reached after the ESPR
  retention period, at which point a record stops changing. The clause's
  *archiving* is the retention of historical versions of a passport that is
  still live. Anyone mapping this system onto the standard by name would have
  ticked a box that was not ticked: before this, **no historical version of any
  passport was retained anywhere**. The audit trail records *that* a change
  happened and by whom, and on the update path carries no metadata at all, so it
  could never reconstitute a passport; continuity snapshots hold one redacted
  public view per passport, refreshed rather than versioned. The word collision
  is real and is being resolved where the status lives, in `dpp-core`.

  **Archiving is a property of the repository, not of each write path.** The
  clause says *all* changes, and a rule of that shape cannot be left to callers
  to remember — the next write path added is the one that forgets, and nothing
  fails when it does. Every mutation in this workspace reaches the database
  through `PassportRepository`, so the decorator wraps that one handle and
  archiving becomes something a write path cannot avoid. `update_batch` is
  covered by *not* being overridden: its trait default loops over `self.update`.

  **What is archived is the state the change replaced**, stamped with the moment
  it stopped being current — so the first change to a passport records the
  initial version, which is the one the clause names. `create` archives nothing;
  the clause begins at the first change, and the live record already answers for
  every moment before it. Each row is the complete document rather than a diff,
  so a retrieval is a read and not a replay down a chain where one corrupt link
  loses everything after it. Rows are append-only, enforced by a trigger as well
  as by the app role's grants.

  `?asOf` returns the version current at that instant, and `404` when none
  covers it — either the passport had not changed by then or the moment is after
  its most recent change. In both cases the live record is the state at that
  time, which `GET /dpp/{dppId}` already serves, so this route does not return
  it and "which version is this" stays answerable.

  ⚠️ **Operator-scoped only.** The clause restricts an archived attribute
  exactly as the same attribute is restricted in the *current* passport, which
  for an operator reading its own passport means not at all. Serving
  versions to a credential-scoped reader means running the **live** passport's
  disclosure policy over the archived document; no such route exists yet, and
  adding one without that step would disclose fields the current passport
  withholds.

- **The seal audit now notices archival protection running out.**
  `SealAuditReport` gains `archivalLapsed`, `archivalDue`,
  `archivalUnverifiable` and `renewalPassports`, with matching gauges.

  `B-LTA` is now the default level, so every seal this node produces carries an
  archive timestamp — and every one of them expires. The read route has reported
  that per passport since the freshness signal landed; what nothing could answer
  was the estate-wide question, *how many of my seals are about to stop being
  verifiable*, without opening them one at a time. The audit already walks every
  stored seal, so it asks while it is there rather than walking twice.

  **Three states, three different actions**, which is why they are three counts:

  - `archivalDue` — expires within 90 days. A **reporting** threshold, not a
    purchase trigger: nothing here buys a renewal. The window between "due" and
    "gone" is the only one in which renewing is routine rather than an incident.
  - `archivalLapsed` — already gone. The seal still verifies; what it no longer
    carries is the thing `B-LTA` exists to provide.
  - `archivalUnverifiable` — an archive timestamp that cannot be used, because it
    does not parse **or because it is not a timestamp of this seal**. 🚨 Not a
    renewal candidate: renewing carries existing protection forward and there is
    none here, so it belongs beside `broken` in an operator's attention. That
    distinction only became expressible once the binding check existed.

  A seal below `B-LTA` stays silent rather than counted — it was never promised
  long-term protection, and reporting it would raise an alarm about a commitment
  nobody made. A seal whose **certificate** failed is silent here too: it has one
  problem, and renewing its archive timestamp is not the fix, so it is counted in
  `certificateFailed` and asked nothing further.

  `renewalPassports` is capped like `brokenPassports`, and gains its own
  `renewalTruncated` rather than sharing `truncated`. Two capped lists fill
  independently, and one flag covering both would report a complete list as cut
  short — or, worse, a cut-short one as complete.

  *(Nothing re-stamps anything. This is the noticing half; the drain that acts on
  it needs to know what a provider offers — a distinct re-timestamp operation or
  only a full re-seal — and that is not knowable from here yet.)*

- **A node can now keep the trusted lists it has verified.** New
  `odal.trusted_list_cache` (migration `0039`), `dpp_types::trust::TrustedListStore`
  and `PgTrustedListRepo`, plus `VerifiedTrustedList::content` and
  `::from_store` for the round trip.

  One row per territory the EU list of trusted lists names, in exactly one of two
  states — **verified**, carrying the parsed list, the digest of the certificate
  that signed it and when the check ran; or **unavailable**, carrying why. A
  database `CHECK` enforces exactly one, because keeping those apart is the
  entire value of the table: a verdict of "no list names this issuer" is a
  statement about the Union only while nothing is unavailable — and at the time
  of this release Germany was, which is why the distinction is in the schema
  rather than in a comment.

  A territory **absent** from the cache was never named by the list of trusted
  lists. A territory recorded unavailable was named and could not be read. Those
  are different facts and a verdict needs both.

  **The parsed form, never the documents.** The Union is roughly 40 MB of XML and
  Germany alone is 5.11 MiB; parsed down to providers, services, histories and
  certificates it is a fraction of that. `MAX_TRUSTED_LIST_BYTES` bounds a
  hostile *fetch* and is not a retention budget.

  🚨 **`from_store` is the one constructor that trusts a record instead of
  bytes.** Every other path into `VerifiedTrustedList` runs
  `verify_trusted_list`, so holding one is evidence the check ran on those bytes;
  this one is evidence it ran somewhere earlier and was written down. That is a
  real weakening, taken deliberately: the alternative is canonicalising and
  checking an XAdES signature over a multi-megabyte document every time a seal is
  inspected, and a cache that re-does the work it caches is not one.

  `put` is per-territory rather than a bulk replace, and that is load-bearing: a
  refresh failing for one Member State must leave every other row alone, **and**
  must leave that row's previous good copy in place rather than emptying it.

  *(Nothing fills the cache yet — the refresh policy is a separate decision, and
  what a node reports while the cache is cold is another. This is the storage and
  the round trip, which are what those need to exist first.)*

  Deliberately **not** a record of validations. Under Reg. (EU) No 910/2014
  Art. 33, reached for seals by Art. 40, a qualified validation service is a QTSP
  service whose result carries the provider's own seal. Nothing stored here is
  signed and nothing here is qualified — a row is this node's note that it read a
  published list.

- **Trusted-list signatures are checked against the transform profile the law
  mandates.** New `LotlRejected::NonConformantProfile` and the same on
  `TrustedListRejected`: the `ds:Reference` with `URI=""` must carry exactly one
  `ds:Transforms`, holding exactly two `ds:Transform` — enveloped-signature then
  exclusive canonicalization, in that order.

  ✅ COMPLIANCE-PIN: CID (EU) 2015/1505 Annex I, Chapter II, the "Signature
  element (clause B.1)" section inserted by CID (EU) 2025/2164, Annex, point (3).
  Applicable since 29 April 2026.

  **Transforms decide what was actually signed**, so a permissive chain is the
  classic signature-wrapping surface: a signature can validate perfectly and
  cover something other than the document being read. The narrowness of the
  profile is the point of it, and it is checked *before* the signature — a valid
  signature must not be able to excuse a chain the law does not permit.

  **The gap was confirmed, not assumed.** `xml-sec`'s
  `TransformPolicy::allowed_algorithms` is documented as "`None` accepts every
  implemented algorithm" and defaults to `None`; the implemented set includes
  XPath and XPath Filter 2.0. An injected XPath transform is not merely accepted
  in principle — in the negative test it is **evaluated**, running 5800 context
  evaluations before an unrelated resource ceiling stops it.

  Only the `URI=""` reference is constrained. Both published documents carry a
  second reference to the XAdES `SignedProperties`, which the clause does not
  govern and which constraining would refuse every real trusted list.

  Separate from `SignatureInvalid` deliberately: a non-conformant profile is a
  problem at the publisher, a bad signature is an altered document, and the two
  send an operator to different people.

  **`URI` and `Algorithm` are read only as attributes in no namespace**, the
  form XMLDSig declares them in, through a helper rather than
  `Node::attribute`. Since `roxmltree` 0.21.0 an unprefixed
  `Node::attribute("URI")` matches any attribute whose *local* name is `URI` —
  `x:URI` included — and returns the first in document order, which on a
  network-fetched list is the document's to choose. A decoy `x:URI=""` ahead of
  a real `URI="#elsewhere"` would make a fragment reference read as the
  document-wide one, and a decoy `Algorithm` naming the mandated transform ahead
  of a real XPath would hide exactly the permissive chain this check refuses.
  Two cases in `signature_profile` pin it, and both fail against the plain
  lookup.

- **A verified list of trusted lists now says whether the pin it verified
  against is still the notice in force.** New `AnchorFreshness` on
  `VerifiedLotl`: `Current`, `Superseded { lotl_names }`, or `Unknown`.

  The trust anchor is pinned from an Official Journal notice rather than chained
  to a certificate authority, and the Commission republishes that notice. A pin
  nobody refreshes eventually meets a LOTL signed by a certificate it does not
  name and fails closed as `NotAnchored` — on a date nobody has in a calendar,
  looking like an outage rather than a lapsed pin. This is the only warning
  before that.

  **A signal, never a verdict.** A superseded pin keeps verifying until the
  certificates actually rotate, and that window is the only chance to refresh
  without an outage — so folding this into `LotlRejected` would refuse documents
  that verify perfectly and turn the early warning into the thing it exists to
  prevent. `a_superseded_pin_does_not_refuse_a_document_that_verifies` pins that.

  **`Unknown` is not `Current`.** A document naming no notice cannot be checked,
  and reporting it as up to date is how a staleness signal goes quiet at the
  moment it matters.

  Reported and logged: the caller that most needs to act on it is an operator
  reading logs, not the code holding the `VerifiedLotl`.

  The check rests on the document listing its notice **first** in
  `SchemeInformationURI`, ahead of the pivot chain and twenty-three per-language
  legal notices. That ordering is asserted against the real published document
  rather than trusted, so if it ever changes the result is a red test rather than
  a comparison against a pivot URL.

- **Three defects found in review, in the checks added above.** Each is the same
  class the subsystem exists to prevent, which is why they are listed rather than
  quietly fixed:

  - **A failed database read published a clean bill of health.** `audit_seals_once`
    reported an unreadable batch as an empty one, and an empty batch is how a walk
    says it reached the end — so a blip during the first batch of a walk stored a
    completed report saying nothing was checked and nothing was broken. It now has
    three outcomes, not two, and the caller keeps its cursor and publishes nothing.
  - **A stale CRL could outrank a later revocation.** The revocation reader
    answered from the first list that verified; `SignedData.crls` is a SET, so
    the order deciding it was an encoding accident. Every applicable list is now
    read, a revocation anywhere ends the search, and the newest clean answer wins.
  - **A missing CRL masked a proven expiry.** `TRY_LATER` was returned before the
    validity window was considered, so a certificate proven expired at an attested
    time reported as an unanswered question rather than as a failure. Everything
    provable is now decided first, in order of severity.

- **The seal audit, the dossier verifier and the repair route now act on the
  certificate's standing** (#329). The check existed and was served; nothing
  decided anything with it, so a seal made under a certificate that had been
  revoked — or had expired, with an attested time to prove it — was counted
  `sound`, passed the dossier's `qualifiedSeal` check, and was refused by the
  repair route with "this seal verifies".

  `certificateFailed` is its own count on the audit report, its own gauge
  (`seal_certificate_failed`) and its own line in `odal seal status`, **apart
  from `broken`**, because the two need opposite responses: a broken seal is
  worth replacing, and a seal made under a revoked certificate would only be
  replaced by another from the same certificate. The repair route says exactly
  that instead of sending the operator away satisfied.

  Where nothing attests *when* the seal was made, the same observation stays
  `indeterminate` and the seal stays in `sound` — a certificate that has expired
  since is the ordinary state of an old seal, not a defect in it.

- **A timestamp is refused when its authority's certificate could not have made
  it** (#331). The token's signature verifies for ever and `genTime` is whatever
  the signer wrote, so the authority's validity window is the only thing inside a
  token that limits when it could have been produced — and nothing read it.

  That mattered more after #322 than before: `judgedAt.attested` is what decides
  whether a certificate finding is a failure or an open question, so a token
  minted under any key at all could move an expired certificate back inside its
  window. The imprint check binds a token to this signature; it does not stop
  someone who can edit a stored seal from minting their own.

  Both timestamp readers now apply it — the signature timestamp and the archival
  one. **The other half is still open**: whether the authority is one anybody
  trusts is a Trusted List question about the `TSA/QTST` service type (Art. 42),
  which needs #324.

- **A seal whose certificate chain runs out is reported as such, not as an
  unlisted provider** (#323). The third gap that issue named.

  Matching already considered every issuer name the seal's embedded certificates
  refer to, so a seal carrying its intermediates reaches a listed root several
  links up. A seal that does *not* carry them used to report `notListed` — a
  statement about the Union's Trusted Lists — when the supportable statement was
  about the seal: the link that would have led to a listed CA was never shipped.

  `IssuerStanding::ChainIncomplete` now says which, and names the certificate
  that was missing so it can be acted on. The remedy is the provider's generator
  setting, not their qualification: ETSI EN 319 122-1 clause 5.2.1 asks for those
  intermediates where a signature is to be validated through a Trusted List.

  The strong finding is kept where it is earned — a chain that ends at a
  self-issued root no list names is still `notListed`, and
  `a_complete_chain_to_an_unlisted_root_is_still_unlisted` pins that the two did
  not collapse into one.

- **The seal certificate's validity window and revocation are now checked**
  (#323) — `certificate` on `GET /api/v1/dpp/{dppId}/seal` and in the evidence
  dossier's `qualifiedSeal`.

  The second limb of Reg. (EU) No 910/2014 Art. 32(1)(b), reached for seals by
  Art. 40: a qualified certificate must have been **valid at the time of
  signing**. Nothing read `notBefore`/`notAfter`, and no revocation list was ever
  consulted, so a seal made with a long-expired or revoked certificate reached
  the same verdict as one made yesterday.

  **The verdict turns on which moment is used.** The moment is the *attested*
  sealing time — the timestamp token inside the seal, whose signature and imprint
  are both checked — and this node's clock only as a marked fallback. An
  out-of-window certificate is `totalFailed` / `expired` against a proven moment
  and `indeterminate` / `outOfBoundsNoPoe` against an unproven one, because
  certificates expire, sealed passports outlive them by years, and an expired
  certificate today says nothing about a seal made while it was good. The same
  asymmetry applies to revocation: a certificate revoked *after* a seal was made
  does not unmake the seal.

  **Revocation is read from the seal, never fetched.** A CRL distribution point
  is a URL inside a certificate an operator was handed, and following one would
  have a background task issue requests to an address the input chooses. ETSI
  EN 319 122-1 puts revocation values in `SignedData.crls` from `B-LT` upward
  precisely so a long-term seal can be checked offline — so a `B-LT` or `B-LTA`
  seal is answerable and a `B-B` one honestly reports `indeterminate` /
  `tryLater`.

  **A CRL is checked before it is believed, in both directions.** It must come
  from the certificate's own issuer *and* verify under a certificate the seal
  carries. The obvious attack is forging a revocation; the less obvious one is
  the reverse — an unsigned empty list would otherwise *clear* a revoked
  certificate — and
  `a_crl_naming_the_issuer_but_signed_by_another_key_is_unusable` pins it. That
  is the same asymmetry #323 was opened about, one level down.

  Still not `SealChecks::QualifiedValidation`: Art. 32(1)(f) is a declaration
  this node cannot confirm, and (c), (d) and (h) are unasked. What changed is
  that two of the gaps named in that issue are now closed rather than listed.

- **A seal's reading is now also reported in ETSI EN 319 102-1's vocabulary** —
  `validation` on `GET /api/v1/dpp/{dppId}/seal` and in the evidence dossier's
  `qualifiedSeal`, with the audit's counts documented in the same terms.

  That standard is what CIR (EU) 2025/1945 points at for validating a qualified
  seal, so it is the vocabulary an auditor's own tooling reports in. The field is
  derived from `binding` and checks nothing extra.

  **It never says `totalPassed`, and the type cannot express it.** Clause 5.1.3
  puts "the constraints applicable to the signer's certificate have been
  positively validated" among that indication's conditions — a certificate path
  built and validated to a trust anchor, under a policy. This node builds none.
  (The certificate's *validity window* and its revocation material are checked;
  that arrived with #323, later in this entry.) So a seal that demonstrably
  covers this passport's signature reports `indeterminate`: nothing has failed,
  and not everything has been checked. Reading `coversThisSignature` as a
  validation pass is exactly the misreading this makes impossible.

  The rest of the mapping: a broken seal is `totalFailed` / `sigCryptoFailure`,
  and the standard makes that verdict **stable** — additional validation data
  cannot lift it — which is the principled reason a replacement seal is worth
  buying for those and for nothing else. A seal over a superseded signature is
  `totalFailed` / `hashFailure` *against this passport's current signature*,
  while remaining a sound attestation of the signature it does cover. An
  unreadable seal is `indeterminate` with no sub-indication: none of table 6
  fits, which is the standard's own custom-diagnostic case, and `binding` is the
  diagnostic.

  `QualifiedSealMember` in the dossier schema was five fields behind what the
  dossier actually carries; it now documents all of them.

- **The seal audit now survives a restart, bounds what a pass is about, and has
  a configurable cadence** (#328).

  Three changes to the same walk, each fixing something the first version of it
  could not.

  **Its position and its last result are stored** (`ops/pg/0038`). Keeping only
  the result would not have been enough: the failure worth fixing is a node whose
  estate takes longer to walk than the node goes between restarts, and such a
  node never produces a result to keep — it would start from the beginning every
  time, for ever, while doing every bit of the work. With the cursor stored, the
  walk accumulates instead. `audit: null` now means *no pass has ever completed
  against this database*, rather than none since this process started.

  **A pass is a statement about the seals that existed when it began.** Seals are
  written while a walk runs, and which of them a pass happened to see depended on
  where its cursor had reached — so "checked 1,204" described a population nobody
  could name. Skipping the newer ones costs no coverage: the drain checks a
  seal's binding before accepting it, so one written mid-walk was verified as it
  landed. A seal that cannot be dated is kept, because not knowing when something
  was sealed is not a reason to stop looking at it.

  **`SEAL_AUDIT_BATCH` and `SEAL_AUDIT_INTERVAL_SECS`** set the rate, and the
  boot log now says what the configured rate buys for this node's estate —
  warning when a full walk would take longer than 24 hours. That ceiling is not
  ours: CIR (EU) 2025/1945, which pins how a qualified seal is validated under
  Art. 32(3) and Art. 40 of Reg. (EU) No 910/2014, allows revocation information
  for a signing certificate to be at most 24 hours old, so a slower walk could
  not support that check once this node performs it (it does not yet — #323). An
  unparseable value fails the boot rather than falling back to the default:
  believing seals are checked hourly while they are checked daily is the failure
  this whole surface exists to prevent.

- **`odal seal repair <id>`** — the CLI half of the repair route below. Reports
  whether the broken seal's row was re-armed or the signature was simply queued
  for the first time, and prints the node's own note about what it costs. A
  refusal is an error rather than a printed verdict: the operator asked for an
  action and the node declining to spend is not a quieter kind of success. The
  audit block in `odal seal status` now points at it beside each named passport.

- **`POST /api/v1/dpp/{dppId}/seal/repair`** (admin) — re-seal a passport whose
  stored seal does not verify (#328).

  **This buys a second seal for a digest already paid for**, which is why it is a
  route and not a sweep. The repair sweep cannot do it and says so in its own
  code: it only queues passports carrying *no seal at all*, which is what lets it
  run unattended without spending money twice. A broken seal is the case where
  spending it again is right — the row was paid for and carries nothing, so the
  passport is published and, in substance, unsealed. That decision belongs to
  whoever pays, taken per passport.

  **It refuses unless the seal is demonstrably broken**, and the seal is opened
  and checked *at the moment of the request* rather than read from the audit's
  list, which could be hours old. A sound seal, a superseded one, one this node
  cannot read, a passport with no seal, and a node with no sealing backend
  configured are each refused with a `422` saying which — that last one because
  queueing where nothing drains would answer "repaired" to an operator for whom
  nothing will happen.

  The replacement covers the passport's **current** signature. Where the passport
  was re-published since, that signature has never been sealed, so nothing is
  re-bought and the action is `queued` rather than `rearmed`.

  Not idempotency-keyed and does not need to be: a seal row is keyed by
  `(passport_id, payload_hash)`, so a retried request re-arms a row that is
  already pending, which is a no-op — and a second repair after the replacement
  lands is refused because the new seal verifies.

  `SealOutbox::rearm_sealed` is the only path that moves a `sealed` row, and
  `rearm_sealed_leaves_rows_the_drain_owns_alone` pins that it moves nothing
  else: a `pending` row re-armed underneath the drain would have its backoff
  reset on every call.

- **`GET /api/v1/seal` now reports what the seal audit found, and names the
  passports** (#328). The counts beside it describe outbox rows and passports
  carrying *no* seal; `audit` describes seals that exist and do not stand up — a
  condition neither can see, since both ask whether the seal member is absent and
  a worthless seal is present.

  **`null` means no pass has completed, not that nothing is wrong.** The pass
  walks the estate in bounded batches and starts over, so the report is empty
  until the first one finishes and absent entirely where no audit runs (it now
  survives a restart — see below). Reporting a zero for a check that has not run
  would be the one answer worse than reporting nothing. `completedAt` travels
  with it, because on a large deployment these numbers are hours old by
  construction.

  The list of broken passports is capped and says so through `truncated`: a node
  with thousands of broken seals has one problem, not thousands, and the count
  states its size. The audit also got its own cadence — a minute rather than the
  sweep's hour — because it is a scan that wants to finish rather than a backstop
  for a rare divergence, and nothing it reports is usable until the walk has been
  all the way round.

- **A stored seal that is broken is now found, rather than looking healthy**
  (part of #328). The repair sweep and the operator rollup both ask the database
  whether a passport's `seal` member is **absent** — so a seal that is present
  and worthless answers "no" and is invisible: not swept, not counted, healthy in
  every number the node reports, while the passport is in substance unsealed.

  Whether a stored seal stands up is cryptographic rather than relational, so no
  widening of that query could reach it. A background audit walks sealed
  passports in bounded batches from a cursor, opens each CAdES through the same
  reader the drain uses to accept one, and logs and counts what does not verify
  (`seal_broken`). Restarting at the end rather than stopping, because a
  seal sound today can be corrupt tomorrow.

  **It reports and does not repair.** The existing sweep carries a guarantee
  worth keeping — it cannot double-bill, because it only queues passports
  carrying no seal at all — and re-queueing a broken seal breaks exactly that:
  the row was paid for, and buying a second seal is justified only because the
  first is worthless. That is a decision to take knowingly, not one for a
  background loop on an operator's behalf. Repair is its own change.

  Two things are deliberately not findings. A seal over a **different** digest is
  ordinarily a passport re-published after sealing, which the read route already
  reports as `superseded`. A seal this node **cannot read** is counted apart:
  treating "cannot check" as "broken" would make every seal from a backend
  emitting an unparsed format look like corruption.

- **The seal route now reports both the level asked for and the level the bytes
  carry.** `conformanceLevel` is what this node requested, recorded on the
  envelope; `evidencedLevel` is what `cades::evidenced_level` finds in the CAdES.
  Neither was served at all.

  The pair is the point. A provider enabled for a weaker profile than was paid
  for returns a seal that is correct in every record this node keeps and stops
  verifying when its signing certificate expires — years later, on a passport
  that is retention-locked and cannot be re-sealed. The drain already logs that
  mismatch as it happens; serving both makes it answerable afterwards, from the
  seal rather than from a log nobody kept. The CLI calls it `DOWNGRADED`.

- **`odal seal status` and `odal seal status --all` render the new fields.** The
  CLI is the surface a sandbox demo is driven from, and it showed none of them:
  who issued the seal, whether it binds to the passport, or what tier the
  configured backend resolved to. `SELF-SIGNED`, `PROVEN`, `BROKEN` and `ghost`
  are called out rather than left to be inferred from a field name.

  The issuer is passed through the existing `plain()` sanitiser, and it is the
  sharpest case in that module: a distinguished name read out of a certificate
  **inside a seal** is the least node-chosen string the CLI displays, so it is
  exactly where an ANSI escape would be put to forge output under the CLI's own
  labels.

- **A seal now reports whether its archival protection is still live** (#325).
  An archival timestamp is what keeps a `B-LTA` seal verifiable after its signing
  certificate expires — the whole point for a retention-locked passport, which
  outlives every certificate involved. **It expires too**: its own timestamping
  authority's certificate has a validity period, and ETSI's long-term profiles
  expect re-timestamping before that. Nothing here renews, and
  `evidencedLevel` reports `baseline-lta` from the *presence* of the material —
  correctly, since the material is there — so a seal whose archival protection
  lapsed years ago read exactly as it did the day it was bought.

  `archival` on the seal route and in the dossier: `notArchived`, `current` with
  the date to renew by, `lapsed` with the date it went, or `unknown`.
  **A signal, not a verdict** — a seal nearing its renewal date still verifies,
  and that window is the only chance to renew without an outage — and no
  threshold is applied, because how much notice is enough is the reader's policy.
  `notArchived` is kept distinct from `lapsed`: a `B-LT` seal was never promised
  long-term protection, and calling it lapsed would raise an alarm about a
  commitment nobody made.

  One thing it does **not** establish: that the archival timestamp covers *this*
  seal. The `archive-time-stamp-v3` imprint is over the concatenation clause
  5.5.3 specifies plus an `ats-hash-index-v3`, neither of which this crate builds
  or reads — the same departure the local backend documents from the writing
  side.

- **A seal's attested time is now read, having been pointed at and never
  reached.** `sealedAt` is the sealing node's own clock — an unattested claim by
  the party that bought the seal — and that field's documentation has always said
  the only place an attested time can be is the time-stamp token inside
  `sealValue`. Nothing read it. `attestedSealedAt` now does, on the seal route
  and in the dossier.

  **Checked, not merely read.** The `signature-time-stamp` attribute is
  *unsigned*: the seal's own signature does not cover it, so swapping the whole
  token costs nothing. So the token's own signature is verified, and its imprint
  is matched against this seal's signature per EN 319 122-1 clause 5.3 — without
  that second leg a genuine token lifted from another seal, sound in every way
  and saying a different time, would be accepted.
  `a_timestamp_token_from_another_seal_is_refused` does exactly that swap;
  with the imprint check removed it reports the other seal's time.

  **Attested is not trusted.** A qualified time stamp is a QTSP's service
  (Art. 42) with the presumption of accuracy attached (Art. 41(2)); establishing
  that is a Trusted List question about the `TSA/QTST` service type, which this
  node cannot yet ask. A self-signed authority's token verifies perfectly and
  means nothing — which is what the local backend produces.

  The `TSTInfo` ASN.1 now has **one** definition, in `cades`, used by the local
  authority for writing and the reader for reading; and the signature check that
  both the seal and its token need is one function rather than two copies.

- **The dossier now says who issued its seal, and what level the bytes carry.**
  It named *which* certificate — a thumbprint, enough to ask an auditor's
  question about and not enough to answer the first one anybody has. A
  self-signed development seal and a QTSP's were otherwise the same field, and
  telling them apart meant parsing the CAdES by hand. `qualifiedSeal.origin` is
  the fact that decides whether anything else in that section carries weight, so
  it travels with it. `qualifiedSeal.evidencedLevel` joins it, because a seal
  weaker than ordered was visible only in a drain log no dossier reader has.

- **Verifying a dossier now checks its seal, rather than only hashing it.** The
  verifier ran eight checks and none looked at the seal — it was covered by
  `content_integrity`, which catches substitution and says nothing about whether
  the seal means anything. `qualified_seal` is now a check of its own.

  It needs no database, no node and no network: a dossier carries the CAdES
  **and** the compact JWS that seal should cover, which is the point of the
  format, since whoever opens the file is usually neither the issuer nor the
  node. Nothing stored in the dossier is trusted to answer it — neither its
  `payloadHash` nor the `binding` the generator wrote — both are recomputed from
  `signedOverJws`. The generator's claim is evidence of what it believed; this
  check says whether it was right.

  `Absent` rather than `Fail` wherever the question could not be put: no seal, no
  seal reader supplied, or bytes this build cannot parse. A dossier marked failed
  because nobody looked would be worse than one marked unchecked.

- **The evidence dossier now states whether its seal covers the signature it is
  served beside.** The dossier carries the seal, the passport's compact JWS and
  its digest, so a verifier holding only that file has everything needed. The JWS
  is the passport's **current** one — and a passport re-published after sealing
  carries a seal over the *previous* signature until the drain catches up, a
  window with no end if the drain has exhausted. Pairing the two silently handed
  an authority a seal that does not verify against the document beside it, which
  reads as tampering rather than as the stale seal it is. `qualifiedSeal.binding`
  now says which. Reported rather than blocking generation: a dossier must be
  producible in whatever state the passport is actually in.

- **A seal can now be proven bound to its passport, from the seal's own bytes.**
  `GET /api/v1/dpp/{dppId}/seal` gains **`binding`**: whether the stored seal
  actually covers this passport's current signature, read out of its
  `messageDigest` signed attribute (RFC 5652 §11.2) after checking the signature
  over it.

  Until now the only seal-to-passport link was an outbox row recording what this
  node *asked* a backend to seal. That record is useful — it survives a seal that
  will not parse, and spots a re-published passport with a string comparison —
  but it is bookkeeping, not evidence. A seal restored from a backup has no such
  row; a seal stored against the wrong passport has a row that agrees with itself
  and nothing else. The route's own note said as much: *"only the validator
  establishes which digest the CAdES actually covers."* The node can now do it.

  **The signature is checked before the digest is read**, and that ordering is
  the point. The attribute is plain DER and trivial to rewrite, but it sits
  inside the signature, so rewriting it breaks the seal rather than retargeting
  it. `a_seal_cannot_be_retargeted_by_editing_the_digest_it_names` forges exactly
  that edit; with the check removed it reports `coversThisSignature`, which is
  what makes the test worth keeping. `notIntact` therefore reports **no** digest:
  a value inside a failed signature is not evidence of anything.

  `coverage` stays beside it, answering the same question from this node's
  records. They are not folded together on purpose — one needs no cryptography
  and survives an unreadable seal, the other is evidence — and **where they
  disagree, the disagreement is the finding**.

- **The local development backend now emits the whole `B-LTA` structure, and
  the conformance default is per-backend.** It advertised `BaselineB` only, so
  every path above that level — the drain's downgrade check, the boot
  conformance probe, anything reading a long-term seal — could be exercised only
  against a provider nobody can currently buy from.

  The node now generates a local timestamping authority beside its sealing key
  and emits what ETSI EN 319 122-1 V1.3.1 Table 1 requires at each level: a
  `signature-time-stamp` from `B-T`, revocation material in `SignedData.crls`
  from `B-LT` — **not** the `revocation-values` attribute, which that table marks
  "shall not be present" at these levels — and an `archive-time-stamp-v3` at
  `B-LTA`. The TSA certificate travels with the seal so its tokens can be
  checked.

  **The shape of a long-term seal, not the substance of one.** Every signature,
  timestamp and revocation list is made by a key this node generated for itself.
  The TSA certificate's organisation field reads `NOT A QUALIFIED TIMESTAMP` and
  its policy identifier is deliberately unregistered, so a validator that looks
  sees at once what it has; the backend still resolves to the `Ghost` trust tier,
  and `qualify` still reports `SelfIssued`. Two departures from conformance are
  documented rather than glossed: the archive timestamp's imprint is taken over
  the signer's encoded form rather than clause 5.5.3's concatenation, and no
  `ats-hash-index-v3` is produced.

  **`SEAL_CONFORMANCE_LEVEL` now defaults to the backend's own level rather than
  the node's**, `LTA` for all three today. A default that cannot depend on the
  backend is one that will eventually contradict it — which is exactly what had
  happened — and the remedy then reads as "lower your level to suit the backend"
  rather than "name a backend that can do the job".

- **A seal's certificate path is now verified, so the top verdict means the
  issuer is established rather than claimed.** `dpp_seal::qualification` matched
  an issuer by *name* and stopped there, so a self-signed certificate relabelled
  with a listed CA's name reached the top verdict — and still verified as a seal,
  because a CMS signature covers the signed attributes rather than the
  certificate travelling beside them.

  `cades::check_path_to` now walks from the seal's signer up through the
  certificates the seal carries to a trust anchor the list publishes, verifying
  every link. Intermediates come **only from the seal**: a path completed by a
  document fetched over the network is not a path.

  Two new findings, kept apart deliberately. `SignatureNotFromListedCa` is the
  forgery — a listed CA carries that name and did not sign this. `PathUnverifiable`
  is *not an accusation*: the check could not be run at all. Collapsing them
  would either brand a lawful seal a forgery or let an unrunnable check read as a
  clean miss. The path is also checked **before** the trusted-list status, so a
  forgery is reported as a forgery rather than as a date problem.

  Sized by measurement rather than assumption, and the assumption was wrong
  twice over. Across the 373 qualified-CA certificates in the lists this
  workspace can verify, **96.8% are RSA**, and the elliptic-curve remainder is
  P-384 and P-521 with **not one P-256** — so the `p256` already here covered
  none of them. `x509-verify` is pinned to exactly those algorithms; `k256`,
  Ed25519, DSA and the broken-hash features are off. The measurement is kept as
  `crates/dpp-seal/tests/ca_key_survey.rs` so it re-checks itself when a Member
  State republishes.

  Two further findings drove the design. Member States do not publish the same
  thing — Italy's list is 194 self-signed **roots** out of 203, while Finland's
  and France's carry issuing CAs directly — so candidate selection considers
  every issuer name the seal's chain refers to, not just the signer's own.
  Without that the walk never starts and an Italian provider reports as unlisted.
  And `SignedData.certificates` is a SET with no meaningful order, so the signer
  is now located by its `SignerInfo` identifier rather than taken from position
  zero; a real provider's seal travelling with its chain could previously report
  an intermediate as the signing certificate.

  Still not `SealChecks::QualifiedValidation`, and the module says why: the
  certificate's own validity window is never read, and revocation is never
  consulted.

  **RUSTSEC-2023-0071** (`rsa`, no fix available) is registered in
  `.cargo/audit.toml` as `reachable-but-mitigated`. The Marvin Attack recovers a
  key by timing private-key operations; this workspace holds no RSA key and
  performs no RSA private-key operation, so there is nothing to recover. The
  entry voids itself the moment one appears.

- **The seal routes now say whether a seal is worth anything, and they answer
  two different questions.**

  `GET /api/v1/dpp/{dppId}/seal` gains **`origin`** — what *this stored seal's*
  certificate says: its subject, its issuer, whether the two are the same name
  (`selfIssued`), and the Annex III(j) `creationDevice` indication. Read from
  the stored bytes, so it is right about a seal restored from a backup or made
  before the backend was changed. `null` means **not read** — a placeholder, an
  unparsed format, unreadable bytes — and never "not self-issued", which is a
  finding and only comes from a certificate that was examined.

  `GET /api/v1/seal` gains **`trustMode`** — the tier the *currently configured*
  backend resolved to (`ghost`, `sandbox`, `live`). The counts beside it say how
  much sealing is outstanding; this says whether the sealing that does happen is
  worth anything. A node can sit at `unsealedPublished: 0` while every one of
  those seals was signed by a key it generated itself, and no count would show
  it. `null` means no seal port was resolved at all, which is **not** `ghost`.

  Neither substitutes for the other. A node moved from the local backend to a
  QTSP last week reports `live` on the summary and `selfIssued: true` on
  everything sealed before the move, and both are correct.

  Reading a certificate is answered through a new `dpp_types::SealInspector`
  port rather than by linking the seal adapter into the services that serve
  seals — that crate also carries an HTTP client and an XML signature verifier,
  which is a disproportionate dependency for reading a distinguished name. The
  inspector is wired unconditionally, deliberately not behind the same guard as
  the sealing outbox: a node that no longer seals still holds seals whose origin
  a reader needs, and those are the least self-explanatory ones.

- **A seal now says, out of its own bytes, whether a provider issued it.**
  `dpp_seal::qualification::qualify` reports the two legs Art. 32(1) needs —
  reached for seals through Art. 40 — against verified national trusted lists:
  who issued the certificate and whether that issuer was a granted qualified CA
  **at the time of sealing**, plus the Annex III(j) indication of where the key
  lives, read off the certificate's QCStatements.

  The distinction it exists for is local versus provider. A node running the
  local development backend produces seals that verify perfectly and mean
  nothing legally, and the only way to tell before was to read the node's
  configuration — which records what the operator intended, not what came back.
  Self-issuance is a property of the certificate, so it is decided before any
  trusted list is consulted and a node with no network still knows.

  **It is not a qualified-seal verdict, and nothing here returns a
  `SealChecks`.** The issuer is matched by *name*, so the verdict says which
  listed CA a seal claims, not that the CA signed it; no certificate path is
  built. `naming_a_listed_ca_reaches_the_top_verdict_without_any_path_check`
  pins that by relabelling a self-signed development certificate with a real
  Finnish qualified CA's name and watching it reach the top verdict — while the
  seal still verifies, because a CMS signature covers the signed attributes and
  not the certificate travelling beside them. Closing the gap means verifying
  the issuer's signature over the certificate, which needs a verifier for the
  algorithms real QTSP certificate authorities use.

- **A life status that contradicts its own lineage is now reported.** The
  plausibility lint gains `lineage.life_status_unsupported`, from
  `dpp_rules::lineage::check_life_status_consistency`: a unit claiming
  `remanufactured` whose only `derivedFrom` edge says `repurposing`, an
  `original` that claims a predecessor at all, or a status outside the five
  Annex XIII point 4(c) enumerates.

  Advisory rather than a refusal at create, which is what the rule is shaped for.
  Reg. (EU) 2023/1542 Art. 77(7) permits several predecessors with nothing
  forcing them to share an operation, so a unit built from one repurposed and one
  remanufactured predecessor has no unambiguous derived status — the status is
  stored and then checked, and the check asks that **at least one** edge support
  the claim rather than that every edge agree.

  **These are envelope checks, so they run without product group data.**
  `LintResult::compute` is handed only `productGroupData`, so the obvious wiring
  — append to whatever the pack produced — reports nothing at all for a passport
  carrying none, which is a fail-open: the envelope fields are there and
  contradict each other either way. `packVersion` continues to name the
  product-group pack, which is the only versioned rule set involved.

  The create/update path and `POST /dpp/{dppId}/lint` now compute the result
  through one function. They did not before, so a check added to one and not the
  other would have made the route disagree with the record it re-checks.
- **The EU Trusted Lists can now be read and verified.** New
  `dpp_seal::trustlist`: `verify_lotl` for the List of Trusted Lists,
  `verify_trusted_list` for a Member State's, plus the parsers, the fetcher and
  the typed rejections. Nothing calls it yet — this is the reader, not a
  policy.

  **The trust anchor is an Official Journal notice, not a certificate
  authority.** The LOTL's signing certificates chain to no commercial root; they
  are published in the OJ C series, which the LOTL itself names through
  `SchemeInformationURI`. So there is nothing to walk up to, and the anchor is
  six SHA-256 digests taken from notice `52026XC01944`, compiled in with the
  location, CELEX and pin date beside them.

  **Compiled in, never configuration.** An operator who can repoint the anchor
  can make any list verify.

  **Six digests are the entire pinned surface.** No Member State's certificates
  live in the repository — they arrive inside a document that has already been
  verified, so a country joining or rotating its certificate needs no code change
  and no release. That is the whole payoff of a list of lists.

  `authorises` is a **precondition, not a verdict**: anyone can copy the genuine
  certificate into a forgery and pass it. Only the signature separates them.
  Conversely a valid signature alone proves nothing about authority — Finland's
  list is genuine and correctly signed by Finland, which does not sign the LOTL,
  and it verifies cleanly with the anchor check disabled. That pair is why both
  halves exist.

  **The two halves are bound to one certificate, and that had to be forced.**
  The anchor is checked against a certificate this code reads; the signature is
  checked by `xml-sec` against a certificate **it** selects, by leaf analysis of
  the embedded chain rather than by position. `VerifyResult` exposes no
  certificate, so a disagreement could not be detected afterwards. Two
  constraints make one impossible: the read is scoped to `ds:KeyInfo`, the only
  place `xml-sec` resolves keys from, and `ds:KeyInfo` must carry exactly one
  certificate — new `AmbiguousSigningCertificate` on both enums.

  This matters more than a tie-break rule. `ds:KeyInfo` sits inside
  `ds:Signature`, which the mandated enveloped-signature transform removes from
  the digest input, so **a certificate can be added to a genuine, correctly
  signed list without disturbing its signature**. Reading "the first one" would
  then take the real anchored certificate, pass the anchor, and verify — while
  `xml-sec` verified with whichever the chain named. Refusing is free today:
  every published list checked carries exactly one, pinned by
  `each_signature_names_exactly_one_certificate`.

  🚨 **This creates a recurring operational obligation.** The pin must be
  refreshed when the Commission republishes the notice, and the current signer
  expires **2027-11-17** — a calendar date, not a discovery. A stale pin fails
  closed and looks like an outage, so the reader also has the early signal: the
  LOTL's first `SchemeInformationURI` entry is the current notice.

  `TrustedListRejected` is a separate enum from `LotlRejected` deliberately: a
  rejected LOTL usually means our pin is stale, a rejected national list never
  does, and the two send an operator in different directions.

- **`xml-sec` is pinned to an organisation fork, temporarily.** Italy (2.86 MB)
  and France (2.55 MB) exceed a compile-time node-set ceiling in the published
  crate and cannot be verified at any configuration — the constant is
  `pub(crate)` and the policy knob that appears to raise it is validated against
  the same number. They miss it by four and five nodes, and trusted lists only
  grow.

  The fork changes that one constant and nothing else. It is a pinned git rev
  rather than a vendored copy because the crate is ~66k LOC: vendoring would make
  every upstream sync a 66k-line diff and bury the one line that is ours.
  `deny.toml` carries the matching source allowance and the same exit condition.

  Filed upstream as `structured-world/xml-sec#158`. **When that resolves, the
  `[patch.crates-io]` stanza and the `deny.toml` entry go together.**

- **The passport response now serves `serialNumber`, `lifeStatus` and
  `responsibleOperator`.** All three are modelled on the core aggregate and were
  being dropped at the API boundary. Serving them is not the same as filling
  them, and only one is filled: `lifeStatus` is set at create for a battery (see
  above). `serialNumber` is deliberately never written until an adopted
  delegated act makes a passport cover one unit, and **nothing writes
  `responsibleOperator` yet** — the role and legal basis it needs are operator
  configuration that does not exist. Both read as absent on every passport this
  release publishes.

- **The manufacturer can state a trade name, an electronic address and a
  country.** `ManufacturerInfo` gains `registeredTradeName`, `electronicAddress`
  and `country`, each optional.

  **The country had nowhere to go, so it was going into `address`.** Eight bulk
  importers read a column literally named `manufacturerCountry` and wrote it
  straight into the postal-address field; the battery importer additionally
  accepted a full `manufacturerAddress` under the same alias list, so nothing
  downstream could tell which of the two a given passport held. The country now
  reaches the field that can be checked against ISO 3166-1, and the battery
  importer reads its two header groups separately — `manufacturerCountry` states
  a country and `manufacturerAddress` states an address, which is knowing rather
  than guessing.

  Those templates still collect no postal address, so `address` continues to
  carry the country for them. That gap is the template's, not the mapping's.

- **A seal envelope records the conformance level it was requested at.**
  `conformanceLevel` on `SealedEnvelope`, absent for an envelope written before
  the field existed. A record of what was asked for, never proof of what
  arrived — what the bytes carry is read out by a validator, and the two
  agreeing is the cross-check the drain already alarms on.

- **The new manufacturer fields are validated rather than merely accepted.**
  `manufacturer.country` is checked for **membership** of the assigned
  ISO 3166-1 alpha-2 set, not for two upper-case letters — `XX` and `de` are
  both refused with `422`, the same rule the transfer route already holds its
  operator countries to. `registeredTradeName` and `electronicAddress` join the
  control- and bidirectional-character sweep that `name` and `address` beside
  them already get; all four land in the same public view, so a right-to-left
  override in either of the new ones spoofs a display exactly as it would in the
  old ones. Optional on the wire is not the same as unchecked.

- **A component quantity is refused if it is negative or not finite.** A
  non-finite number cannot be serialised into the signed publish payload, so an
  unchecked one failed much later at publish with an error naming serialisation
  rather than the field that caused it.

- **Three enum values the server could already emit are now documented:**
  `OperatorRole.fulfilmentServiceProvider`, and
  `TransferReason.preparationForRepurposing` and `.wasteHandover`. A client
  modelling either as a closed enum would have failed on them.

  Found by the repin tripwire in `openapi_contract.rs`, which exists for exactly
  this: `dpp-domain`'s enums are `#[non_exhaustive]`, so the variant lists here
  are hand-written and keep compiling — and keep passing — after core adds a
  variant. The three new enums in this repin read `ALL` off the core enum
  instead, so they cannot drift that way.

- **The `xml-sec` fork's justification is demonstrated rather than asserted.**
  `the_two_largest_lists_verify_which_is_what_the_fork_is_for` verifies Italy's
  and France's published lists through the verified LOTL. Confirmed by removing
  the `[patch.crates-io]` stanza and watching it fail with `node-set entries
  exceeds policy maximum 65536: got 65540` — the figure the fork was vendored
  for.

  **Those two documents are ~5 MB and are deliberately not committed.** They live
  under `tests/fixtures/local/`, which is git-ignored, and the test skips loudly
  when they are absent so a checkout without them reads as "not demonstrated
  here" rather than as a pass. `tests/fixtures/local/README.md` says how to fetch
  them and what they prove.

  The regression guard does not depend on them, which is what makes that
  acceptable: `the_patched_xml_sec_is_the_one_that_resolved` reads `Cargo.lock`
  and runs everywhere. The documents are a one-time demonstration; the lockfile
  check is what catches the failure that actually bites.

  **"Only Italy and France" was already out of date and is not repeated here.**
  Measured across every list the LOTL points at on 2026-09-15, four are over the
  ceiling — France 65 541, Czechia 65 543, Italy 65 540, Spain 65 543 — and byte
  size does not predict the count. Germany is over a *different* ceiling the fork
  never touched and does not verify at all.

- **A check that the fork is the `xml-sec` which actually resolved.** The way
  this breaks is quiet: `[patch.crates-io]` applies only while the fork's version
  satisfies the requirement, and bumping past it — what someone will do the day
  upstream publishes — makes Cargo emit an **unused patch warning, not an error**
  and fall through to the registry crate.

  Without the check the only symptom is two Member States failing verification.
  With it, the diagnostic says which situation you are in: upstream shipped the
  fix and the stanza should go, or the ceiling is back.

  Note for whoever tests it: editing `Cargo.lock` does not reproduce the failure.
  Cargo reconciles the lock against the manifest before building, so a
  hand-edited source line is rewritten back. That is the check being sound rather
  than a gap — the lock always describes the build that ran.

- **Trusted lists are parsed by `roxmltree` 0.21, and refusing external
  entities is enforced at the call sites.** 0.21.0 added
  `ParsingOptions::entity_resolver`, which resolves external entities by public
  ID and URI — on XML this node fetches over the network, that is XXE. So it is
  no longer something the parser cannot do: it is that every call site uses
  `Document::parse`, whose defaults are `allow_dtd: false` and
  `entity_resolver: None`. `scripts/no-xml-entity-resolution.sh`, run by
  `just check` and in CI, fails if `parse_with_options` or `ParsingOptions`
  appears in `dpp-seal`, and the note in `crates/dpp-seal/Cargo.toml` makes the
  same argument. `roxmltree` 0.21 also brings `memchr`, already in the lock with
  22 other dependents, so the graph gains an edge and no crate.

- **Every node-supplied string the CLI prints is now sanitised** (#327). The
  ANSI/newline guard covered one field by design, with the passport-document
  strings deliberately left for their own change; this is that change. A string
  carrying `ESC[2K
` can erase the line it is printed on and rewrite it, and one
  carrying a newline can forge whole additional lines under the CLI's own
  labels — and those strings arrive from imports, API callers and supply-chain
  peers, not from the node's own choosing.

  The worst case is a table: `odal list` pads its columns, so a forged row is
  indistinguishable from a real passport at a glance. Guarding happens at the
  shared read and print helpers rather than at each call site, so a field added
  later inherits it — `field()` reads and sanitises in one step, which makes the
  safe path the short path.

- **Signature checking covered none of the certificates a real provider uses.**
  `verify_against_embedded_certificate` understood P-256 only — what the local
  development backend emits, and **not one** of the 373 qualified-CA certificates
  measured in the published trusted lists. That was worse than a missing feature:
  the digest a seal covers lives in an attribute *inside* its signature, so a
  signature this node could not check took the whole seal-to-passport binding
  with it, degrading to "unknown" exactly when a real provider seal first
  arrived. It now uses the same verifier as the path check, so the accepted
  algorithms are one list rather than two that can drift.

  Doing that surfaced a real listed CA this build still could not verify: the
  French notaries' delegated authority omits the `NULL` `AlgorithmIdentifier`
  parameters that RFC 3279 §2.3.1 requires for `rsaEncryption`, and the strict
  SPKI decoder refuses it. An absent NULL is now supplied before decoding, which
  **changes no key material** — the modulus and exponent live in the BIT STRING
  and are untouched. `every_listed_qualified_ca_yields_a_usable_verifier` holds
  the line at every published CA (373/373), so a future non-conformance is caught
  rather than quietly joining the set whose seals cannot be checked.

- **A seal that does not cover the digest it was bought for is no longer
  stored.** Nothing compared the returned envelope against the request. A
  provider answering with a seal over another document — a mix-up, a crossed
  request, a bug — was written onto the passport unexamined, leaving it *looking*
  sealed while carrying an attestation about something else. The read route would
  then call it `coversAnotherDigest`, which is indistinguishable from a passport
  re-published after sealing: a provider error arriving disguised as routine
  staleness.

  Refused, unlike a downgrade — a weak seal still covers the right passport and
  re-buying gets the same weak thing, whereas this is not a seal for this
  passport at all. The row backs off and the passport stays in
  `unsealedPublished`, which is true. A seal this node **cannot read** is still
  stored: "cannot check" must not become "reject", or a backend emitting a format
  this node does not parse could never seal anything.

- **The QTSP seal profile now follows the level actually requested.**
  `SEAL_CONFORMANCE_LEVEL` defaulted to `LT` (it is now `LTA` — see Breaking)
  while this provider's
  `signature_profile` defaulted to `CAdES_BASELINE_T`, so a node configured for
  the provider and nothing else **refused to boot**. That refusal was correct —
  every published passport would have enqueued a seal row that could never drain
  — but it named `SEAL_CONFORMANCE_LEVEL` as the thing to change, pointing an
  operator at *lowering* the level to meet a default they never chose, giving up
  long-term validation material to do it.

  The composition root now derives the profile from the requested level unless
  the operator pinned one, which is left alone: someone who names a profile has
  said something specific, and the capability probe already refuses a boot where
  it contradicts the level. `profile_for_level` and `level_for_profile` are
  pinned as inverses — drift between them would have the node request `LT`,
  receive `T`, and record the request.

- **The two repository backends disagreed about which fields a patch may
  carry.** *(No change to how a node behaves: the PostgreSQL backend was and
  remains the one that ships. What changes is that the test double now agrees
  with it.)*

  `patch_fields`' protected-field rule lived inside `pg::repo_passport`, private
  to that module. `InMemoryPassportRepo` does not override `patch_fields`, so it
  inherited core's **undiverged** default — and this build deliberately diverges
  from that default for `componentRefs`, which is editable here because the
  update path accepts drafts only and a draft has no signature to break.

  So PostgreSQL accepted a `componentRefs` patch and the double refused it. A
  suite built on the double proved the opposite of production, which is the one
  thing a double must never do — and it left the divergence simultaneously
  deliberate and untested.

  The rule now lives in `dpp_dal::protected_fields` and both backends consult it.
  Two checks keep it that way: the double is asserted to refuse exactly what the
  guard refuses, and `PUT`'s `PATCHABLE_FIELDS` allow-list is asserted to contain
  nothing the repository would reject — the contradiction the two lists could
  previously only reveal at runtime, in an error a caller saw.

  The smoke test that PUTs `componentRefs` also gained the case it was missing: a
  valid, acyclic update **succeeding**. It asserted only the cycle rejection, and
  the cycle guard runs first — so a `componentRefs` key the repository refused
  outright would have failed identically and the test would still have passed.

- **A node publishing the current `componentRefs` shape was reported as having
  tampered with its passport.** `verify_tree` parsed each child entry as a bare
  `PassportRef`. An entry it could not parse is reported as `MalformedRef`, which
  the tree report grades as an integrity violation — the same class as a hash
  mismatch or a cycle. So a node on the current shape would have been accused of
  tampering by every peer still reading the old one, on evidence that is nothing
  but a version difference, and for as long as that passport existed.

- **A superseded read says so in `Content-Location`.**
  `GET /public/dpp/{dppId}` serves the record that replaced a superseded
  passport, which is right for a printed carrier that cannot be recalled — but it
  leaves a `200` whose body is not the resource that was asked for, and nothing
  said so at the protocol layer.

  The response now names where the served record actually lives (RFC 9110 §8.7).
  Its **presence** is the signal: an ordinary read carries no such header, so a
  client can tell "this is your record" from "this is the record that replaced
  it" without comparing `id` against what it sent. A relative reference, because
  this router is mounted at `/vault` by the node and at the root when the vault
  runs alone, so no absolute path is correct in both.

  A header rather than a redirect: four doors sit in front of this route, and
  `/01/{gtin}` beside it does not redirect either.

### Changed

- **`odal` reads and writes its config and key store with `toml` 1.1** (from
  0.8). TOML 1.1 is a superset of 1.0, so the files an earlier `odal` wrote
  load unchanged. Checked in both directions against files the 0.8 serialiser
  wrote: this release reads them, a save leaves their existing entries
  byte-for-byte as they were, and what it adds still loads in an earlier
  `odal`. One direction needs care: a file **hand-edited** with syntax only
  TOML 1.1 allows will not parse in an earlier `odal` — and before this release
  a file that did not parse was erased by the next save (see Fixed).

### Removed

- **`scripts/install.sh`, the one-click installer, which could not install
  anything.** Every source it fetched returned `404` — the script itself, the
  compose file (saved as a 404 page, since the download had no `--fail`) and the
  CLI binary, because no GitHub Release exists. The images it would pull are not
  public. Its `.env` lacked both database passwords and the admin credentials
  compose requires, and the compose file it placed at the install root reads
  `../.env` and bind-mounts `../ops/bootstrap/`, so role provisioning would
  silently never have run. It printed a locally generated `odal_sk_…` as the
  "API Key", which the node never issued. And when `cargo` was present it ran
  `cargo install odal-cli`, **a crate name nobody owns** — whoever registered it
  would have run code on every machine that followed the installer.

  The maintained path is `docs/guides/OPERATOR-SETUP.md`: build `odal`, then
  `odal init` and `odal up`. A replacement installer is tracked for before 1.0,
  once the images and the CLI are published for it to install (#397).

## [0.13.0] - 2026-09-13

### Breaking

- **A battery import-template route was removed.**
  *(Breaking: `GET /integrator/api/v1/templates/battery` is gone. Use
  `battery-ev`, `battery-lmt` or `battery-industrial` — the `404` names them.)*

  Recorded here because it is a removed HTTP endpoint, and a consumer calling it
  gets a `404` rather than a deprecation. The reasoning — a fifteen-column
  template whose own example rows produced drafts that publish refused, naming
  around forty missing mandatory fields — is under **Changed**, at *"The battery
  import template is now three, one per category, and generated"*, where it was
  written and where it reads best.

  Found by sweeping `[Unreleased]` for breaking-change language outside this
  section, the same check that found three misfiled breaks in `dpp-core` 0.20.0.

- **A transfer's operator `country` is now checked, not just shaped.**
  *(Breaking: `POST /dpp/{dppId}/transfer/initiate` answers `422` for a
  `fromOperator.country` or `toOperator.country` that is not an assigned ISO
  3166-1 alpha-2 code in upper case. `de` and `XX` were previously accepted and
  stored. A caller sending lower case must upper-case it — the value is not
  normalised for them, deliberately.)*

  The field has been documented as ISO 3166-1 alpha-2 since it was introduced
  and nothing checked it: the published schema bounded it by length alone, so
  `1?` satisfied the contract. Both operators sit inside the payload this node
  signs on initiation, so an unchecked value is signed and then stored on the
  transfer chain permanently.

  Checked against the assigned list rather than the shape, using the same
  answer the facility route already holds its own country to — the two entry
  points that take a country now agree. Canonical form is required rather than
  normalised precisely because the value is signed: upper-casing a caller's
  input before signing would attest something they did not send.

- **`CREDENTIAL_ISSUERS_SELF` no longer trusts the operator as an authority.**
  *(Breaking: the switch now adds the node's own DID to the legitimate-interest
  bucket only. A deployment that relied on it for authority-audience reads must
  name an issuer in `CREDENTIAL_ISSUERS_AUTHORITY` — including itself, if that
  is genuinely what it meant.)*

  The switch pushed the operator's own DID into **both** buckets. Nothing argued
  for the authority half, and it is not the operator's to grant: authority
  status under Art. 77(2)(b) is conferred by a member state, so an operator with
  the switch on had written itself a market-surveillance credential and the
  credential-verified read path would honour it — the widest disclosure class
  there is, reachable by a single environment variable set for an unrelated
  reason.

  The legitimate-interest half stays, and is the reason the switch exists: no EU
  register of authorised repairers has been established, the DPP registry
  registers operators and passports rather than repairer credentials, and an
  operator vouching for its own repair network is the only trust anchor that
  exists in practice. Trusting an actual authority is what
  `CREDENTIAL_ISSUERS_AUTHORITY` is for, where naming the issuer is a deliberate
  act rather than a side effect of a switch about repairers.

- **Seventeen schemas are renamed to be unambiguous in a flat namespace.**
  *(Breaking: seventeen schema names in the published description are renamed,
  and so are the Rust types behind them. No wire field changes — the contract
  test proves the property sets are untouched.)*

  | was | now | why |
  |---|---|---|
  | `NewApiKey` | `CreatedApiKeyResponse` | `New*` meant *response* here and *request* for webhooks |
  | `NewWebhookSubscription` | `CreateWebhookRequest` | same prefix, opposite direction |
  | `CreateRequest` | `CreatePassportRequest` | every sibling was already qualified |
  | `VerificationView` | `RegistryVerificationView` | registry standing, not signature verification |
  | `AuditEntry` | `PassportAuditEntry` | distinguishes it from the registry-identity audit |
  | `RegistryIdentityAudit` | `RegistryIdentityAuditEntry` | the other half of that pair |
  | `Coverage` | `SealCoverage` | a bare noun for a seal-specific answer |
  | `ScanCount` | `ScanBatchEntry` | an ingest row, not the `DailyScanCount` output row |
  | `QrRenderCount` | `QrRenderBatchEntry` | keeps the pair symmetric |
  | `TransferView` | `TransferNotificationView` | a registry queue row, not `TransferRecord` |
  | `TransferCounts` | `TransferNotificationCounts` | matches `RegistrationCounts` |
  | `SignRequest` / `SignResponse` | `InternalSignRequest` / `InternalSignResponse` | mTLS-only, matches `internalSign` |
  | `VerifyRequest` / `VerifyResponse` | `InternalVerifyRequest` / `InternalVerifyResponse` | as above |
  | `RotateRequest` / `RotateResponse` | `InternalRotateKeyRequest` / `InternalRotateKeyResponse` | as above |

  Rust disambiguates with module paths; OpenAPI has one flat namespace for 107
  schemas and has none, so the qualification is written into the name. See
  *Naming* in `api/README.md` for the rule, and for why the Rust type carries the
  same name rather than diverging from it.

- **Three integrator operations still said `Sector` in their `operationId`.**
  *(Breaking: `listSectorSchemas` → `listProductGroupSchemas`,
  `getCurrentSectorSchema` → `getCurrentProductGroupSchema`,
  `getPinnedSectorSchema` → `getPinnedProductGroupSchema`.)* Residue from the
  `sector` → `product group` rename, missed because that pass covered fields,
  paths and schemas but not operation ids — which is what a generated client
  turns into method names. Two prose examples carried it too.

- **`sector` is `productGroup` everywhere the engine touches it.** *(Breaking:
  the `sector` request and response field becomes `productGroup`, `sectorData`
  becomes `productGroupData`, `sectorDataValid` becomes `productGroupDataValid`,
  the four integrator routes take `{productGroup}` instead of `{sector}`, the
  `SectorData` schema is renamed `ProductGroupData`, plugin artifacts are
  `product-group-<key>.wasm` rather than `sector-<key>.wasm`, and the
  `passport.sector` column becomes `passport.product_group`.)*

  ESPR defines **product group**; "sector" is not a term of art anywhere in the
  Regulation. The core library retired the word and this follows it. No
  compatibility aliases: two spellings in circulation is the problem the rename
  exists to end.

  **Database:** migration `0032` renames the column, renames its index, and
  drops and rebuilds the identity index — that one indexes an expression over
  the document, and the JSON key inside it changed too, so a rename would have
  left it matching a key no passport emits. Added as a new migration rather than
  edited into `0004`/`0019`: `sqlx::migrate!` checksums every file, so editing an
  applied one stops a node that already ran it from booting. No data moves; the
  column's values are catalog keys like `battery`, which did not change.

  **Stored documents do not survive this.** Every frozen fixture under
  `crates/dpp-dal/tests/fixtures/passport_docs` is now listed in
  `UNREADABLE_FIXTURES` — `productGroup` is required, so a document of the old
  shape is refused loudly rather than read with the field silently missing. That
  is defensible only because no such document exists in any deployment, which is
  the condition the guard itself states. The consequence is that the guard is
  currently vacuous, and it says so at the top of the file: it passes because
  every failure is documented, not because the read path works.

- **A passport records the acts it was issued under.** *(Breaking: two new
  `PassportResponse` fields, `applicableInstruments` and `granularity`.)*

  `applicableInstruments` names each applicable instrument and whether it was
  resolved from the catalog or asserted by the operator. Recorded at creation and
  never recomputed: the law that governs a product is the law at placing on the
  market, and the set is not derivable from the product group, so re-deriving it
  could only narrow it. `granularity` is the model/batch/item level the
  applicable delegated act fixes, absent while no adopted act fixes one.

  The determination gate moves with them. It asked "is this product group in
  force", which is *yes* both for an act that imposes no passport at all and for
  one whose information duty is discharged through another system — so it enforced
  passport obligations that do not exist. It now requires an in-force act that
  also requires a passport.

### Added

- **Nothing checked what conformance level a seal actually came back at.**

  The request names a level. The boot gate checks that level against the
  backend's *advertised* capabilities. The returned bytes were then taken on
  trust. A provider answering `CAdES_BASELINE_T` to a request for `LT` — a
  client enabled for the wrong profile, a plan change, a provider-side default —
  produced a seal that was correct in every record this node kept, and that
  stops verifying when the signing certificate expires, years after the passport
  was retention-locked and long after anything could be done about it.

  `dpp_seal::cades::evidenced_level` now reads the returned CMS and reports the
  highest baseline level whose distinguishing material is present: a
  `signature-time-stamp` for `T`, long-term revocation material for `LT`, an
  archival timestamp for `LTA`. The drain calls it on every seal and logs at
  `error` when a seal bought as long-term carries no long-term material,
  counting it in a new **`seal_downgraded_total`**. Its own counter rather than
  another `seal_total{outcome=…}`: that label is a partition — a row is sealed
  *or* retried *or* exhausted — and a downgraded row is a sealed row too, so
  putting it there would make `sum(seal_total)` exceed the rows drained.

  **It warns and does not fail the row.** The seal exists and has been billed, so
  backing off would buy the same weaker seal again on the next pass — paying
  twice to record the problem twice. Same reasoning as the produced-but-unrecorded
  path, reached from the other side.

  Two things this deliberately is not. It is a **floor, not a verdict**:
  conforming to a baseline level means satisfying every row of the profile's
  requirements table, and none of that is checked here — a level is reported only
  when the material for it *and every level below it* is present, so under-reporting
  is possible and over-reporting is not. And nothing here is **validated**: a
  timestamp token is counted because it is in the bytes, not because anyone
  confirmed it timestamps this signature. Same register as the rest of that
  module.

  The subtle part is where the long-term material lives, because the two
  profiles in play disagree and **both are lawful today**. Commission
  Implementing Regulation (EU) 2026/248 lists the formats public sector bodies
  must recognise, in two annexes. Annex I is ETSI EN 319 122-1, which puts the
  material in `SignedData.crls` and marks the `revocation-values` attribute
  **`shall not be present`** at that level. Annex II is ETSI TS 103 173, which
  carries it in that very attribute — and Annex II is not history: Article 3(2)
  obliges recognition of those formats for seals **created before 23 February
  2028**.

  So a seal produced to either profile is lawful now and carries exactly what
  the other forbids. Both homes are accepted; reading only one reported an
  Annex II seal as `T` and raised a downgrade alarm against a provider that had
  done nothing wrong, which is what
  `either_home_of_the_revocation_material_evidences_baseline_lt` pins.

- **`just coderabbit-check`**, deliberately *not* in `just check`: validates
  `.coderabbit.yaml` against CodeRabbit's published JSON Schema, fetched fresh
  on every run.

  Unlike every other gate here, the file it checks is not read by this build at
  all — it is read by a service, on a pull request, days later. A key CodeRabbit
  does not recognise fails nothing and reports nothing; it just quietly stops
  being a setting. That is not hypothetical for this file: `auto_review.enabled:
  false` turned out to skip `pre_merge_checks` along with the review and pass the
  CodeRabbit status vacuously, which was visible only in the live check output.

  The schema is fetched rather than vendored because drift is the whole point
  and a stale copy is precisely what cannot show it; the validator is pinned, for
  the reason `REDOCLY_VERSION` is pinned. The schema URL is read from the
  config's own `# yaml-language-server:` header, so the editor and the gate can
  never end up checking different documents.

  **What it proves and what it does not:** the schema closes additional
  properties at the *top level only*, so `reviewz:` is rejected and
  `reviews.auto_reviews:` is accepted in silence. Values are checked at every
  depth; nested key spelling is not checked at all. `just
  coderabbit-check-self-test` pins both halves of that boundary — including a
  case asserting the nested typo *is* accepted — so it will start failing if
  CodeRabbit ever closes the schema, and the caveat cannot quietly become untrue.

- **The CLI caught up with the routes.** Five features shipped with an HTTP
  surface and no way to reach them from the control plane, and `amend` had never
  had one at all — so the CLI, which the docs call the single control plane,
  could not drive six of the node's capabilities.

  - `odal passport amend <id> --patch <file>` — correct a published passport by
    issuing a successor. Reports **both** ids, because this route answers with
    the successor it minted and `supersede` answers with the predecessor it
    retired, and an operator who has to remember which is which will eventually
    act on the wrong one.
  - `odal passport supersede <id> --superseded-by <id>` — retire a passport in
    favour of one that already exists.
  - `odal unsold-goods record` / `list` — the ESPR Art. 24 disclosure.
  - `odal passport lint` now renders **publish readiness**: the blocking fields,
    each addressed to the input that causes it, and the Art. 77(1)
    `passportScope` beside them. Reporting the advisory findings while
    withholding the blocking ones answered the smaller half of the question an
    operator runs `lint` to ask.
  - `odal stats` and `odal passport stats` now render **`ingesting`**. Without
    it the CLI handed back the exact ambiguity the node grew that flag to
    remove — a bare `0` that means either "nobody scanned" or "nothing is
    counting" — and a number on a terminal reads as a fact. The interactive
    console's telemetry view shares the renderer, so it gained the same line.

- **The contract gate now checks the idempotency contract.** The routes the
  policy table keys must be exactly the operations that declare the
  `Idempotency-Key` parameter and the `409` that comes with it, in both
  directions.

  It is a separate check from the error-code gate because the error-code gate
  reads handler bodies, and this `409` is raised by a `route_layer` no body
  mentions — which is how two routes came to be keyed and undocumented. The
  reverse direction matters just as much and is not the "prove absence" problem
  the error-code gate declines: a key sent to an unkeyed route is **refused**
  with `400`, so an operation advertising the header where the middleware will
  not honour it promises a client protection it does not have.

- **The lint route now says whether a passport is owed at all.** `POST
  /vault/api/v1/dpp/{dppId}/lint` reports an Art. 77(1) `passportScope` beside
  the publish blockers.

  Nothing read that scope, so the node could not tell a battery it *must*
  passport from one it need not, and both halves of that were wrong in the same
  way. A portable or SLI battery could be published as a battery passport
  carrying no mandatory content at all. An industrial battery at or below
  **2 kWh** — which the article exempts — was still held to the full category
  content.

  The scope is a predicate over values core already owns: `Required` for LMT and
  electric-vehicle batteries and for industrial above the threshold, `Voluntary`
  for portable, SLI, and industrial at or below it.

  It reports rather than enforces, and says so. The content gate lives in core's
  `transition_to` and fires whatever the scope says, so a voluntary passport is
  still gated on the full set — the note admits that instead of leaving an
  operator to wonder why they are being asked for content the regulation does
  not require of them.

  This is the companion to the publish-readiness preview above, not a second
  copy of it: readiness answers *would this publish*, scope answers *is a
  passport owed*.

- **The node can now tell "nobody scanned" from "nothing is counting".**
  `totalScans: 0` meant both, and the node **cannot** resolve the ambiguity for
  itself: `SCAN_INGEST_URL` is the *resolver's* configuration, not the node's. So
  an operator reading a zero could not tell telemetry being switched off — the
  default — from telemetry being on through an idle window.

  An idle window is now sent as a **heartbeat**: one small request per flush
  interval, which is the only thing that makes the node's `ingesting` flag mean
  anything.

  The resolver also **declares its flush cadence** in every batch. `ingesting`
  was `last_ingest_at.is_some()` — ever-flushed rather than currently-flushing —
  so a resolver that died stayed reported as live for the whole life of the node
  process, which is precisely the reading an operator staring at a zero must not
  be given. Judging staleness needs the sender's cadence, and
  `SCAN_FLUSH_INTERVAL_SECS` is the resolver's environment, so the resolver
  states it rather than the node assuming a value it cannot see. It is stamped
  at drain, so a held batch re-sends byte-identical.

  **A heartbeat is never held.** This is the one place it interacts with the
  held-flush retry added alongside it, and the two were written against
  different baselines: that change requires an empty window to be a no-op, this
  one requires it to be sent. Combined naively they *starve the counter* —
  `next_flush` returns a held batch in preference to draining, so an empty batch
  held after a failed heartbeat is re-sent every tick forever while real scans
  pile up behind it and are never drained. Flushes keep succeeding and the
  number is simply always zero: a silent stop to counting that neither change's
  tests would catch.

  The resolution is a third behaviour written by neither — send empty batches,
  never hold one. A heartbeat is **at-most-once**: losing one is free, the next
  tick sends another. A count is **at-least-once**: losing one is a permanently
  wrong number. Held batches are the at-least-once machinery, so a heartbeat
  does not belong in them. The guard lives in `hold()` rather than at the three
  call sites, because the invariant it protects — "a held batch is never empty"
  — was previously true only *incidentally*, since empty windows were never sent
  at all. Making the heartbeat real removed that accident.

- **The lint route now also reports whether the passport would publish.**
  `POST /vault/api/v1/dpp/{dppId}/lint` answers a `publishReadiness` object
  naming every field that would block a publish, alongside the plausibility
  findings it already returned.

  The mandatory-content gate is the one that matters here: it is what most often
  refuses a battery — 38 fields for an EV — and it could not be previewed
  anywhere. `dpp-core` made `check_mandatory_content` public precisely so a
  caller could ask, but it takes a `Passport`, and the only preview the engine
  had wired (`POST /dpp/validate`) holds an unsaved request body. This route
  already loads the record, so it can simply ask.

  Additive, via `#[serde(flatten)]`: every field a client already reads stays
  exactly where it was.

  **Two gates are deliberately out of scope**, and `ready: true` does not claim
  otherwise: the registry-identity requirement, which is operator state rather
  than passport state, and the binding-compliance gate, which needs a
  determination this endpoint does not run. Reporting readiness for either would
  be worse than not reporting it.

- **A node can now issue the access credentials its own read path verifies.**
  `POST /vault/api/v1/credentials` (admin) mints a credential signed with the
  node's key and returns it as a compact VC-JWT, which the holder presents as
  `X-DPP-Credential` on `GET /vault/credential/dpp/{dppId}`. `odal credential
  issue` is the command.

  Nothing in the product could produce one before. `CREDENTIAL_ISSUERS_SELF=true`
  made a node trust its own DID and report the credential port `live`, while
  `dpp_vc::sign_access_credential` had no caller in this repo: there was no
  route and no command, so the credential-verified read path could only ever be
  exercised by a test that hand-rolled the JWS.

  **Only a legitimate interest, never an authority.** The three authority roles
  — market surveillance, customs, notified body — are refused with `422`.
  `dpp-vc` says at its signing helper that issuing is "an authority's act, not a
  node's" and that a node signing its own access credentials "has attested
  nothing to anyone"; that is right about authority status, which a member state
  confers and no operator can assert, and wrong about the rest. An operator
  naming its own authorised repairer attests something nobody else can —
  membership of that network is a fact the operator alone holds, and no EU
  register of authorised repairers exists to hold it instead. The gate reads
  core's own `CredentialRole::audience` rather than restating the mapping, so a
  role added there lands on the correct side without anything being edited.

  **Issuing is not trusting**, so issuance is not gated on
  `CREDENTIAL_ISSUERS_SELF`. An operator running two nodes ordinarily mints on
  one and honours the credential on the other, and gating the two together would
  make that arrangement impossible to set up.

  **Revocation is expiry.** This node fetches W3C status lists but publishes
  none, so a credential it mints carries no `credentialStatus` and cannot be
  withdrawn before it lapses. The lifetime is therefore the whole of the control
  and is capped at 90 days, defaulting to 30 — the CLI says so on every issue,
  because there is no `revoke` command for an operator to go looking for. For
  the same reason the route is keyed: a lost response cannot be retried without
  putting a second live credential into the world that nobody can find.

  A credential minted here never carries a product **category** restriction. The
  verifier downgrades any credential that does to public access, because a
  passport has no category to match it against, so minting one would produce a
  credential that unlocks nothing.

  The standalone vault binary reaches no key store and answers `501` rather than
  pretending it can sign.

- **A passport can now be retired in favour of a replacement that already
  exists.** `POST /vault/api/v1/dpp/{dppId}/supersede` names an
  already-published successor and moves the passport in the path to the terminal
  `superseded` state, returning `200` with the record it retired. The successor
  declares the link by passing `supersedesId` on `POST /dpp` when it is created;
  this route confirms the two agree before retiring anything.

  This is the sibling of the `amend` route, not a second way to do the same
  thing, and the distinction is the reason both exist. `amend` **issues** the
  successor: it clones the predecessor, applies a patch and publishes the
  result, so the record it retires in favour of is always one it just minted. It
  therefore cannot express a supersession whose successor was created
  independently — pointing it at an already-published passport produces a
  *third* record and leaves two live passports for one product.

  The clearest case is one `amend` names in its own documentation and declines:
  a successor at a **newer schema version**. `amend` deliberately inherits the
  predecessor's schema version, because disclosure classes are read from it and
  advancing it silently would change who may see which field as a side effect of
  fixing a typo. Migrating a passport to a newer schema is therefore only
  expressible as create-at-the-new-version and link, which is this route. The
  same shape covers a successor imported from another node, or one issued by a
  different operator after a transfer.

  Two properties worth knowing before using it:

  - **The link is checked, not written.** `supersedesId` is protected — set by
    the write that creates the whole record, never by a field patch — so it must
    already be present on the successor. That ordering is also the safer one:
    writing the link during the transition would leave, on a failure between the
    two writes, a retired passport with nothing pointing at its replacement, the
    one state a reader cannot recover from. A successor that never declared the
    link is refused with `422` and nothing is written.
  - **The response is the passport in the path**, the one that was retired —
    the opposite of `amend`, which answers `201` with the successor it created.

  Everything downstream of the transition — the status write, the audit entry
  and its `successorId` and `reason` metadata, the emitted
  `dpp.passport.superseded` payload, the continuity-tier reconcile — is shared
  with `amend` rather than reimplemented. Written twice, the two routes emitted
  the same subject under two different payload shapes and only one of them
  recorded the successor's id at all, so a reader arriving at a retired record
  could find what replaced it only if it happened to have been retired by the
  right route. `both_routes_retire_a_passport_the_same_way` fails if they are
  split again.

  No migration: `0034` already admits the `superseded` audit action, added when
  `amend` first produced the transition.

- **Ten write endpoints now accept a client-supplied `Idempotency-Key`.**
  Send the same key with the same body and the first outcome is returned rather
  than a second resource being created. The replay carries
  `Idempotency-Replayed: true`, so a client can tell a retry that worked from
  one that duplicated without comparing anything.

  Which routes get a key is decided by **effect, not verb**: the test is whether
  a replay creates a second thing, or spends something that cannot be un-spent.
  That is `POST /dpp`, evidence generation, plugin install, credential issuance,
  the unsold-goods disclosure, and the five creates behind API keys, webhooks,
  facilities, operator identifiers and bulk import.
  `PUT` and every lifecycle transition are deliberately excluded — they converge
  on their own — and a key sent to one of them is a `400`, not a silent no-op.
  Accepting the header where nothing records it would advertise a protection
  that is not there.

  The key is bound to a SHA-256 of the **raw** request body. Not of a
  canonicalised form: canonicalising would invent a normalisation this API does
  not otherwise have, and a client that re-serialises with different member
  order has changed its request. Reusing a key with a different body is
  refused with `422` under its own problem type
  (`.../idempotency-key-reuse`) — built directly rather than through the shared
  helper, which derives the type URI from the status reason and would have made
  it indistinguishable from every other validation failure.

  Keys are scoped to the authenticated caller and the matched route template,
  honoured for 24 hours, and swept hourly. A concurrent duplicate gets `409`
  with `Retry-After`; a claim orphaned by a crash is reclaimed after 60 seconds.
  If the key store is unreachable the write is **refused**, not run: executing
  with no record produces exactly the outcome the caller asked to be protected
  from.

  Two carve-outs, both deliberate and both documented on the routes themselves.
  `POST /api-keys` and `POST /webhooks` return a secret once, so the secret is
  never stored — their replay returns the created resource with
  `"secretAlreadyDelivered": true` in place of it. That is the only shape
  divergence in the set; the alternative was parking a live credential in a
  table for a day.

  One honest limitation, recorded rather than hidden: the middleware cannot
  commit its record inside the handler's transaction, because the repository
  ports beneath it are per-operation. If a write commits and its record does
  not, a later retry re-executes. That is today's behaviour, so the mechanism
  is never a regression — but it is why this is a `warn!` in the logs and a
  paragraph here.

  Standalone `dpp-vault` and standalone `dpp-integrator` do not mount it: the
  former spawns no purge task and the latter has no database, and a key store
  that only grows, or that forgets on restart, is worse than none.

- **`odal --idempotency-key <KEY>`** sends that key on the commands that create
  something, so a script can re-run one after a network error without risking a
  duplicate. It is global rather than per-command, and applied at the call sites
  that hit keyed routes rather than to every `POST` — the node refuses a key on
  a route that is idempotent by shape, so a blanket flag would have broken
  `validate`, `publish` and every lifecycle transition.

  A bulk import derives a **per-row** key (`<KEY>#<index>`). One key for the
  whole loop would be refused at row two as a reuse with a different body, and
  had it not been, every row would have replayed row one's response. Per-row
  keys mean re-running a partially failed import re-creates exactly the rows
  that did not land.

  Multipart uploads — file import and plugin install — deliberately send **no**
  key, even though the routes accept one. `reqwest` mints a fresh boundary per
  request and the node fingerprints the raw body, so a retry would differ in
  bytes and be refused; attaching a key there would turn a retryable failure
  into a guaranteed `422`. The API description now says this for any client.

- **Eight reserved columns on the passport table are now written, two are gone,
  and a gate stops the next one accumulating.** Migration `0035`.

  `0004` reserved ten scalar columns for values that live in the `doc` JSONB and
  no write path populated any of them. No data was lost — the document carried
  all of it — but a column reads as authoritative whether or not anything writes
  it, and these did not. `WHERE supersedes_id IS NULL` returned every row.
  Ordering by `version` ordered by nothing. `retention_until` was computed at
  publish and served on the API response while its own column sat NULL, so the
  two disagreed and only one of them was right.

  `granularity`, `retention_until`, `product_id`, `assessed_at` and
  `ruleset_version` are now projected out of the document in both the insert and
  the update. The last two are read from inside `complianceResult`, where the
  determination that produced them lives. `retention_until` needed the update
  path specifically: it is sealed at publish, never present at create, so an
  insert-only projection would have left it NULL on every passport that has one.
  `version` and `supersedes_id` were wired with the amend route.

  `template_version` and `presentation_profile_id` are **dropped**. They
  reference a product-template and presentation-profile model that exists
  nowhere in the workspace — no field, no type, no handler, no reference outside
  the migration that created them. Nothing has ever intended to write them, so
  nothing is lost, and re-adding a column is a one-line migration on the day a
  model needs one.

  `serial_number` stays, unwritten and documented. It is reserved for an
  item-level unit serial the core library does not carry: `Passport` has
  `granularity`, which has an `item` level, but no serial to pair with it. The
  AI 21 value in the GS1 carrier is derived from the passport id — deliberately,
  so the printed label discloses nothing about the record — which makes it an
  identifier for the passport and not for the product. Tracked upstream.

  The gate is `passport_column_coverage.rs`. It inserts a passport with every
  projected field populated, updates it, reads the row back with `to_jsonb`, and
  fails on any column still NULL that is not in a documented exception list. It
  asserts the *value* rather than grepping the source for the column name,
  because `->>` on a missing key is SQL NULL rather than an error — a wrong JSON
  path fails silently, and a name-matching gate would pass over it.

- **A published passport can now be corrected, by issuing a successor rather than
  editing it.** `POST /vault/api/v1/dpp/{dppId}/amend` takes the same patch shape
  the draft update takes, publishes a **new** passport carrying `supersedesId`
  back to the one being corrected and `version` incremented, then moves the
  predecessor to the terminal `superseded` state.

  Until now there was no way to fix a mistake in a published passport at all. The
  content is immutable by design — its signatures commit to its bytes and the
  retention guard refuses every write outside a handful of status fields — so the
  only options were to suspend the passport, which reads as a withdrawal, or to
  leave the error standing. Neither is what the regulation expects of a record
  that has to remain accurate for the product's lifetime.

  The mechanism was modelled long before it had a caller: `Superseded` has been a
  legal status since the first migration, `version` and `supersedesId` have been
  fields on the passport and columns on the table, and the port documentation
  already described an amendment as "a new passport version, not an in-place
  edit". What was missing was the route. Both columns are now written, so
  `idx_passport_supersedes` indexes something for the first time.

  Three properties worth knowing before using it:

  - **The response is a different passport from the one in the path.** It is the
    successor, with its own id and its own signature. A `201` is deliberate.
  - **The predecessor is kept, never deleted.** Superseding withdraws a passport
    from being *current*, never from being *stored*: it keeps its signatures, its
    seal and its retention lock, and reports `superseded` on `/api/v1/dpp/{id}`.
    The audit entry carries the successor's id and the stated reason, so a reader
    arriving at the old record can find what replaced it and why. Its **public**
    by-id URL keeps serving — see the entry below on retired passports staying
    publicly readable; the product's printed carrier addresses the GTIN and keeps
    working, resolving on past the superseded record to the successor.
  - **The predecessor is superseded last.** If the correction is refused by the
    publish gates — schema, product-group validation, mandatory content, signing
    — nothing has been superseded and the product still has a live passport.

  The successor **inherits its predecessor's schema version** rather than moving
  to the product group's current one. An amendment corrects content; migrating a
  passport to a newer schema is a separate act, and disclosure classes are read
  from the schema version, so advancing it silently would change who may see
  which field as a side effect of fixing a typo.

  The by-GTIN public lookup now **excludes superseded records and orders the
  rest**. One GTIN matched one row only while a product had one passport; an
  amendment ends that, since the successor inherits the product group data the
  GTIN comes from and both records carry it. With no ordering, `LIMIT 1` took
  whichever row the scan reached first, and a superseded predecessor answering
  for its successor turned a recall into `404` — "no such GTIN", the answer for a
  mistyped label, served to the person holding the recalled product.

  Known gap, deliberately not guessed at: no registry status intent is enqueued
  for the superseded passport. `RegistryStatusIntent` has only `Suspended` and
  `Deactivated`, and supersession is neither — the passport was not withdrawn and
  the product was not retired. The successor's own registration happens inside
  publish, so the registry holds both. What it *should* hold is a question about
  the registry's contract, which is still unverified against the specification.
- **Bulk import and CSV templates reach nine product groups, up from five.**
  `mattress`, `furniture`, `toy` and `construction` gain a row validator and a
  template. Each carries its schema's required set plus the optional fields the
  typed data model holds, because an importer that silently dropped a column an
  operator filled in would be worse than one that never offered it.

  Three product groups are still out, and the reason is recorded next to the
  list rather than left as silence. `detergent` requires `surfactants`, a
  variable-length list of `{name, biodegradable, concentrationBand}` records —
  flattening that into fixed columns means inventing a delimiter convention or a
  column-per-index cap, and both are formats an operator has to be taught.
  `unsold-goods` is not a product row at all: an Art. 24 disclosure is one
  undertaking, one financial year and N discard lines, which is a different
  document with a header section rather than a passport per row. `electronics`
  is out for a smaller reason — its `productCategory` and
  `energyEfficiencyClass` are typed enums in `dpp-domain` with no string parse
  path, so a validator would have to invent one, which is a core-shaped
  decision.

- **A boolean column type.** `require_bool` / `optional_bool` accept the
  spellings a spreadsheet actually produces — `true`/`false`, `yes`/`no`, `1`/`0`,
  case-insensitively — because Excel writes `TRUE` from a checkbox and a person
  writes `yes`. An unrecognised value is an error rather than a silent `false`:
  `false` is a positive claim (a toy without CE marking is a different product,
  not a missing field), and guessing it would put a conformity statement on a
  passport the operator never made.

- **A continuity snapshot now says how long it stands, under its own signature.**
  Each snapshot written to object storage carries `asOf`, `validUntil` and a
  `snapshotJwsSignature` over the whole document — the passport's public view,
  its publish-time `publicJwsSignature`, and both timestamps. The node re-signs
  published snapshots every 24 hours; the bound runs for seven days.

  The tier existed to keep a passport reachable when the node is not, and that
  is exactly the state in which a withdrawal could not propagate: the reconcile
  queue lives in the node's own database, so suspending a passport while the
  node was unreachable left the snapshot answering `active` — under a signature
  that verified, indefinitely, to anyone holding a copy from any source. The
  only staleness signal was an HTTP header the reverse proxy added on its own
  path, which is neither signed nor able to survive being cached or copied.

  Withdrawal is now the *absence* of a refresh. That works on a node that is
  switched off, and it reaches a copy nobody can reach — a cache, a mirror, a
  file someone kept — because the copy expires on its own. The publish-time
  proof is untouched and never re-signed: it is pinned by hash elsewhere, so
  re-signing it would fork the passport's public proof rather than date it.

  The snapshot page states its expiry date beside its age (it is written once
  and cannot notice its own lapse), and uploads now set `Cache-Control` and
  `x-amz-meta-*` so a reader who goes straight to the object store gets the
  dates too. Neither replaces the signed bound.

  **A verifier that ignores `validUntil` still treats an expired snapshot as
  valid.** Enforcement lands separately, in the verifier; until then the bound
  is stated and dated but not refused.

- **The node can actually hot-swap a ruleset now.** `POST /api/v1/ruleset/reload`
  (admin, `odal ruleset reload`) re-reads the signed channel and swaps in a
  verified bundle, and a poller does the same unattended every
  `RULESET_POLL_INTERVAL_SECS` (default 300; `0` disables it).

  The type was built to swap and said it did. Nothing performed one: the single
  production caller was a boot-time load, so taking a new ruleset meant a
  restart — precisely what the promise ruled out. Verification was never the gap
  (authenticity, integrity, applicability and the rollback refusal were all
  correct and reachable); the trigger was.

  **The version reported on `/api/v1/node/state` is now read live.** It was a
  `String` cloned once at boot, which was true only while nothing could change
  it — the moment a swap became possible it would have gone stale and stayed
  stale, and a stale ruleset version is exactly the dishonesty that endpoint
  exists to prevent. The vault now holds a `RulesetAdmin` port, mirroring
  `PluginAdmin`.

  **Boot and reload are one code path**, so the trigger is exercised on every
  start rather than living beside a second copy of read-verify-swap. Bundles
  arrive through a `RulesetSource` seam — a local file today, which the
  distribution design has always called the placeholder for an HTTP feed or an
  OCI pull — so the transport can change without the swap path moving.

  Every refusal stays fail-closed and keeps its own wire code: `RULESET_REJECTED`
  (distrust the bytes), `RULESET_NOT_YET_EFFECTIVE` (hold and re-offer),
  `RULESET_SUPERSEDED` (the rollback refusal). Refusals count on the existing
  `ruleset_load_failures_total`, which fleet self-checks already alarm on;
  adoptions count on `ruleset_swaps_total`.

- **The seal route names who declared the content it covers.**
  `GET /api/v1/dpp/{dppId}/seal` gains `declaredBy`, carrying the manufacturer
  and Annex III(k) operator identifier frozen at publish, a
  `responsibilityMayHaveTransferred` flag, and a note stating the distinction
  outright.

  A seal proves a document came from whoever holds the certificate and says
  nothing about *scope*, so "we vouch for this content" and "we transmitted this
  intact" look identical. Every audience view strips the seal, which makes this
  the one surface where the two can be collapsed — and its readers being
  authenticated and technical is a reason to be more careful, not less.

  **Only a completed handover sets the flag.** An initiated transfer nobody
  accepted has moved nothing, and reporting it would claim a transfer that may
  still be rejected. The names cannot simply be updated instead: they are frozen
  into the sealed bytes and the seal covers them, so a "current operator" field
  would be an unverifiable claim sitting beside a verifiable document. The flag
  says the answer is historical and points at where the current one lives.

  A transfer-store failure now fails the read rather than defaulting the flag to
  `false` — that default is a positive claim that responsibility has not moved,
  which is worse than serving nothing.

- **The contract gate now checks documented error codes.** It compared schemas,
  numeric bounds, enum variants, query parameters, request bodies and route
  coverage — everything except what a route says goes *wrong*. A status code has
  no serde output to read, so it was the one axis with no ground truth; this
  reads the handler's own `match` arms instead, via the error helpers
  (`not_found_error`, `conflict_error`, `http_problem::unprocessable`, …) and
  direct `StatusCode` construction.

  **One direction, deliberately.** A token in a handler body proves a code is
  reachable; the absence of one proves nothing, because handlers delegate — the
  resolver's content-negotiation entry point dispatches to three others, and
  `validate_handler` returns whatever the create path returns. Checking the
  reverse falsely accused five routes. A gate that cries wolf gets deleted.

  It found **39 operations returning a code the description never mentioned**:
  `400` from a malformed path parameter on 29 of them, `403` from a scope check
  on 20, `422` on six, and one each of `410` (a suspended passport on the public
  GTIN route) and `503` (the readiness probe when the datastore does not answer).
  All are now documented, via shared response components so each is one line.
  `BadRequest`, `Gone` and `ServiceUnavailable` join the existing set.

  `every_registered_handler_is_readable` guards the gate itself: handler modules
  are listed by hand, and a handler a router registers but that list cannot reach
  fails the build by name. Without it, forgetting a module would silently
  un-gate its routes — an allowlist by omission, the shape
  `every_published_object_shape_has_a_name` exists to prevent one level up.

  Verified by breaking both: a removed `'422'` was named on the operation that
  returns it, and a removed handler module named the two handlers it stranded.

- **The two ways out of a pending transfer are routed.**
  `POST /api/v1/dpp/{dppId}/transfer/reject` and `.../transfer/cancel` end a
  handover the counterparty never acted on.

  `TransferRecord::reject()` and `::cancel()` have existed in core since the
  handshake landed, and nothing in the engine called either. That combined badly
  with the chain's own guard: `initiate_transfer` refuses a new handover while
  any record is `Initiated` or `Accepted`, and `Initiated` is not transient — a
  counterparty that never acts left the record pending forever, so **every later
  transfer on that passport was refused with `TransferAlreadyPending`, with no
  route able to clear it.** Core built the escape hatch; the vault never opened
  it.

  Both go through one `terminate_pending_transfer`, whose selection predicate
  mirrors `initiate_transfer`'s own `has_pending` check — whatever blocks a new
  transfer is exactly what these clear. Legality is not re-decided in the vault:
  the record's state machine refuses a `reject` from anything but `Initiated`, so
  this selects a candidate and lets core say no. No registry notification is
  enqueued, because one is queued when a handover *completes* and a transfer
  ending here never did.

  **`rejected` and `cancelled` record an outcome, not a party.** A node serves
  one operator and accepts only that operator's credentials, so the incoming
  counterparty cannot reach either route — both are called by this node's
  operator. The earlier wording ("the incoming operator refuses", "the outgoing
  operator withdraws") described an attribution nothing establishes, on an audit
  trail that is compliance evidence. The two differ in the outcome written and in
  the states core permits them from.

- **The contract gate now checks query parameter names.** It gated schemas,
  numeric bounds, enum variants and route coverage — every axis except the one
  that had actually shipped a defect. `/vault/api/v1/dpp/by-identity` documented
  a parameter named `product group`, with a space, in an identifier position: the
  residue of a find-and-replace that ran over a `name:` field. The handler reads
  `productGroup` and an integration test was sending `product_group` — three
  spellings of one parameter, and every existing check passed.

  It survived because the previous name was a single word, spelled identically in
  snake_case and camelCase, so the description, the test and the handler agreed
  **by coincidence** rather than because anything compared them. Renaming to two
  words broke the coincidence in all three places at once.

  Each of the eleven operations that take query parameters is now checked against
  the struct that deserialises them, both directions: a documented parameter the
  handler never reads is dead (a client sending it is silently ignored), and a
  parameter the handler reads and the spec omits is undiscoverable. A companion
  check fails if any operation declares query parameters with no case registered,
  so a new route cannot opt out by omission. Verified by reintroducing
  `product group` and watching it fail.

  The six query structs gained `Serialize` so the gate can read their wire names
  from serde rather than from the field list — the same ground truth the object
  schema check uses. Note it reads the *serialisation* rename rule, so a
  `#[serde(alias)]`, which affects only deserialisation, would not be seen.

- **The node can be asked whether a product needs a passport.**
  `GET /integrator/api/v1/product-groups` and `/{productGroup}` serve, per
  product group, whether a digital product passport is required, from what date,
  at what granularity, for how long records must be kept, and under which acts.
  Both are unauthenticated, like the neighbouring `/schemas` routes.

  The instrument catalog has been able to answer this all along. Nothing served
  it — every call site used it only to decide whether to load a plugin — so the
  first question an operator asks had no endpoint behind it. Schema versions are
  deliberately not restated here; `/integrator/api/v1/schemas` remains their one
  home.

  **Every date is served with its basis.** Some of the catalog's dates trace to
  an adopted text and some are a reading, and `retention` carries the same
  distinction. Serving either number bare would present a qualified reading as an
  unqualified claim, so the date and its `basis` are one object in the response
  shape and neither can be emitted without the other. `required` and
  `determinable` are reported separately for the same reason: an obligation can
  exist while the implementing acts that would make it determinable do not.

  The key set is the **union** of the product group and instrument catalogs. An
  act can reach a product group that has no descriptor, schema or plugin — the
  horizontal case — and that group is the one an operator has no other way to ask
  about. It is listed with a `null` title, and answered rather than `404`ed.

  **The obligation travels with its status, for the same reason the date travels
  with its basis.** `required` folds across every act reaching the group, so it
  reports that an act imposes a passport — not that any act binds the group
  today. Each entry in `instruments` therefore carries `instrumentStatus`
  (whether the act exists) and `bindingStatus` (whether it binds *this* group),
  which are independent in both directions: ESPR has been adopted since 2024
  while every product group under it is still provisional. Without them, an
  obligation resting on an anticipated act whose only source is a preparatory
  study that is explicitly not law is served byte-identically to one resting on
  an adopted regulation with a firm date.

### Changed

- **Four README claims had drifted, and seven documents were unreachable from
  the index.** A release-checklist accuracy pass, every claim re-checked against
  the tree rather than re-read.

  **The crate map was missing a crate.** `dpp-render` — the shared renderer
  extracted from `dpp-resolver` so the live read and the continuity tier's
  pre-rendered snapshot cannot drift apart — appeared nowhere, while all eleven
  of its siblings did.

  **The dpp-core dependency table named seven crates where the workspace takes
  nine.** `dpp-aas` (the resolver's `Accept`-negotiated AAS Environment) and
  `dpp-rules` were both absent. `dpp-rules` is the notable one: it is taken with
  `features = ["bundle"]`, which is the signed-ruleset channel the README's own
  trust-layer section advertises two screens further down.

  **The open-core table named a crate where a repository belongs.** The Odal Core
  row read `dpp-domain`, which is one crate inside `dpp-core`, in a column headed
  *Repository*.

  **The resolver route table listed five of the eight routes `router.rs`
  serves** — every GS1 Digital Link variant beyond the bare `/01/{gtin}` was
  missing, including `/01/{gtin}/10/{batch}/21/{serial}`, the full shape this
  node's own carrier emits.

  **Seven documents were not reachable from `docs/README.md`**, among them
  `architecture/EVIDENCE-DOSSIER.md` — which the paragraph immediately below that
  index advertises — plus the operator-setup and webhooks guides and all three
  governance documents.

  **`docs/project/ENDPOINTS.md` was a second register of the HTTP surface**,
  carrying 33 of the spec's 78 paths and last touched in August. Nothing in it is
  *wrong* — every route it names still exists — but a partial duplicate of an
  authoritative file drifts by construction. It now says so at the top, and says
  that a table disagreeing with the spec should be deleted rather than corrected.

  `docs/governance/RELEASE.md` gains the two checks that would have caught this:
  a README-versus-tree reconciliation, and a sweep of `[Unreleased]` for
  breaking-change language outside `### Breaking`. Its checklist also skipped
  from 6 to 8, so step 7 had been missing entirely.

- **Seven documents stopped naming identifiers that no longer exist.** The
  `sector` → product group rename reached the code and the routes but not the
  prose around them, so the READMEs for `dpp-integrator`, `dpp-plugin-host` and
  `dpp-render`, plus `docs/ops/METRICS-PLAN.md`, still pointed at
  `SectorCatalog`, `sectorData`, `sector_key`, a `sectors/*.json` directory, an
  `unknown_sector` metric label and a test name — none of which resolve today.
  The integrator README documented `/api/v1/templates/{sector}` when the route
  is `{productGroup}`, and the plugin-host README described the regulatory gate
  as `catalog.is_in_force(sector_key)` when it is `passport_determinable(key)`.
  Nothing mechanical checks prose against code, which is why this drifted for
  the length of a rename; the fix is to say what the code says.

  Deliberately unchanged: `ops/pg/0004` and `0019`, because an applied
  migration is append-only and editing one makes a node that already ran it
  refuse to boot; the ten frozen fixtures under
  `crates/dpp-dal/tests/fixtures/passport_docs/`, which carry the pre-rename
  envelope *as evidence* that today's code still reads it; and the two demo CSV
  filenames, which are named correctly for what they are.

- **The battery import template is now three, one per category, and generated.**
  *(Breaking for the template route: `GET /integrator/api/v1/templates/battery`
  is gone. Use `battery-ev`, `battery-lmt` or `battery-industrial`; the `404`
  names them.)*

  The shipped battery template had fifteen columns. Importing **its own example
  rows** produced drafts that publish refused, naming around forty missing
  mandatory fields the template had no column for. So the documented way to
  onboard at volume — the only path with a first-party template — could produce
  nothing but records that were dead on arrival. The publish gate was right; the
  template was the gap.

  What a battery owes is decided **per category**: an electric-vehicle battery
  forty-six data points, an LMT battery forty-five, an industrial one
  thirty-eight. One file cannot serve three obligations, which is why there are
  three. They are **generated** from the same rules table the publish gate reads,
  so the two cannot disagree — a committed CSV drifts the moment that table
  moves, which is exactly how the fifteen-column file survived the arrival of the
  content gate.

  **Three and not five.** Art. 77(1) gives a passport to LMT, industrial above
  2 kWh, and electric-vehicle batteries. Portable and SLI bear no obligation at
  all, which is also why the rules table answers `Unknown` for them rather than
  guessing — an absence of obligation, not a gap in the guidance. A template for
  either would be an import path for a passport nobody owes.

  The importer now fills the ~30 fields it had hardcoded to `None` under a
  comment reading "until the template gains columns for them". A round-trip test
  drives template → import → publish for all three categories, so the example
  rows are the fixture that proves the path works rather than illustrative
  strings.

  Non-battery templates are unchanged: still committed files, still generated
  from each validator's column list by `just regenerate-templates`. The two
  arrangements sit behind one table, so adding either kind is one edit.

- **The API description is ordered and grouped by what it renders as.** `paths:`
  and `tags:` in `api/openapi.yaml` are ordered service-first, an `x-tagGroups`
  block gives the reference four top-level sections — Vault, Integrator &
  Identity, Resolver & Health, Models — and every schema carries `x-tags` naming
  its model group. The 107 models rendered as one flat list in whatever order
  redocly's path traversal happened to reach them; they now render as fourteen
  named groups in a declared order, because `components.schemas` is an explicit
  block in the root rather than something the bundler assembles.

  Path and schema files moved into directories named for the section they render
  under, so the tree, the sidebar and the spec cannot disagree without the
  disagreement showing up as a wrong path. That move rewrote 373 `$ref`s across
  180 files and left `openapi.bundled.yaml` byte-identical.

- **Every published object shape must now have a name, and the build enforces
  it.** `every_schema_is_covered` already guaranteed that no *named* schema goes
  unchecked. A shape written inline inside another schema never becomes a named
  schema, so it was not skipped — it was invisible, and nothing reported that as
  a gap.

  `every_published_object_shape_has_a_name` closes the category rather than the
  instances: an inline object shape now fails the build and names itself. It
  ships with **no exception list**, because an allowlist here would refill with
  exactly what it exists to prevent. The three pre-existing offenders were fixed
  to get there — `InstrumentRef`, `JobProgress` and `QualifiedSealMember` are
  now components.

  `QualifiedSealMember` is registered as explicitly unchecked, with the reason:
  the dossier holds it as untyped JSON, so no Rust type declares its three
  members and nothing can compare them. Naming it does not close that gap, but
  it makes it visible instead of hiding it inside `EvidenceDossier`.

- **The obligation response's nested shapes are named schemas, so the contract
  gate can actually see them.** The endpoint declares Rust types for its nested
  shapes specifically so the gate can check the published shape against the
  code — but the gate compares the top-level keys of a *named* schema, and all
  three were written inline, where they have no name to look up. Renaming a
  field in any of them failed nothing. The stated reason for declaring them was
  not being delivered.

  `PassportObligation`, `ObligationDate`, `RetentionPeriod` and
  `ReachingInstrument` are now components with contract cases of their own.
  Verified by renaming a nested field and watching the gate fail on it, which it
  previously would not have. Across the whole description this halves the
  properties holding an unverifiable inline shape, from six to three; the
  remaining three are older and untouched here.

- **`granularity` and `recorded` are one schema each, and are now gated against
  the code.** Both were written out inline twice — once on `PassportResponse`,
  once on the new obligation shape — which made them two things to drift, and
  left them checked nowhere: the OpenAPI contract test can only name a schema in
  `components`, so an `enum` list reachable only through a property was invisible
  to it. A variant added in core would have shipped undocumented in both copies.

  They are now `Granularity` and `RecordedBasis` components, referenced from
  both sites (the obligation wraps the first in `anyOf: [$ref, null]`, since it
  reports `null` where a passport simply omits the field), with contract cases
  and entries in the core-repin tripwire. Verified by removing a variant and
  watching the gate fail.

- **The create request is one type, not two kept in step by a comment.**
  `dpp_types::CreatePassportRequest` is now the body both sides use: the vault
  deserialises it, the bulk importer serialises it. They were separate structs in
  separate crates, coupled by a doc comment reading *"Shape must match …"* — and
  the importer's copy had drifted four fields short. A comment cannot fail a
  build; a shared type makes the gap unrepresentable, because a field the vault
  accepts is now a field the importer must decide about or it does not compile.

  Two of the four are now importable: `placedOnMarketDate` (below) and
  `commodityCode`, which is validated at import so the error names the offending
  **row** — the vault rejects a bad code too, but cannot say which line of a
  thousand-row spreadsheet carried it.

  `parentPassportRef` and `componentRefs` stay absent on the import path, now
  explicitly and with a test saying why: each carries a URI *and* a hash of the
  referenced passport's public signature, and a hash cannot be authored in a
  spreadsheet. An invented one produces a link that fails verification, so absent
  is the only honest value a CSV can supply.

- **Bulk import can set `placedOnMarketDate`.** The vault's own create route has
  always accepted it; the import path had no field for it, so the same product
  imported rather than posted got a passport that could not say which law
  governed it.

  That is not one field among many. Staged EU obligations attach at placing on
  the market and do not move afterwards, so a determination computed without the
  date is computed against the wrong date for every product not placed on the
  market today — and the applicable-instrument set is frozen at that moment too,
  which made the gap worse than when it was first noticed.

  Every CSV template gains a `placedOnMarketDate [OPTIONAL]` column. A malformed
  value is **refused**, not dropped: silently ignoring it would import a passport
  whose governing law is unknown while looking exactly like one where the
  operator deliberately left the column blank.

- **`PassportResponse` is the API's own type.** Until now the JSON on the wire
  *was* `dpp_domain::Passport` — a library's internal aggregate, serialised
  straight out of the handler — so the published API was whatever core's struct
  happened to be. The `sector` → `productGroup` rename demonstrated the cost:
  it rewrote every response body, request body, database column and schema in one
  step, with no point at which anyone had to agree the *API* should change.

  The two shapes are identical today and a test proves it byte for byte, on a
  minimal passport as well as a populated one, because `skip_serializing_if`
  differences are invisible when every field is set. What changed is that they
  are now allowed to differ, and that making them differ is an edit someone has
  to write down. A second test checks the type against
  `dpp_domain::PASSPORT_WIRE_KEYS`, so a field added to core is either served or
  listed as deliberately withheld — otherwise a mirror would trade one silent
  drift for a quieter one.

  The OpenAPI contract gate now checks the spec against this type rather than
  against the core aggregate, which is what it was always meant to check.

### Fixed

- **CI could not pull MinIO, so nothing could go green.** `docker.io/minio/minio`
  was removed from Docker Hub: the Hub API answers **404** for the repository and
  a pull is denied for every tag — including the one pinned here, which CI had
  been pulling successfully until it vanished. Confirmed from two networks, and
  a re-run failed identically, so it is not a rate limit or a flake.

  Every pull request failed at *Start MinIO* and could therefore never reach a
  mergeable state. This was found while preparing the 0.13.0 release, and it
  blocked the release itself rather than any one change.

  Both pin sites move to **quay.io**, MinIO's own registry, which carries this
  exact release: `quay.io/minio/minio:RELEASE.2025-09-07T16-13-09Z`. Same
  publisher, same tag, same build — only the host moved, so what the tests
  exercise is unchanged. The workflow step and `s3_archive.rs` are pinned as a
  pair and each now says so, and says why the registry is not Docker Hub.

  Verified by pulling the image and running the suite against it: `s3_archive`
  is 4/4 green, which also confirms `testcontainers` accepts a registry-qualified
  image name.

- **`sealedAt` read as evidence and was not.** `GET /dpp/{dppId}/seal`
  documented the field as *"When the QTSP produced it."* Every construction site
  sets the node's own clock, and for the local development backend there is no
  QTSP at all. Documentation only, in the handler and in the published schema.

  It matters more than a normal doc slip because of what surrounds it. A seal
  carries an independently established signing time only from baseline `T`
  upward, where a timestamp authority attests it; at `B` there is no timestamp
  token anywhere in the envelope, so `sealedAt` is an unattested claim by the
  party that bought the seal. That response is scrupulous about exactly this
  distinction everywhere else — `signingCertRef` says "as reported by the seal,
  never verified", `sealedPayloadHash` says "a record, not proof", `verification`
  states what was not checked. This was the one field that read as evidence
  without saying it was not.

- **`LocalIdentity::generated_at` returned `Utc::now()`**, under a doc comment
  saying it returned when the certificate was generated. It had no callers, so
  nothing was wrong today; anything wiring it into a trust report would have got
  a fresh timestamp and no reason to doubt it. Removed rather than corrected —
  the identity is persisted so yesterday's seal still verifies, and nothing has
  needed to ask when it was minted.

- **`SEAL_PROVIDER=local` could not produce a single seal, under any
  configuration.** The drain loop named `SealMode::ProviderSeal` as a literal.
  That is not a setting — it is a claim about *whose* attestation the seal is,
  the provider's, holding the key on the operator's behalf. Only the QTSP backend
  advertises it. The local development sealer signs under the operator's own
  self-signed certificate and advertises `OperatorSeal`, so the adapter's
  capability check refused every request the drain built for it. Each row then
  backed off through eight attempts and reached `exhausted`, leaving published
  passports permanently unsealed while `GET /vault/api/v1/seal` reported
  `sealingConfigured: true` throughout.

  The mode now travels from the composition root, read off the backend's
  advertised capabilities — the same route `credential` and `conformance_level`
  already take, and the only form that can be true for both backends. A literal
  in the drain could never have been right for more than one of them.

  Two things this also fixes:

  - **The node refuses to boot when it would enqueue rows it cannot drain.**
    Every input to that decision exists at startup, so the mismatch was knowable
    before a single passport was published; it was instead discovered per row,
    after publish, logging nothing until `exhausted` climbed hours later. Gated
    on `drains`, so a node with sealing off is unaffected.
  - **The failure names the axis that actually mismatched.** The adapter's error
    listed all four and closed with "Set `SEAL_CONFORMANCE_LEVEL` to a level this
    backend supports" — wrong guidance whenever the level was not the problem,
    and it cost a restart chasing the wrong variable. Where the mode is the
    mismatch, the message now says so and says it is not settable.

  A node running `SEAL_PROVIDER=local` still needs `SEAL_CONFORMANCE_LEVEL=B`:
  the local sealer advertises `BaselineB` only, and that refusal is deliberate —
  a self-signed seal that cannot outlive its own certificate should not silently
  satisfy a request for one that can. The difference is that it is now a boot
  error naming the variable, not silence.

- **`just up`, `just infra` and `just reset-db` could not read `.env`, and failed
  in a way that looked like nothing happening.** `docker compose -f
  docker/docker-compose.yml` resolves its env file relative to the **compose
  file's** directory, not the working directory — so it looked for `docker/.env`,
  did not find it, and every `${VAR:?…}` in the file failed interpolation. `just
  up` died with `DATABASE_POSTGRES_PASS must be set in .env` while that variable
  was set, with a value, in the `.env` beside the justfile.

  The failure is at *parse* time, before any build step runs, so the stack was
  never rebuilt and the running containers kept serving an older image — which
  is how a runtime audit comes to be performed against code that was never
  deployed. All six compose invocations now go through a `COMPOSE` variable that
  names the env file.

  Two details worth keeping: `env_file: ../.env` **inside** the compose file
  resolves correctly from `docker/`, so the container would have received the
  variables fine — only compose's own `${…}` substitution could not see them,
  which is why reading the compose file does not reveal the bug. And
  `set dotenv-load` does not help, because compose interpolation reads the env
  file it is given, not the environment it inherits.

  The installer path was never affected: `scripts/install.sh` writes
  `docker-compose.yml` and `.env` into the same directory. This was only ever the
  in-repo developer path — the one the build docs tell you to use.

- **`--idempotency-key` reached every keyed route the CLI calls but one:
  evidence generation.** `POST /api/v1/dpp/{dppId}/evidence` is in the node's
  keyed set, and the CLI reached it through `post_empty`, which attaches no
  `Idempotency-Key` header at all. The flag was accepted on the command line,
  documented as protecting "the commands that create something", and then
  silently dropped for this one — the worst arrangement available, because the
  operator believes the retry is protected.

  It matters here for the reason the route is keyed at all: generating a dossier
  **stores** one, and `evidence_dossier` carries no `DELETE` grant, so a dossier
  written twice is written twice for good. `post_empty_creating` now carries the
  key. An empty body is safe to key because the node fingerprints the raw body
  and an empty one is byte-identical on retry — which is exactly why the
  multipart uploads (`upload_file`, `install_plugin`) cannot be keyed, and both
  now say so in place instead of leaving the next reader to re-derive it.

  Found by auditing every CLI `POST` call site against the node's keyed table
  rather than by hitting it. Nothing mechanical compares the two, and until
  something does, this class recurs.

- **A misnamed plugin artifact loaded under a key nothing asks for, and said
  nothing.** The product group was derived by trimming `product-group-` off the
  filename, so a file that did not carry the prefix keyed on its whole stem:
  `sector-battery.wasm` registered as `sector-battery`. `has_plugin("battery")`
  then stayed false, the compliance port resolved `ghost`, and every
  determination fell through to the passthrough registry — while the boot logged
  `plugin loaded` and named the bogus key. A total loss of compliance checking
  presented as a healthy node.

  A file outside the convention is now skipped, with a warning naming it and the
  expected shape. That loses nothing which worked: a key outside the convention
  could never bind to a product group. A *well-named* file whose key the catalog
  does not know is loaded with a warning instead of skipped — a newer core can
  name a product group this build has not heard of, and refusing it would break
  a deployment that is merely ahead.

  Also fixed in the same line: the prefix was removed **repeatedly**, so
  `product-group-product-group-battery.wasm` resolved to `battery` as well —
  two files silently claiming one key. `strip_prefix` is the right primitive.

- **Importing two battery templates silently produced one passport.** All three
  generated templates shipped the same example `gtin` and `batchId`, and all
  three import under the `battery` product group — the category rides on the
  row's own `batteryType` column. The importer matches an incoming row against
  an existing passport on `(product group, GTIN, batch)`, so importing
  `battery-lmt` after `battery-ev` **updated** the EV record instead of creating
  a second one, and the EV content was gone.

  Silently: every import answered `successCount: 1`, with the id under `updated`
  rather than `created`. Onboarding one category at a time is the entire reason
  the templates were split per category, and following that path destroyed the
  previous one. Each template now carries its own identity, and a test asserts
  no two of them address the same passport — the property the existing
  "the three templates differ" test could not see, because they did differ,
  everywhere except where it mattered.

- **The `battery-industrial` template declared no capacity.** Art. 77(1) reaches
  an industrial battery only above **2 kWh**, so capacity is the field that
  decides whether that category owes a passport at all — and the template for it
  offered no `ratedCapacityKwh` column. Every row imported from it therefore
  landed in the undeclared branch and came back with a note explaining that an
  undeclared capacity is treated as in scope. It carried `nominalCapacityAh`,
  which is not a substitute: the article's threshold is energy, not the
  ampere-hour figure defined for an annex's purposes. The column is now there,
  with an example above the threshold.

- **`publishReadiness` named the wrong category's field count.** Its description
  called the mandatory-content gate "38 fields for an electric-vehicle one".
  Thirty-eight is what an **industrial** battery owes; an electric-vehicle one
  owes 46, and an LMT battery 45. The sentence had been written beside the
  industrial figure and kept the wrong half.

  All three counts are now named and pinned by a test that derives them from the
  same rules table the gate iterates, so a category whose obligation moves fails
  the build rather than quietly making the description wrong.

- **A facility's `country` was published looser than the handler accepts.** The
  request schema bounded it by length only, so `de`, `XX` and `1?` all satisfied
  the published contract and were then refused with `422` — the handler checks
  it against the ISO 3166-1 assigned list, upper case. Both the request and the
  snapshot copied into a passport now carry the pattern that says so.

- **The CSV template route's path parameter said `productGroup` and meant a
  template key.** Since batteries split per category, `battery-ev` is a key and
  `battery` is a product group served by nothing. The parameter keeps its name —
  renaming it renames a method argument in every generated client, and for the
  eight non-battery templates the two are still the same string — but it now
  says which of the two it is.

- **`ingesting` documented only half of when it is false.** It described the
  post-restart case and not the one an operator actually meets: a resolver that
  has stopped reporting. The flag goes false after three of the sender's own
  declared flush intervals, and degrades to "one ever flushed" for a resolver
  too old to declare a cadence.

- **Nine operations documented fewer responses than they return.** An audit of
  every operation against the handler behind it found five statuses missing from
  the published description, each in a place the existing contract gate cannot
  reach because it reads one handler body and these are decided elsewhere:

  - `DELETE /vault/api/v1/api-keys/{id}` answers `409` when a key is asked to
    revoke *itself* — the self-lockout guard — and the guard lives in a helper
    the gate does not follow.
  - The resolver's `GET /dpp/{dppId}` and `/dpp/{dppId}/qr`, and all four GS1
    Digital Link routes, can answer `409` (the public signature did not verify),
    `502` (the vault could not be read) and `503` (the DID document was
    unreachable, so verification could not be attempted). `/dpp/{dppId}`
    documented none of them, including the `410` for a **recalled** product that
    its four GS1 siblings have documented since the recall fix — the one route
    a scanned carrier actually lands on was the one left out.
  - `POST /vault/api/v1/credentials` and `POST /vault/api/v1/unsold-goods` are
    keyed by the idempotency policy and declared neither the `Idempotency-Key`
    parameter nor the `409` the middleware answers, so the retry protection was
    undiscoverable — on issuance, the route where a duplicate mints a second
    live credential that cannot be found or withdrawn.

  Also corrected: `GET /dpp/{dppId}/qr` documented its `404` and `422` as
  problem documents, where every failure on that route is an empty `image/png`
  — it is addressed by `<img src>`, and the status line is the whole answer.

- **A resolver problem document was labelled as JSON-LD.** The JSON-LD door
  returned its verification failures with `content-type: application/ld+json`,
  the type it serves on success, so a client switching on the content type was
  handed a problem document to parse as passport data. Both sibling doors and
  the fetch-failure path in the same file already labelled the identical shape
  `application/problem+json`.

- **A transfer's acceptance signature attested nothing.** Accepting a transfer
  of responsibility re-signed the **initiation** payload, so on a
  single-operator node the acceptance signature came out byte-identical to the
  from-signature. An "acceptance" could therefore be produced by copying a field
  that predates the acceptance entirely, and the signature proved nothing about
  the accepting party having accepted — which is the one thing a dual-signed
  handover exists to establish.

  Acceptance now signs a **discriminated** payload, verified against the hosting
  node's DID. The two signatures are distinguishable by construction rather than
  by who happened to hold the key, so the property survives a node that holds
  both sides.

- **A transfer waiting on registry registration was recorded as failed.** A
  handover held until its passport's registration has an id was persisted with
  `mark_attempt_failed`. Waiting is not failing: it spent the retry budget,
  pinned itself at the one-hour backoff cap, and crossed the threshold the
  operator rollup reports as **stalled**. On a node with no registry credentials
  — the default — *every* accepted transfer ended there, so the rollup reported
  a fleet of stalled handovers that were merely waiting for a queue nobody had
  configured. It is now deferred rather than failed.
- **An empty `PLUGIN_SIGNING_KEY` no longer aborts the boot.** The value reached
  `hex::decode("")` and was rejected as a **corrupt key**, where every other
  optional variable in the service normalises empty to absent. Setting a
  variable to nothing is how a `.env` unsets it, so this failed closed in the
  least useful way available — the node would not start at all. Empty is now
  treated as unset, which loosens nothing: with no key configured the
  unsigned-plugin gate still refuses.
- **An imported passport's id came back under two different names.** The import
  job's stored result carried no `rename_all`, so the same record was
  `passportId` from the import `POST` and `passport_id` from the job poll. A
  client following an async import had to handle both spellings of one field to
  find the passport it had just created.

  An **alias** keeps rows written before this readable, which matters more than
  it looks: the job store discards a parse failure *silently*, so without the
  alias every in-flight job's result would have become an empty poll response
  rather than an error.

- **`lastUsedAt` on an API key was served but never written.** The key
  management API returned the field and nothing ever set it, so the signal an
  operator revokes a stale credential on was permanently null — it said "never
  used" about every key in active use.

  Two deliberate constraints, since this is the authentication hot path.
  **Throttled to five minutes**: per-request accuracy on this field is worth
  nothing and a write on every authenticated request is worth a great deal.
  **Best effort**: failing to record the timestamp cannot fail an otherwise
  valid request — the credential is good regardless of whether the node managed
  to note that it was used.

- **A retired passport is publicly readable again instead of answering `404`.**
  `Deactivated`, `Superseded` and `Archived` now serve on both public routes;
  `Suspended` still answers `410 Gone` and `Draft` still `404`s.

  Three distinct terminal states used to fall through a `_` arm into one `404`,
  which is how the question stopped being asked. ESPR Art. 10(4)(i) requires the
  passport to "remain available" for a period corresponding to "at least the
  expected lifetime of a specific product", and retiring a *record* does not
  retire the products already in the field — it is those products that carry the
  data carrier a recycler or an authority scans. A `404` made a retained record
  unreachable and indistinguishable from one that never existed, which is the
  opposite of retaining it.

  Each state on its own terms. `Deactivated` is end of life for the **product**,
  not the passport — core's status doc says the record "is retained (the DPP
  outlives the product, EN 18221)", and this node already enforced that on the
  write side by refusing to archive before `retention_until`. `Superseded`
  replaces the record, not the goods made under the old specification.
  `Archived` is only reachable *after* `retention_until`, so it is the one state
  where the obligation has genuinely lapsed — it serves anyway, because nothing
  requires a node to stop, the data is already public and already signed, and
  withdrawing it breaks every carrier still in circulation for no gain. The two
  that do not serve are the two that mean something else: `Suspended` is a
  deliberate withdrawal and says so, and `Draft` was never public.

  **What this costs, stated plainly.** The public view is the payload frozen and
  signed at publish, served back rather than re-derived — that is what lets
  anyone verify it against the operator DID. `status` is a Public field, so a
  retired passport's body still reports `"status": "active"`. It cannot report
  otherwise: rewriting a signed payload is exactly what `publicJwsSignature`
  exists to make detectable. `amend`'s module doc previously argued from this
  that the honest answer was a redirect to the successor. The redirect was never
  built, so the real alternative was the `404` — and a reader who reaches a
  retired passport is better served by the signed document than by nothing. The
  live status remains on the authenticated route, which reads the row rather
  than the proof. `a_deactivated_passport_is_still_served_publicly` pins the
  frozen value so this is a recorded trade rather than a surprise.

  The redaction lens is unchanged by retirement: it is the same
  `signed_public_view` a published passport gets, filtered by the same policy at
  the same schema version. Retirement widens nothing. `serves_publicly` answers
  the question with a `match` rather than a `||` chain so every state is decided
  rather than only the remembered ones, and — since `PassportStatus` is
  `#[non_exhaustive]` — it fails closed on an unrecognised one and logs, because
  a silent withhold is how this happened the first time.

  The by-GTIN route applies the same rule, so the two public routes cannot
  disagree about whether a passport exists. Resolving past a superseded record
  to its successor is unaffected: that exclusion lives in the query
  (`status <> 'superseded'`), not in the handler.

- **A retried scan-telemetry flush no longer double-counts.** The resolver used
  to fold a failed window back into its live counters and send the merged total
  on the next tick. The ingest is additive —
  `count = odal.scan_telemetry.count + EXCLUDED.count` — so a request the node
  had already **committed**, whose acknowledgement was then lost to a read
  timeout or a `5xx` from anything in front of it, was added a second time.
  Nothing detected it and nothing could correct it: there is no way to subtract
  a count nobody knows was double-added.

  The existing code reasoned about the ingest transaction being atomic, which it
  is, and not about the acknowledgement being lost, which is the case that
  matters. `docs/` states at-least-once for the *outbound* surfaces and tells
  receivers to be idempotent; nothing said it inbound, and the inbound sink was
  not.

  A failed batch is now **held verbatim** under a stable id and re-sent
  byte-for-byte as an `Idempotency-Key`, while new counts accumulate for a later
  batch. Folding back was not merely lossy in the count — it made the window
  un-identifiable, because the next drain produced a *superset* of the failed
  one, so no key could describe two consecutive attempts. At most one batch is
  ever held, since nothing new is drained until the held one resolves, which
  bounds the memory as well.

  A `409` from the ingest is the one client error that is now held rather than
  dropped: it means an earlier attempt at that same batch is still being
  processed, which is transient.

- **Scanning a recalled product's QR code answered `502 Bad Gateway`.**
  The GS1 Digital Link routes now serve `410 Gone` with a withdrawal message
  when the passport behind the code has been suspended.

  The vault already did the right thing: `GET /vault/public/dpp/by-gtin/{gtin}`
  branches on status and answers `410` for a suspended passport, deliberately,
  because a suspension is a recall and the person scanning the code on a product
  is precisely who must not be told "bad label".

  The resolver then threw that away. `fetch_by_gtin` mapped `404` and `400` to
  `404` and folded **everything else** non-2xx into `502` — so the one signal a
  scanner of a recalled product needs arrived as a message about our
  infrastructure. All four carrier shapes were affected, which is all of them.

  A withdrawal and a GTIN this node never published now carry different wording,
  and a genuinely failing vault still reports `502`. The three cases are pinned
  by tests; the recall case was confirmed to fail (`502`) before the fix.

  A stale comment beside the old behaviour claimed serving `410` here "needs the
  lookup to stop folding that decision in, which is a `dpp-core` change". That
  had already been done — the vault route reads through `find_by_gtin_any_status`
  and branches locally. No core change was required.

- **The stored-document compatibility guard passed without reading a single
  document.** `passport_doc_compat.rs` freezes a real stored `doc` per product
  group and asserts it still deserialises, so a change that silently breaks
  stored passports fails the build. All nineteen fixtures predated the `sector`
  → `productGroup` envelope rename and were therefore listed in
  `UNREADABLE_FIXTURES`: the suite was green because every failure was
  documented, not because the read path worked. The file said so itself.

  Twelve current-shape documents — one per shipped product group — are now
  captured from real creates, and the nine rows the rename had put on paths that
  are still current are gone. Ten exemptions remain and all are genuine: six
  battery breaks (no `batteryType`, or no lens path) and four older pre-rename
  versions whose files stay on disk as the record of what the break was.

  Verified by breaking it: deleting `productGroup` from a captured fixture now
  fails the guard with `missing field productGroup`. The same corruption passed
  silently before.

- **A product group with no frozen document was invisible to that guard.**
  `collect_fixtures` walks the fixtures directory, so coverage was whatever
  happened to be on disk — a product group with nothing there was never
  iterated rather than reported, and could break completely without any test
  saying so. Three had already fallen through: `mattress` shipped with no
  fixture directory at all, `furniture` moved to v1.2.0 while its only fixture
  stayed at v1.1.0, and `unsold-goods` carried a v1.0.0 fixture for a version the
  catalog no longer ships.

  `every_shipped_product_group_has_a_fixture_for_its_current_version` now reads
  the catalog rather than the directory, so the question is "does every shipped
  product group have one" instead of "does everything present still read". The
  two fail in opposite directions, which is what keeps the list from quietly
  growing to cover everything again.

- **`just capture-fixture unsold-goods` could not run.** The recipe interpolated
  the catalog key straight into a Rust function name, and `capture_unsold-goods`
  is not an identifier — so the one product group whose key carries a hyphen was
  the one that could never be captured. The key is now substituted before use.

- **A failing capture reported `expected value at line 1 column 1`.** The harness
  parsed the create response as JSON before checking its status, so any non-JSON
  refusal surfaced as a decode error that said nothing about what the node
  refused — and a rejected create is the normal way that harness fails. It now
  asserts the status against the raw body first, which turned an opaque decode
  error into `invalid type: floating point 5.0, expected u8` and located two
  wrong field types in seconds.

- **The registry back-up URL pointed one path segment away from the snapshot it
  named.** The snapshot store writes `{dppId}/public.json`; `publish` declared
  the back-up at `{dppId}.json`, and `.env.example` documented that second shape
  — so the code and its documentation agreed with each other and disagreed with
  the only thing that writes an object. Any operator who set
  `SNAPSHOT_PUBLIC_BASE_URL` published a link that fetches nothing.

  Nothing could catch it. `RegistrationRequest::validate` checks that the URL is
  HTTPS and stops, because `https://host/dpp/{id}.json` is well formed and simply
  addresses nothing; reachability is the registry's check, so the first party to
  discover it would have been the registry, on a live registration. No test
  covered the relationship either — the registry suite only ever exercised
  `backup_url: None`, which is the default.

  The path now comes from `snapshot_json_key` in `dpp-types`, which is what the
  store writes and what the declaration reads. One definition, visible to both
  crates, is what stops them drifting apart again; a test asserts the declared
  URL ends with the key the store writes, and fails with both halves named when
  it does not. A trailing slash on the configured base no longer produces a
  double slash, which is a different path to most static servers.

  Latent rather than live: `SNAPSHOT_PUBLIC_BASE_URL` is unset by default and
  commented out in `.env.example`, so no back-up link was being declared at all.
  The defect surfaced the moment an operator did what the documentation said.

  `.env.example` now states that whatever serves the base must expose the
  bucket's own layout rather than a flattened one. The rendered HTML sibling is
  deliberately not what the back-up points at: that link is consumed by machines,
  and the JSON view carries the signatures a verifier needs.

- **Fourteen model groups rendered as API sections with an empty Operations
  heading.** `Errors`, `Passport`, … `Regulatory Catalog` were declared as tags
  and 109 schemas pointed at them with `x-tags`. That is a Redoc grouping
  convention, but Scalar — which renders the published reference — treats
  `x-tags` as a tag assignment, so each of the fourteen became a top-level
  section shaped like an API tag: a heading, an **Operations** list with nothing
  in it, and schemas below. Fourteen of those sat as siblings of the twenty-one
  real operation tags.

  Both the `x-tagGroups` block and the fourteen pseudo-tags are gone. Scalar now
  renders the twenty-one operation tags flat and appends its own single
  collapsible **Models** node holding every schema, which is what the grouping
  was reaching for and could not express: its models node takes a flat list of
  children and has no nested-group concept, so the fourteen could only ever have
  been siblings *beside* the operations, never sections *inside* Models.

  The cost lands where nothing ships. `x-tagGroups` and `x-tags` shaped
  `api/openapi.html`, a git-ignored artifact built on demand by
  `just openapi-html`; the reference operators actually read is the Scalar one.
  Nothing was added to fill the empty Operations sections, because content
  invented to justify a section that should not exist is worse than the empty
  section.

- **Twenty-two public routes were indistinguishable from routes nobody had
  thought about.** `security-defined` fires when an operation declares no
  `security` and there is no global block — which is the same shape whether a
  route is open on purpose or open by omission. All twenty-two were deliberate:
  the public passport reads, the health and readiness probes, `did.json`, the
  CSV templates and schema listings, and the resolver's Digital Link routes.

  They now carry `security: []`, which states it in the description rather than
  in a linter baseline, so a reader and the rendered API reference both see
  "no authentication required" instead of silence. The convention already
  existed on the two `product-groups` routes; it is now on all of them. The
  linter baseline drops from **37 entries to 17**, and the twenty-two are gone
  from it because they are no longer exceptions, not because they were
  suppressed harder.

  What remains is what the linter is wrong about, and the file now says so per
  group: eleven `operation-4xx-response` on endpoints that cannot produce a
  `4XX` (`/vault/ready` documents a `503`, which is a 5xx and does not satisfy
  that rule), and six `no-server-example.com` on a server list that is a
  template an operator edits.

- **Eight operations had no description at all, and one of them hid a
  distinction operators need.** The six health probes, the resolver's readiness
  probe, and `/vault/api/v1/info` (which said only "Returns version and build
  information"). Every one of the API's 81 operations now carries both a summary
  and a description.

  Writing them surfaced something the API had never stated: **`/vault/ready` is
  the only readiness probe here that checks a dependency.** It pings PostgreSQL
  and answers `503`. The identity and resolver readiness probes answer `200`
  unconditionally — not as stubs, but because neither has an external dependency
  that can be unhealthy while the process serves. Three endpoints named `ready`
  behaved in two different ways and nothing said which was which, so an operator
  wiring a load-balancer probe had to read the source to find out.

  The public `/health` now also records why it is bare: profile, per-port trust
  modes and ruleset version are on the authenticated
  `GET /vault/api/v1/node/state`, because an unauthenticated endpoint publishing
  a node's trust posture tells an unauthenticated reader more than it should.

- **`GET /vault/public/dpp/by-gtin/{gtin}` did not mention that a withdrawn
  passport answers `410`.** The response was documented; the prose said only
  "Returns 404 if no published passport matches the GTIN". That is the one
  distinction the route exists to draw — `404` means nothing was ever published
  for this GTIN, `410` means something was and has been suspended, and only the
  second is a recall signal a scanner must act on. Its by-id sibling already
  said so, so the two neighbouring routes described the same behaviour
  differently.

- **`GET /vault/api/v1/dpp/{dppId}/evidence` said only "Summaries only (no
  document body), newest first."** It now says what a dossier is, why one
  passport has several (each is a snapshot of the proof chain at a moment, so
  one taken before a transfer and one after are both valid and neither
  supersedes the other), and why the list is empty before first publish.
- **A CSV template's header and the validator behind it were two hand-written
  lists.** The importer reads columns imperatively and the template served to
  operators repeated the same names in a checked-in header. Checked column by
  column, every one of them was correct — but nothing said so, and a column
  renamed on one side produces an operator downloading a template their own
  importer rejects, with no test between them and that outcome.

  Each product group now declares its columns once, the template header is
  generated from that list by `just regenerate-templates`, and a test asserts
  the committed file still matches — the same arrangement `openapi-check` uses
  for the API bundle. Regenerating the five pre-existing templates produced them
  byte for byte, which is the evidence that the extracted lists are faithful
  rather than merely plausible.

  A second test parses each template's example rows with the importer's own
  reader and runs them through the product group's validator, so a template
  cannot ship an example row the importer rejects. That one earned its place
  immediately: written with a naive comma split it failed on textile's
  `fibreComposition`, which is a quoted JSON array containing commas.

  The envelope columns (`placedOnMarketDate`, `commodityCode`) are appended
  centrally rather than repeated per product group — a list that has to remember
  them is a list that can forget them.

- **`SUPPORTED_SECTORS` was renamed to `SUPPORTED_PRODUCT_GROUPS`**, the last
  residue of that rename in this crate.


- **Four `s3_archive` tests booted a MinIO container each, and sat 0.4s from
  failing CI.** Around eight seconds apiece was container startup, which the test
  body does not control — so the four crossed the ten-second slow-test budget
  whenever the runner was busy, in a different combination each run. They were
  missed when the container-bound suites were exempted, because that survey
  counted `start_nats` and `start_pg_before` call sites and `start_minio` is a
  third way to start one.

  Exempting them would have been the wrong answer. The NATS suite genuinely
  cannot share a server — `NatsEventBus::connect` hard-codes the `DPP_EVENTS`
  stream, so four tests against one would consume each other's messages — but
  nothing equivalent constrains these. The only name they shared was the bucket.

  They now use one MinIO for the whole job, found through `ODAL_TEST_S3_ENDPOINT`
  with a bucket per test, exactly as `ODAL_TEST_PG_ADMIN_URL` already works for
  Postgres. Sharing in-process is not available: nextest runs each test in its
  own process, so a `OnceLock` holding a container is one container per test
  again — the server has to outlive the test and be found through the
  environment. Unset, each test starts its own container as before, so a bare
  `cargo test` needs no orchestration.

  Measured both ways: **8.0s to 0.107s** for the suite, four distinct buckets on
  the shared server, and a wrong endpoint fails all four loudly rather than
  falling back to containers and passing slowly.

- **Stacked pull requests ran no CI at all, and reported as green.** The
  `pull_request` trigger had just been narrowed to `branches: [main]` (the
  one-run-per-change entry below). That filter names the branch a PR *merges
  into*, so a PR opened against another feature branch matched nothing and no job
  ran. Retargeting it to `main` afterwards did not recover: that fires `edited`,
  which is not among the trigger's default types.

  The absence was not visible where anyone looks for it. `gh pr checks` reported
  such a PR as passing, because the twelve required jobs were simply missing
  while `Codacy` and `PR title` reported and passed. Only the branch ruleset
  refusing the merge revealed that nothing had been tested — so the check list,
  the one artefact a reviewer trusts to mean "this was verified", said the
  opposite of the truth.

  `pull_request` now carries no branch filter. The double-run it appeared to
  guard against came from `push: ["**"]`, which is fixed separately and stays
  fixed; the base filter bought nothing and cost coverage on exactly the shape of
  change — a PR stacked on another PR — where review is already hardest.

- **`wasmtime` 47.0.3 → 47.0.4**, clearing RUSTSEC-2026-0268 (guest-controlled
  host heap allocation through WASIp3 streams) and RUSTSEC-2026-0269 (filesystem
  sandbox escape when paths or symlinks carry trailing slashes). Both concern
  the sandbox sector plugins run inside; the `cap-*` family the second advisory
  covers is that sandbox's filesystem layer. The existing `wasmtime = "47"`
  requirement already permitted the patch, so no manifest changed.

  Recorded after the fact, because the bump reached `main` inside #222 — a
  change about `.env` breaking credential tests — rather than through the PR
  opened to make it. #222's 68-line fix carried 188 lines of lockfile with it,
  and its own description named the other PR as the fix for these advisories
  while shipping that fix itself. So the advisories were cleared with no
  security review and no entry here, and the PR that would have supplied both
  was closed as a no-op against a `main` that already had its content.

  Nothing to do: `main` has been on 47.0.4 since #222. This entry exists because
  a cleared advisory that no changelog records is indistinguishable, later, from
  one nobody noticed.

- **Every push to a branch with an open PR ran the whole suite twice.**
  `push: ["**"]` and `pull_request` both fired, on two runners, for the same
  commit. Beyond the double spend, it took two independent samples of every
  timing-sensitive gate — so the slow-test budget had two chances to trip per
  push, and repeatedly did on commits whose sibling run was green. A red X on a
  pull request for reasons unrelated to the change under review teaches people to
  re-run rather than read, which is the opposite of what a gate is for.

  `push` is now `main` only (the post-merge run) and `pull_request` covers
  pre-merge, so exactly one fires per change. `workflow_dispatch` replaces what
  the old trigger was really serving — running the full suite on a branch before
  opening a PR — with the same job set, since a run that skips tiers cannot tell
  you the branch is mergeable. `pull_request` stays because the branch ruleset's
  required checks report from it and nothing else.

- **Three transfer routes documented a `404` for a condition that returns
  `422`.** `initiate`, `accept`, `reject` and `cancel` answer `404` only when a
  passport has no transfer chain at all; a chain that exists while nothing is
  pending is a `422`. The description attached to `404` said "No pending transfer
  to accept for this DPP", which is the `422` case — so a client branching on the
  status code was told the wrong one. Both codes now describe what they actually
  mean on all three routes. Nothing catches this class yet: the contract gate
  checks 2xx schemas, routes, query parameters and request bodies, but never
  compares a documented error code against the code a handler returns.

- **`ProductGroupData` declared a discriminator on a property that does not
  exist.** `discriminator.propertyName` read `product group`, with a space, while
  the schema's own `required` and `properties` both say `productGroup` — so the
  description pointed generated clients at a field it never documents. The
  surrounding prose repeated the error twice more, including a worked example
  object keyed `"product group"`. This is the same find-and-replace residue that
  produced the `product group` query parameter; the gate added below catches the
  parameter spelling, and nothing reads `discriminator.propertyName`.

  The prose also attributed the shape to `#[serde(tag = …)]`, which the server
  deliberately does **not** derive: the tag is open, so a product group this
  build does not model round-trips its tag and payload rather than failing to
  parse. Stated now, since it is the part a client actually needs.

- **The documented plugin filename convention could not work.** The upload route
  described the artifact name as `product group-<key>.wasm`. The code derives the
  key with `trim_start_matches("product-group-")`, so a file named the documented
  way has nothing stripped, and the derived key is the whole stem — the install is
  refused. Same residue, third instance.

- **The suspend endpoint's request body was described by nothing.** It declared
  its `{ reason }` shape inline while a real `SuspendRequest` struct sat behind
  it, so renaming that field would have changed what the server accepts and
  failed no test. It is now a named schema checked against the type, and
  `every_json_request_body_names_a_schema` fails the build on any other
  `application/json` body that names no schema — the sibling of the response
  check, and the half that was missing. Request bodies are the side of the
  contract a client has to get right, which makes an unverified one the more
  expensive of the two. One allowlist entry, with its reason: the `PUT` merge-
  patch is a free-form bag of passport fields with no struct behind it.

- **A GTIN check on the create path could not fail, and read as though it were
  the only thing checking.** `POST /api/v1/dpp` re-validated the GS1 check digit
  of `ProductGroupData::Battery`'s GTIN — a value that had already been through
  `Gtin::parse`, so the second check could only ever succeed.

  The branch matched on the battery variant alone, which made it look like ten
  other product groups carrying a `gtin` were going unchecked. They are not.
  Every typed payload declares `gtin: Gtin`, `Gtin`'s `Deserialize` calls
  `Gtin::parse`, and `Gtin`'s inner field is private with `parse` as its only
  constructor — so an invalid GTIN cannot be deserialised, cannot be constructed,
  and never reaches a handler, for all eleven product groups at once.

  The dead branch is removed and three tests (`gtin_boundary`) pin where the
  rejection actually happens, so the next reader does not have to re-derive it.
  **No behaviour change**: a malformed GTIN was refused before this change and is
  refused after it, at the same point in the request.

- **A restricted product-group field could have reached the public view.** The
  resolver filters a passport in two passes — the envelope, then
  `productGroupData` handed on as its own root document. The core filter now
  scopes a product group's disclosure classes to that payload, which means the
  second pass has to declare that its root is *already inside* the product group.
  Filtering it as an envelope applies none of that product group's classes and
  serves every restricted field in it.

  That failure compiles, returns 200, and produces a body that looks right unless
  you know which field should be missing, so nothing in the suite would have
  caught it. There is now a test asserting an Annex XIII point 2 field is absent
  from the public response bytes — confirmed to fail when the scope is wrong.

### Security

- **Webhook delivery closed a DNS-rebinding window.** The drain
  approved a target and then handed the **URL** to a client that resolved the
  name a second time — the exact rebinding gap the SSRF guard's own
  documentation describes. A name that passed the check as a public address
  could resolve to a link-local or internal one by the time the request was
  made, and the guard would never see it: a zero-TTL record alternating a public
  and an internal answer passes the first resolution and connects on the second.

  The drain now receives a client **pinned to the addresses that were checked**,
  so the connection cannot reach anywhere the guard did not approve. A host
  given as an IP literal keeps the shared pooled client, since there is no name
  to rebind.

## [0.12.0] - 2026-08-23

### Breaking

- **`publishValid` is now `sectorDataValid`.** *(Breaking: a response field is
  renamed.)* The dry-run route reported a field named for publish that checked
  one of publish's preconditions. It returned `publishValid: true` for bodies
  publish then refused — demonstrated against a running node, where the same
  body came back `422 — missing required registry identity`.

  The endpoint's prose already scoped it to the sector-data gates, but a client
  reading the field name rather than the description had no way to know that,
  and the name promised the stronger thing. `sectorDataValid` says what is
  measured.

  The description now names the gates it does **not** run: the registry-identity
  requirement, which needs operator state this route never reads; the
  category-mandatory-content gate, which is reachable only by attempting the
  lifecycle transition and so cannot be previewed at all; and the compliance
  gate, which needs a `placedOnMarketDate` and a stored passport.

  The middle one is a limitation in `dpp-core` rather than here — the gate is
  private so that a consumer cannot decline it, which also means no consumer can
  ask about it. Tracked upstream; until it can be previewed, this route reports
  what it can check and names what it cannot.

  `odal passport validate <file>` renders the line as `sector` rather than
  `publish` to match.


- **A battery passport can no longer be published without the content its
  category makes mandatory.** Publishing an electric-vehicle, LMT or industrial
  battery now requires all 38 fields the Commission's guidance marks mandatory
  for it, and a passport missing any of them is refused with every missing field
  named at once. A draft that published before this release may be refused until
  those fields are supplied.

  The gate is `dpp-core`'s, added in 0.17.0, and this engine was not reaching it.
  `publish` set `status`, `published_at` and `retention_locked` by hand and never
  called `Passport::transition_to`, which is the only path to the check —
  `check_mandatory_content` is private to `dpp-domain` precisely so a consumer
  cannot decline it while still transitioning. Setting the three fields directly
  declined it. Publish now transitions, and keeps only what core has no view of:
  `retention_until` from this deployment's sector catalog, and `qr_code_url` from
  its resolver.

  **Also refused: a battery passport carrying no `sectorData` at all.** The gate
  returns before asking which fields are missing, so a battery with no sector
  data stops publishing rather than publishing empty.

  **Portable and SLI batteries are unaffected**, deliberately. The guidance
  covers three categories and core declines to invent requirements for the
  others; the engine inherits that scope rather than over-applying the gate. That
  is a real hole, held open until a source covering those categories exists — and
  it is now pinned by a test, so it cannot close by accident.

  Suites whose subject is not battery content — credentials, audit trails,
  suspension, registry status — now use `portable` fixtures. That is choosing a
  valid product category, not evading the gate: the gate itself is covered by
  tests that assert the refusal, name the missing fields, and check that a
  refused first publish leaves no `publishedAt` and no retention lock. Core is
  explicit that a half-applied first publish would be unrepairable, since
  retention lock is permanent.

- **Pinned to `dpp-core` 0.17.0.** Three of its changes are visible here, and
  **one of its new refusals is still not reached by this engine** — see the note
  at the end of this entry. The count is stated because "we adopted what the
  release changed" and "we adopted the parts that touched our types" must not
  look the same from the changelog.

  **Battery passports stored under schema versions below v2.5.0 can no longer be
  read.** `batteryType` became required and closed at v2.5.0 (EU 2023/1542
  Annex VI Part A point 2, via Annex XIII point 1(a)). A record written before
  the mandate carries no such value and `dpp-domain` refuses to upgrade it rather
  than inventing a regulatory classification the operator never stated — the
  right call, and it means no lens can rescue those documents. The frozen-document
  guard records each affected shape in `UNREADABLE_FIXTURES` with its reason; the
  fixtures themselves are untouched, because a frozen document edited to make a
  test pass is no longer evidence of anything. **This is only defensible while no
  such document exists in any deployment.**

  **Disclosure is now resolved from the passport's own schema version.** A
  published passport is filtered by the classes in force when its signature was
  frozen, not by whatever the catalog says today — otherwise a later
  reclassification silently changes what an already-signed passport serves, and
  body and proof disagree for reasons no reader can distinguish from tampering.
  `public_policy` takes the version and returns `Option`; an unknown sector *or
  version* now fails closed.

  The fail-closed backstop moved with it, and this is the part worth reading
  twice: it used to key on "is the sector unknown to the catalog". That was the
  same condition while the policy was unversioned. It is not any more — a
  **known** sector at an **unknown** version resolves to no policy, and a
  sector-only check would have served every `sectorData` field publicly. It now
  keys on whether the policy resolved.

  **`batteryType` is a required CSV column.** The battery import template gains
  it, and a row without a recognised value is rejected naming the accepted set.
  Previously an absent or misspelled value parsed to `None` and produced a
  passport missing a mandatory field instead of a failed row.

  **Two of 0.17.0's new refusals were unreached when the repin landed.** Both
  are compliance gates core added, and both live on methods this engine did not
  call. One is now wired — see the mandatory-content entry above, which adopts
  `Passport::transition_to`.

  The other still is not. `Passport::validate()` is called nowhere in this
  repo, so the same release's requirement that an unsold-goods passport carry an
  in-scope `commodity_code` agreeing with its `productCategory` remains
  unreachable. Not a regression — the refusal is new in 0.17.0 and was never
  enforced here — but a rule core added and this engine does not run is worth
  naming rather than leaving to be discovered. Tracked in #110.

- **A seal request now names the conformance level it wants, and a backend that
  cannot produce it is refused.** `SEAL_CONFORMANCE_LEVEL` selects it —
  `B`, `T`, `LT` or `LTA` — and defaults to **`B-LT`**, the first baseline
  level that stays verifiable after the signing certificate expires, and
  therefore the first that suits a passport, whose retention lock is
  permanent. An unrecognised value fails the boot rather than falling back,
  so a deployment that asked for `B-LTA` and misspelled it cannot seal lower
  than it believes it is sealing.

  **`SEAL_PROVIDER=local` stops sealing at the default.** The development
  sealer signs with a self-signed certificate and adds no timestamp and no
  revocation material, so it advertises `BaselineB` and nothing above it. At
  `B-LT` its requests are now refused, and a local node seals again only with
  `SEAL_CONFORMANCE_LEVEL=B`. That is the intended consequence: a seal that
  cannot outlive its own certificate should not silently satisfy a request for
  one that can.

  **The check is new, not just the level.** `SealCapabilities` was advertised by
  every backend and consulted by none — `QtspSealAdapter` forwarded whatever it
  was handed, so a node asking for `B-LT` from a backend enabled only for `B-T`
  received whatever the provider chose to return and recorded it as what was
  asked for. Nothing would have surfaced the difference until the seal stopped
  verifying, years later, with the evidence dossier still naming the higher
  level. `can_produce` now runs in the adapter **before** the backend is called,
  because every drained row is billable and a call already destined to produce
  the wrong level should not be paid for to discover that.

  **The contract is now pinned by core's own kit.** `dpp-domain` ships
  `ports::seal::conformance::check_seal_port`, and nothing in this repo — its
  only real implementor — ran it. A test now does, against the local development
  sealer, because the kit seals once per advertised pair and would spend real
  money against a live QTSP. It covers refusing the unadvertised, returning the
  format that was asked for rather than substituting one, and verdict coherence:
  no pass founded on nothing checked, and no placeholder read as a qualified
  pass.

  A refused row backs off and eventually exhausts, which the boot reconciliation
  log and the `seal_outbox_*` gauges already report as published-but-unsealed.


- **`NODE_PROFILE=production` now refuses a `Sandbox` trust tier, not only a
  ghost.** A production node asserts that its passports are backed by real
  authorities; admitting a sandbox tier made that untrue, and a provider's test
  certificate could seal a passport claiming to be real. The tiers are ordered
  `Ghost < Sandbox < Live` so a profile states a floor rather than enumerating
  what it rejects — adding a tier later cannot silently pass an existing guard.

  **Migration.** A node running `NODE_PROFILE=production` against a provider's
  test environment now fails to boot, naming the ports that resolved too low.
  Either set the new **`NODE_PROFILE=sandbox`** — a full node in every respect
  except that the authorities behind it are test ones, and still a hard boot
  failure on ghosts — or point the backend at its production endpoint with
  production credentials. Sandbox is deliberately a property of the *deployment*
  rather than a tier a production node may quietly carry: running it as its own
  environment is the closest rehearsal of production there is, and keeping the
  two apart is what stops a test certificate ever sealing a real passport.

### Added

- **Sector JSON Schemas are fetchable.** `GET /integrator/api/v1/schemas` lists
  every sector with a schema, the version a new passport is validated against,
  and every version a stored passport may legitimately record;
  `/schemas/{sector}` serves the current one and `/schemas/{sector}/{version}`
  a pinned one (a leading `v` is accepted). Unauthenticated.

  An SDK or dashboard previously had no way to see the contract before building
  a body — the only feedback was a rejection from the create route, or the CSV
  import template, which is an import artefact rather than a schema. These
  resolve through the same registry the publish gate validates against, never a
  copy: a second copy would drift, and the direction it drifts is the one where
  a body passes here and fails at publish.

  **Every `description` is omitted from the served document, deliberately and
  temporarily.** Those fields make regulatory assertions — act numbers,
  adoption dates, effective dates, product-class scope, annex references — that
  have not been verified against primary text; two electronics descriptions once
  asserted an adoption date, an effective date, three named priority product
  classes and a phase-two date for an act that does not exist. Inside a library
  those are developer-facing comments; on a public endpoint they become a
  product surface a consumer reads, caches and relies on. Everything that
  decides accept or reject — types, `enum`, `required`, `pattern`, bounds,
  `additionalProperties` — is served in full, so a client can pre-validate a
  body and get the verdict the create route would give. The prose is restored
  once the audit has verified it; the stripping is one function and one call
  site, marked as such.

  `title` is kept: they are short labels, not assertions.

- **A node says which catalogued sectors have no plugin loaded.** One line at
  boot naming them, at `warn`.

  Passthrough is a legitimate configuration, so this does not refuse to boot.
  But a sector with no plugin and a sector whose plugin found nothing wrong
  produce the same thing — a determination with no findings — so from the
  outside they were indistinguishable, and "no violations" read as "checked and
  clean" when it could mean "never checked". `warn` rather than `info` because a
  production node loads a full signed set from the release pipeline, so a gap
  there is a misconfiguration, and `info` is where it would be missed.


- **The CLI has an automated test tier.** `cli/tests/` runs the `odal` binary as
  a child process and asserts on exit codes, output, and what lands in
  `config.toml`. Nothing in the suite previously reached the CLI's behaviour —
  only pure functions inside `cli/src/**` were covered — which is why the recent
  CLI audit had to be a manual walkthrough of every command against a clean
  `$HOME`.

  **No new dependencies.** `CARGO_BIN_EXE_odal` resolves the binary under test
  and `tempfile` was already a dev-dependency, so a child process plus two
  assertions covers what `assert_cmd` and `predicates` would have added a
  dependency subtree for.

  **The environment is set per child, never on the test process.** `std::env`
  mutation is process-global, so a suite that relied on it would describe the
  runner rather than the CLI. The harness also clears `HOMEDRIVE`/`HOMEPATH` and
  the `ODAL_*` variables — a developer with any of them exported would otherwise
  get different results — and sets the child's working directory, because
  `find_install_root` walks up from it and would otherwise find the repository's
  own compose file and shell out to `docker compose ps`.

  **No feature gate and no Docker.** The one behaviour that looked like it
  needed a live node — consistent RFC 7807 rendering — is tested against a local
  stub server that emits a problem body, because what is under test is how the
  CLI renders one rather than a node that means it. Gating this tier behind
  `integration-tests` would have kept it out of `just check`, which is the lane
  where it catches a regression.

  Each test was confirmed to fail when its behaviour is reverted, rather than
  only to pass against the fixed code.

- **`odal whoami`** reports what the configured credential actually is —
  identity, scope, and key id. It is the only authenticated route a `read`
  scoped key can reach, which is the point: `odal key list` requires `admin`,
  so a least-privilege credential previously discovered its own limits by
  having a write rejected. Local-admin Basic auth has no key row and is
  reported as such rather than given a placeholder id.

- **`odal passport validate <file>`** dry-runs a passport body against the node
  and persists nothing. Without an argument the command still checks the stored
  drafts, so the existing behaviour is unchanged.

  Both verdicts are always shown, because create and publish deliberately
  differ and collapsing them would hide the gap until publish time. The publish
  line is labelled as the **sector-data schema gate**, not as acceptance:
  publish additionally requires registry identity, and category-mandatory
  content for some product categories, and the preview runs neither. Reporting
  its pass as "would be accepted" would promise more than the node checked.

  A rejection comes back as the identical response `create` would have sent, so
  a non-2xx is the verdict. `401`/`403` are the exception — those mean the
  caller was not entitled to ask, which says nothing about the file, and are
  reported as errors rather than as a verdict about it.

- **`odal status` surfaces the node's trust posture.** The deployment profile,
  each trust port's mode, and the active ruleset version now appear, so
  `seal: ghost` is visible from the CLI. The posture lives on the authenticated
  `/node/state`, while the health probes need no credential, so an unreadable
  posture is reported as absent rather than failing the command — `status`
  keeps working for a caller who has no key. A node that reports no posture
  renders nothing, because "not reported" and "nothing is a ghost" are
  different claims and only one is safe to make.

  Only `ghost` ports are called stand-ins. `sandbox` is a real service in a
  test tier, and warning about it would teach operators to ignore the line that
  matters.

- **`odal status` no longer renders two kinds of check as one table.** HTTP
  probes have a URL and a round-trip latency; Docker containers have a name and
  a state and no latency at all. They shared a table, which gave every container
  an empty latency cell and implied it had been probed over HTTP. They are now
  two tables, and the probe failure reason moved out of the fixed-width status
  column, where anything longer than eight characters broke the rows below it.

- **`GET /vault/api/v1/whoami`** reports the presented credential's identity,
  scope and key id. A client previously had no way to discover what its
  credential was allowed to do — a read-only key found out by having a write
  rejected, which cannot be checked ahead of time. Available to every scope,
  including `read`. `keyId` is the key's row id, never the token, and is absent
  for local Basic auth.

- **`POST /vault/api/v1/dpp/validate`** dry-runs a passport body and persists
  nothing. It runs the same validation `POST /vault/api/v1/dpp` runs — one
  implementation, so a preview and the real create cannot disagree — and on
  rejection returns the identical `422` create would have returned. It reports
  **two** verdicts, `createValid` and `publishValid`, because the two gates
  deliberately differ: create is lenient about a sector with no resolvable JSON
  Schema, while publish fails closed on it. A body can be creatable and not yet
  publishable, and that gap is now visible before publish is attempted rather
  than after.


- **Sealing is answerable from the control plane** — `GET /vault/api/v1/seal`
  and `odal seal status [id]`. With an id: that passport's seal, its signing
  certificate, and whether it still covers the current signature. Without one:
  how many published passports carry no seal, operator-wide.

  Both facts were previously reachable only through Prometheus (`seal_outbox_*`
  gauges) or by curling the per-passport route with an id you had to already
  know. Neither answers "is anything unsealed", which is the question an
  operator actually has.

  **The summary counts passports, not outbox rows**, and the distinction is the
  reason for the new `SealOutbox::unsealed_published_count`. The row counts
  cannot answer it: `enqueue` runs after the publish commits, so a crash in that
  window publishes a passport that no row will ever cover, and an outbox
  reporting `pending: 0, exhausted: 0` is consistent with any number of unsealed
  passports. A summary built on rows alone would have shown all clear while the
  obligation went unmet. It shares the repair sweep's predicate so the two
  cannot drift on what "unsealed" means.

  The CLI prints no verdict on the seal itself. The node does not validate the
  CAdES and says so; inventing "valid" in the client would manufacture a claim
  the API declined to make. `superseded` renders as a fact with its explanation,
  not a failure — the seal remains valid for the signature it does cover.
- **Frozen stored-doc fixtures for battery v2.6.0, textile v1.2.0 and
  electronics v1.2.0**, and `just capture-fixture <sector>` to produce them.

  The compatibility guard had no readable battery document at all: all six
  battery fixtures are in `UNREADABLE_FIXTURES`, so `every_frozen_passport_doc_still_reads`
  skipped every one and the sector with the most schema movement had no
  protection against the next non-additive change. It has one again.

  **Captured, not written.** The recipe creates and publishes a passport through
  the real vault against real Postgres, then writes the row's `doc` column. A
  fixture authored from the current structs would deserialise back into them by
  construction — it would look like coverage and be none. What makes these
  evidence is that the create and publish paths produced everything the guard
  inspects: the schema version resolved from the catalog, `publishedAt`,
  `retentionLocked`, `version`, the stamped Annex III facility and Art. 13
  operator identifier, and the exact serde shape of `sectorData`.

  **What is not real in them:** the signer is the test harness's mock, so
  `jwsSignature` and the `disclosureSignatures` carry placeholder header and
  signature segments over a real payload, and `complianceResult` reports
  `PASSTHROUGH_NO_VALIDATION` because no sector plugin is loaded. Neither
  weakens the guard — it checks that a stored document still *deserialises*, and
  those fields are strings and a struct either way — but a frozen document
  should not be read as more than it is.

  The recipe reads the version out of the stored document rather than taking it
  as an argument, and refuses to overwrite an existing fixture — a frozen
  document that gets re-captured has stopped being evidence about the release
  that produced it.

  The battery body carries the full set its category makes mandatory rather than
  the minimum that validates, which surfaced a real cross-field rule: core
  refuses recycled content for a metal the chemistry does not contain, so an LFP
  passport cannot carry the mandatory cobalt and nickel figures at all. The
  fixture is NMC for that reason.

- **eIDAS qualified sealing, end to end** (migration `0028_seal_outbox.sql`).
  `dpp-seal` becomes a real adapter against eID Easy Cloud Direct e-Sealing,
  which aggregates qualified QTSPs and returns
  **CAdES**. `dpp-node` loads it — the crate had no dependent until now — and the
  trust report's `seal` port stops being a hardcoded `ghost`, so
  `NODE_PROFILE=production` can boot for the first time. Unconfigured, the
  adapter still delegates to `GhostSeal` and production still refuses.

  **What is sealed is `SHA-256(passport.jwsSignature)`** — the compact JWS
  string as stored, not the canonicalized document. The JWS is frozen at
  publish, while `lintResult`, `status` and `qrCodeUrl` stay mutable after it, so
  a seal over the document would be silently invalidated by a later re-lint. It
  is also reconstructible by anyone holding the passport with no canonicalization
  step, and it makes the seal a countersignature: a QTSP attesting that this
  operator signature existed at this time.

  **Sealing is queued, not inline.** Publish commits and enqueues; a drain task
  seals with backoff. Sealing is a paid third-party call, and putting it in the
  publish path would couple every publish to that provider's availability —
  trading a missing seal, which is visible and repairable, for a blocked
  publication obligation, which is neither. A published passport can therefore
  briefly carry no seal; it is absent, never a placeholder. The outbox is keyed
  `(passportId, payloadHash)` rather than by passport alone, because a re-publish
  re-signs and the new signature needs its own attestation.

  **`verify()` is not implemented for the hosted backend and says so**,
  returning a typed error. The reason is independence, not tooling: a qualified
  seal is worth exactly as much as the independence of whoever checked it, so a
  verdict issued by the node that bought the seal attests nothing a relying party
  should accept. Those seals are checked by an independent AdES validator against
  the EU Trusted List. The route and the dossier both state this plainly rather
  than letting their output read as a verdict.

- **`GET /vault/api/v1/dpp/{dppId}/seal`** returns the qualified seal together
  with the JWS it covers and that JWS's digest. The seal needs its own route
  because it is stripped from every audience view, public included: it covers the
  **full**-payload signature, so attaching it to a redacted body would hand the
  reader a proof that verifies against nothing they received. `404` when the
  passport carries no seal — an unsealed passport has no seal resource rather
  than an empty one.

- **Evidence dossiers carry the qualified seal** as a `qualifiedSeal` member,
  bound into `contentHashes` like every other member. A dossier is what an
  authority is handed, and the seal is its one member carrying an eIDAS
  Art. 35(2) presumption; it is also unreachable from a dossier otherwise, for
  the same stripping reason above. Carries `signedOverJws` and `payloadHash`
  alongside the envelope, so a verifier holding only the file has both the CAdES
  and the preimage to check it against.

- **A repair sweep for unsealed passports.** The drain only sees rows that were
  successfully queued; this covers the two cases that leave a published passport
  unsealed with nothing to notice — a crash between commit and enqueue, and a row
  that exhausted its retries during a provider outage. Targeted, so a converged
  deployment sweeps to zero work, and it only ever queues a passport carrying no
  seal at all, so it cannot double-bill. Exhausted rows are held back for six
  hours so sweep and drain do not hammer an outage together.

- **A local development sealing backend** (`SEAL_PROVIDER=local`). Signs
  in-process with a generated P-256 key under a self-signed certificate,
  producing a real detached CMS `SignedData` — the same shape a provider returns,
  so the whole pipeline is exercised without a provider account, a contract, or a
  sandbox credential. The key is persisted between runs, because a restart that
  silently invalidated every seal it had produced would teach the wrong thing
  about how seals behave.

  **It is not qualified and cannot become so.** The certificate is on no EU
  Trusted List, which is a property of the certificate rather than of this code —
  nothing in the signing or verification path differs between a self-signed key
  and a QTSP-held one. What differs is the legal weight, which is none. The node
  states that structurally by resolving this backend to the `Ghost` trust tier,
  so a production profile refuses to boot on it while the envelope still drains.

  **This backend does verify its own seals**, and is the only one that does. Its
  seals make no trust claim beyond "this key signed this digest", so a
  cryptographic check is the whole truth about them and there is no authority
  whose independence could be borrowed. It carries the digest in CMS
  `signedAttrs` and signs over their DER `SET OF` encoding, as CAdES requires,
  which is what makes the envelope self-checking: a holder of the bytes alone
  confirms the signature against the certificate travelling inside. `valid: true`
  from it means exactly that and nothing about trust.

- **`signingCertRef` names the certificate a seal was made with.** Read out of
  the returned CAdES and surfaced on the seal route, so the question "which
  certificate signed this, and was it on the EU Trusted List at the time?" no
  longer requires being handed the `.p7s` and parsing it by hand.

  **Reported by the seal, never verified.** It answers *which* certificate to ask
  about and nothing else — no chain is built, no Trusted List consulted, no
  revocation checked. A convenience field that read as verification while
  verifying nothing would be worse than an absent one, because an absent field
  prompts the question and a populated one settles it wrongly.

  A hex SHA-256 thumbprint rather than issuer+serial or a subject key identifier:
  one fixed-length value naming exactly one certificate, comparable without
  parsing, and the same thing the local backend already reports — a test asserts
  the two agree, since a field that means different things per backend is not a
  key anyone can match on. A seal the parser cannot read still stores, with the
  reference left `null`.

- **`sealedPayloadHash` and `coverage` on the seal route.** The seal envelope
  records no preimage, so a node could not previously tell a current seal from
  one superseded by a later re-publish — it could only hand both digests to an
  external validator. But the outbox row that bought the seal does carry the
  preimage and is never deleted, so the answer was already held and only ever a
  query away. `coverage` reports `current`, `superseded`, or `unknown`.

  This is the node's own record of what it *asked* to seal, not proof of what the
  CAdES covers; only an independent validator establishes the latter, and the two
  agreeing is the cross-check. `unknown` is deliberately distinct from
  `superseded`: a seal restored from a backup is very likely current, and
  branding it stale on the strength of a missing row would be the same error in
  the opposite direction.

- **A clock-skew hint on authentication failures.** `X-Timestamp` is inside the
  signed message and eID Easy allows five minutes of drift, so a wrong node clock
  produces a 401 byte-for-byte identical to a bad key. The adapter now compares
  its timestamp against the provider's `Date` header and, when the drift alone
  explains the rejection, says so — otherwise the operator rotates a perfectly
  good credential and the failure persists. `429` is likewise typed separately
  from a generic provider error, with `Retry-After` surfaced when present.

- **An Art. 8 recycled-content determination, with a receipt — the first
  calculation this engine performs on a passport.** `CalcBatteryStrategy` starts
  from the passthrough's answer, so the declared metrics are lifted exactly as
  they are on any other node, then attaches an EU 2023/1542 Art. 8
  minimum-recycled-share determination: `rulesetVersion`, `assessedAt` and a
  `CalculationReceipt` under `receipt`. Those three fields existed on
  `ComplianceResult` and nothing had ever populated them, which is why
  `calcReceipts` in the evidence dossier was documented as always empty.

  **It runs host-side rather than in the battery plugin.** The plugin already
  checks Art. 8 and keeps doing so. What it cannot do is mint a receipt:
  `dpp-calc` is not reachable from `wasm32-wasip1` without pulling `chrono`,
  `uuid`, `sha2` and `serde_jcs` into every plugin binary, and a receipt minted
  inside a sandbox is only as trustworthy as the sandbox. A threshold change
  would also mean recompiling and re-signing ten artefacts.

  **Which battery, and when, decides everything.** Scope is taken from the
  battery's Art. 8 category — and for industrial batteries its energy capacity,
  read from the rated figure or nominal V × Ah. Declared shares are filtered to
  the metals the chemistry actually contains, so an LFP cell is never reported
  short of the cobalt or nickel it cannot hold. A battery Art. 8 does not reach
  produces no finding at all: an obligation that does not apply is not one an
  operator has failed.

  Two states are reported as warnings rather than silently: a battery whose
  `placedOnMarketDate` is absent gets `market_date_missing` and **no
  determination**, because without the date there is no phase to select and
  picking today's would produce an answer that changes on 18 Aug 2031 for a
  battery that has not; and a battery in scope but placed on the market before
  its phase begins gets `not_yet_binding` naming the ruleset and the date it
  starts. Neither is a shortfall.

  **Registered on the node, and only reached where no battery plugin is
  loaded.** `boot()` hands `WasmPluginHost` a `PassthroughRegistry` with this
  strategy substituted for the passthrough battery entry. The host dispatches to
  a plugin whenever one is loaded for the sector and to this registry only when
  none is — so on a node carrying `sector-battery.wasm`, which is every node
  `compliance_trust` rates above `Ghost`, the plugin's findings are still what a
  battery passport gets. The two are not interchangeable and neither contains
  the other: the plugin checks the Commission's per-category data-point table
  and Annex VII's parameter sets, which this strategy does not, and this strategy
  mints a receipt, which the plugin cannot. Changing that precedence would trade
  one set of checks for the other, so it has not been changed.

- **`placedOnMarketDate` on passport create.** Optional on
  `POST /vault/api/v1/dpp`, and omitting it is not neutral — a determination that
  depends on a phase date has no answer without it, and the node will not
  substitute today's date to manufacture one.

### Changed

- **Shared test scaffolding has one home, and a gate that keeps it that way.**
  The throwaway-Postgres harness and the in-memory `PassportRepository` double
  now live behind `dpp-dal`'s dev-only `test-harness` feature, as
  `dpp_dal::test_harness` and `dpp_dal::in_memory_repo`.

  Rust cannot share `#[cfg(test)]` code across crate boundaries, so copying is
  the path of least resistance and nothing signalled when it happened. `start_pg`
  had reached **eight copies that had drifted into six distinct
  implementations**, each carrying its own hardcoded readiness sleep; the
  repository double had reached three, with the `impl` blocks byte-identical and
  the structs already diverging. `just harness-check` now fails the build when
  either is defined outside its home, and was verified to fail before being
  wired in. No new crate: every consumer already depends on `dpp-dal`, which is
  `publish = false`, so none of this ships.

  Checked and deliberately left alone: the wire-shaped `serde_json::Value`
  passport builders (a different thing from the typed ones) and the per-suite
  auth doubles (different implementations, small, purpose-built). Merging those
  would couple unrelated tests to one double's behaviour.

- **Test keystores use `tempfile::tempdir()`.** Nine sites opened an Ed25519
  keystore at a hand-built path under `std::env::temp_dir()`, which gives no
  restrictive permissions and no cleanup — every run left the file behind.
  Severity was low and stays stated plainly: the passphrases are literals, the
  keys are throwaway, and nothing production-adjacent reads those paths.


- **The API description is authored multi-file and shipped as one file.**
  `api/openapi.yaml` is now a thin root — `info`, `servers`, security schemes,
  tags and a `$ref` per path — over `api/paths/` and `api/components/`.
  `api/openapi.bundled.yaml` is the generated single file every consumer reads,
  committed so the documentation site can verify its vendored copy against a
  specific commit. `just openapi-bundle` regenerates it and CI fails if the
  committed bundle has drifted from the tree.

  Splitting discards YAML comments, so the four that carried design rationale
  were moved somewhere durable first: the fused-versus-standalone identity
  routing, the internal mTLS surface, and why `/credential/` sits outside both
  `/public` and `/api/v1` are now tag descriptions; the OpenAPI 3.1 nullable
  rule is in a new `api/README.md`.

- **The API description's version tracks the crate version.** It read `0.1.0`
  against an 0.11.0 engine. `just spec-version-check` now runs inside
  `just check` and in CI, so the two move together on a release instead of
  drifting apart between them.


- **`POST /vault/api/v1/dpp` refuses a `schemaVersion` that is not the sector's
  current one**, with `422`. Omitting it is unchanged, and remains the normal
  case.

  Previously the field was accepted and silently discarded: the handler resolved
  it, and `PassportService::create` then overwrote it from the catalog on
  persist. So no caller-supplied version ever reached the database — but nothing
  said so, and a client sending `"1.0.0"` had no way to learn it got `2.6.0`.

  That overwrite is also, as of this release, the only thing standing between a
  caller and the disclosure table its passport is served under, which the same
  release makes version-dependent (above). An older table classifies fewer
  fields and `SectorAccessPolicy` defaults the rest to public — battery v1.0.0
  annotates 11 against v2.6.0's 68, so a passport filtered at v1.0.0 would serve
  `stateOfHealth` and thirteen others publicly. That hazard is pinned by
  `an_older_schema_version_widens_the_public_view`. Refusing the mismatch at the
  edge means the guarantee no longer rests on a single line in the service.

- **Two battery fields became public** at core's battery schema v2.6.0, on its
  cited reading of Annex XIII: `criticalRawMaterials` (point 1(b), listed
  alongside chemistry and hazardous substances as publicly accessible material
  composition) and `dueDiligenceUrl` (point 1(d)). Both are widenings of what the
  public and AAS doors emit. The cross-door masking tests name their fields
  explicitly rather than re-reading the catalog, so each had to be re-checked
  against the schema's stated basis rather than silently dropped.

- **The electronics page renders a device-type label, not the wire value.**
  `productCategory` became a closed `DeviceType` with kebab-case values, so
  rendering it raw would have put `other-mobile-phone` in front of a consumer.
  Unrecognised values pass through untouched — a token this mapping does not know
  is one it cannot honestly relabel.

- **`productCategory` is gone from the documented passport response.** Core
  removed `Passport.product_category` in 0.17.0, so the API spec described a
  field the response no longer carries. No wire change: the field was
  `skip_serializing_if = "Option::is_none"` and every write path set it to
  `None`, so the key was never emitted — only the spec claimed otherwise. The
  sector-level `productCategory` inside `sectorData` (steel, electronics) is a
  different field and is untouched.

- **Pinned to `dpp-core` 0.18.0**, superseding the 0.17.0 pin recorded above.
  Four of its changes are visible here, and **one of its new refusals is still
  not reached by this engine** — the same shape of gap the 0.17.0 entry names,
  and for the same reason.

  **`Passport` carries `placedOnMarketDate`.** Previously the date lived only on
  `BatteryData`, which left the governing law underivable for every other
  sector. It is envelope lifecycle data and it selects a rule, so it now sits
  beside `publishedAt`. Additive on the wire; `POST /vault/api/v1/dpp` accepts
  it as an optional field.

  **`ComplianceRegistry::compute` and `ComplianceStrategy::compute` take the
  governing-law date.** Threaded from `passport.placed_on_market_date` at both
  call sites — create and the publish-time violation check. Never
  `Utc::now()`:
  a determination made against today is wrong for every product not placed on
  the market today, and would change its own answer as phase dates pass. The
  Wasm plugin path deliberately does not take it, because a guest receives the
  sector payload as JSON and reads `placedOnMarketDate` from it directly, which
  is the only channel the ABI has.

  **`SealVerification` moved to the ETSI validation-indication model.** The
  `valid: bool` it carried became `indication` (passed / failed /
  indeterminate) and `checks` — what the verdict was actually founded on. The
  local sealer reports `SignatureOnly`, which is exactly what its verification
  does: the signature against the certificate carried inside the seal, no
  certificate path, no revocation, no timestamp, no Trusted List. A placeholder
  envelope now returns *indeterminate* rather than a pass or a failure, because
  no validation was attempted on it.

  **`dpp-registry`'s modules moved to the crate root**, so the imports drop a
  `registry::` segment.

  **A sector with no plugin loaded now lifts its declared metrics.** The
  previous entry promised the strategy seam would stay inert "until this engine
  repins", because `PassthroughRegistry` in 0.17.0 registered no strategies. It
  registers two in 0.18.0, so a node with no battery plugin routes battery
  through `PassthroughBatteryStrategy` and `co2eScore` now carries the declared
  figure where it was previously absent. No determination is made — the status
  is still `PassthroughNoValidation`, and the field is documented as "calculated
  **or** manufacturer-supplied" — but a reader watching that field will see it
  populate. A plugin-host integration test asserted the old absence and now
  asserts the value is carried through unchanged; it was pinning the inline
  passthrough that #131 removed, not the contract.

  **The unreached refusal:** 0.18.0 makes `Passport::validate()` refuse a
  passport whose two market dates — the new envelope field and
  `BatteryData.placedOnMarketDate` — disagree. `Passport::validate()` is still
  called nowhere in this repo, so that refusal cannot fire here. It joins the
  unsold-goods `commodity_code` check named in the 0.17.0 entry above: same
  method, same reason, and one more rule core enforces that this engine does
  not run.


- **Seal configuration is provider-neutral**: `SEAL_PROVIDER=eideasy|local|none`
  plus `SEAL_EIDEASY_*` / `SEAL_LOCAL_*`, replacing the bare `EIDEASY_*` names.
  Env var names are a published interface, so a second QTSP should be a new value
  rather than a config migration for every self-hoster. An unrecognised provider
  fails the boot, as does setting one backend's credentials without selecting it
  — both would otherwise downgrade a node configured for qualified sealing into
  one with none.

  Backends sit behind a `SealBackend` trait, each owning its own module,
  variables, validation, wire types and failure classification. Nothing outside a
  backend's module names it: the adapter holds one `dyn SealBackend` and the
  selector maps one environment value to one module, so adding a provider is
  additive and removing one leaves nothing behind. `SealProvider` is deliberately
  not `#[non_exhaustive]` — adding a backend should break every wiring site
  rather than fall into a `_` arm, which is how a node silently seals with
  something other than what it was asked for.

- **`seal` joins the retention guard's mutable keys** (`0028_seal_outbox.sql`)
  and `MUTABLE_FIELDS`. Without it the drain's write to an already-published,
  already-retention-locked row is refused outright and no passport is ever
  sealed. This does not weaken immutability, for the reason the signature fields
  do not: what the guard protects is passport *content*, and a seal is a
  statement about content frozen at a publish.

- The `MUTABLE_FIELDS` parity test now **parses `ops/pg/*.sql`** instead of
  comparing against a hardcoded copy. It claimed to machine-check that the Rust
  constant and the database trigger cannot diverge, but compared two Rust
  constants — it passed whenever those two agreed, whether or not the SQL that
  actually governs the trigger had been touched.

### Fixed

- **The GS1 Digital Link route answers with a problem document.** It returned an
  ad-hoc `{"error":"NOT_FOUND","message":…}` object while `/dpp/{id}` on the
  same resolver returned RFC 9457, so the two public doors described the same
  failure in two vocabularies and a client had to know which one it had knocked
  on to read the reply. Both now use the shared shape.

  Its message also stopped claiming more than it knows. "No published DPP for
  this GTIN" read as *this GTIN is unknown*, when the lookup behind it filters
  to published passports and so cannot tell an unknown GTIN from a withdrawn
  one. It now says no published passport **resolves** for the GTIN, which is the
  true and weaker statement.

  **This does not restore the withdrawal signal.** A suspended passport is still
  served as `404` on the route a consumer reaches by scanning a product, where
  `410 Gone` is what marks a recall. That needs the lookup to stop folding the
  publication decision into a `None`, and the lookup is a `dpp-core` port —
  tracked upstream, not fixable here.

- **`odal schema check` reports something true.** Both of its lines were
  incapable of being correct on any node, on any network. The local half read a
  `schema_version` field from `/health` that the node stopped emitting, so it
  always printed `unknown`. The upstream half called a release feed whose
  hostname does not resolve, so it always printed `Cannot check — no internet
  connection` — blaming the caller's network for a host that was never stood up.

  ```
  Cannot check — no internet connection
  Local schema version: unknown
  ```

  It now reports what the node actually serves: its build version and the
  `dpp-core` version it applies, which is the value that decides which
  regulatory schemas and rules are in force. The active ruleset comes from the
  authenticated node state and is omitted rather than guessed when the caller
  has no credential — the same trade `odal status` makes with the trust posture.

  ```
  node     : 0.11.0
  core     : 0.18.0
  ruleset  : baseline
  ```

  Each line says why it is missing rather than printing `unknown`, which the old
  version used for both "the node did not report it" and "we never asked". A
  node that cannot be reached now says so on every line instead of blaming a
  missing API key for the one it would have needed.

  The upstream comparison is removed rather than left calling a host that is not
  there. It can come back when there is a service to ask.

- **`odal up` refuses to take over a deployment started somewhere else.** The
  compose file fixes the project name, and Compose resolves a project by that
  name wherever it is invoked from — so `odal up` in a second install root never
  started a second deployment. It recreated the first one's containers with the
  second root's `.env`, against the first one's volumes, one of which holds the
  Ed25519 signing key the compose file is explicit about never losing.

  Nothing clashed and no port was taken, so the command reported success while
  quietly repointing a running node at another directory's configuration. It now
  compares the running project's `com.docker.compose.project.working_dir` label
  against this install root and refuses, naming the directory that owns the
  deployment and the two ways forward.

  The project name is deliberately left alone: renaming it would orphan every
  existing deployment's volumes, which is the failure this is meant to prevent.
  The check is a guard, not a dependency — an unreachable Docker, an empty
  project, or a missing label all let `up` proceed.

- **An inline comment in `.env` no longer defeats the production secret guard.**
  `parse_env` skipped whole-line `#` comments but not trailing ones, so
  `ADMIN_USERNAME=admin  # the operator login` parsed as the whole string
  including the comment. That is not `admin`, so `preflight_prod_env` had
  nothing to match and started a prod stack on the exact credential it exists to
  refuse — a comment written to be helpful silently disabled the check.

  Values are now read the way Docker Compose reads them, since both parsers read
  the same file and disagreeing would be worse than either rule alone. Confirmed
  by running Compose against a file containing each case: a `#` preceded by
  whitespace starts a comment, a `#` tight against the value or inside quotes is
  part of it. That last rule is what keeps a password containing `#` intact —
  truncating at the first `#` would swap one silent failure for another.

- **A packaged install can start.** `odal init` scaffolded `docker/docker-compose.yml`
  and nothing else, and `odal up` then forced that install down a path requiring
  the engine source tree, so the documented quickstart could only ever work from
  inside a checkout of this repository. Two independent failures, both fixed:

  **`odal up` decided whether to build from the profile kind.** `kind` answers
  "is this a production deployment"; it was being read as "does this operator
  have the engine source". Those coincide only for someone developing the
  engine — every self-hosted node is reached over localhost and therefore infers
  `dev` — so every packaged install was built from a source tree it did not
  have, failing with `GetFileAttributesEx …/dpp-engine: The system cannot find
  the file specified`. It now builds only when the compose file's `build:`
  context actually resolves, and uses the published image otherwise. The pull
  path always worked; the flag was overriding it.

  **The compose file bind-mounts two files `odal init` never wrote.** The
  database role-provisioning hook and its SQL live in `ops/bootstrap/`. Docker
  does not fail on a missing bind-mount source — it creates an empty
  **directory** — and the Postgres entrypoint skips a directory without
  comment. So the stack started, `odal up` reported success, and the node then
  retried `password authentication failed for user "odal_app"` for as long as it
  ran, because migration `0001` deliberately creates that role *without* a
  password and only `bootstrap.sql` sets one. Both scaffolders now write the
  whole install through one function, so neither can produce a partial one.

  **`odal up` also refuses up front** when a mount source is missing, naming the
  files and pointing at `odal init`. A silently fabricated directory is why this
  failed late and somewhere unrelated to its cause, so the check is worth having
  even once the scaffolder is fixed — an install created by an earlier version
  still has no `ops/`.

  Existing files are never overwritten, so re-running `init` on a configured
  install leaves an edited compose file alone.
- **A withdrawn passport no longer reports itself as never having existed.** The
  resolver's by-id and AAS routes took their HTTP status from the fetch result —
  404 for an unknown id, 410 for a suspended passport, 502/503 upstream — and
  then attached a body hardcoded to a 404 "Not Found" problem regardless. A
  suspended passport arrived as `410 Gone` carrying `"status": 404` and
  `"title": "Not Found"`, inverting the one distinction 410 exists to draw, for
  any client reading the structured half rather than the status line.

  The body is now built from the status it ships with, and says what actually
  happened: a withdrawn passport reads *"This passport has been withdrawn and is
  no longer served."* Error responses also carry `application/problem+json`
  rather than `application/json`, matching what the AAS route already did.

  The existing regression test asserted only the status line, which is why this
  stood. It now asserts the body agrees, with a companion test pinning that a
  genuinely absent passport still reads 404 in both halves.

  **The GS1 Digital Link route is not fixed by this** and still answers 404 for
  a suspended passport — the route a consumer reaches by scanning the product.
  The vault's by-GTIN lookup filters to `status = 'active'` inside
  `PassportRepository::find_published_by_gtin`, so the handler never learns the
  passport exists at all. That trait is defined in `dpp-core`, so making the
  lookup status-aware is a core change and a repin, not an engine one.
- **The unstated-resolver warning no longer fires on a resolver that was
  stated.** `odal profile create prod --resolver-url http://localhost:8103
  --kind prod` warned that the resolver "is still" the default and told the
  operator to set it with the flag they had just passed. The check inferred
  "nobody set this" from "the value is localhost", which breaks whenever
  localhost is the deliberate answer — as it is for a full containerised stack
  run on one machine.

  `create` and `init` now warn only when no `--resolver-url` was supplied on the
  invocation: a flag that was passed is a stated answer whatever its value. The
  value test also compares against the default rather than testing for
  localhost, so a chosen localhost resolver on a non-default port is not
  mistaken for an untouched one.

  `odal profile show` has no invocation flag to consult and cannot know whether
  a stored value was chosen or left alone, so it no longer claims one. It states
  what is true — that the profile is prod and resolves locally — and leaves the
  judgement to the operator.
- **`RESOLVER_BASE_URL` is documented in `.env.example`.** It decides the URL
  printed onto the product, and was the one variable with that consequence
  absent from the file operators are told to copy. Its default is the project's
  own demo resolver, which is not wired up: an operator who never set it minted
  QR codes that resolve to nothing, and the mistake only surfaces when someone
  scans a printed label — after the ESPR retention window has made reissuing
  expensive. Every operator serves their own resolver, so this is a value each
  deployment must state.

- **`.env.example`'s mangled characters are repaired.** Seventeen comment
  characters were double-encoded — an em dash and a middle dot read as
  Windows-1252 and re-encoded as UTF-8, rendering as `â€"` and `Â·`. Comments
  only, no functional effect, but the file is the one operators copy.

- **Every demo dataset and sector template imports again.** All of them were
  rejected outright: the GTINs were 13 digits where 14 are required, *and* their
  check digits were wrong, so padding alone did not rescue them. They are now
  valid GTIN-14 values, kept distinct — widening on the first twelve digits
  would have collapsed 176 products into 29, since many differ only in the
  thirteenth.

  The battery datasets needed a second repair: `batteryType` became required and
  the fixtures never gained the column, though `templates/battery-v1.csv`
  already had it. Values are chosen to match each product (`ev` for traction
  modules, `lmt` for the e-bike pack, `portable` for home storage).

  `05-textile-invalid-gtin.csv` keeps its purpose: it is a catalogue of distinct
  defects — too short, too long, non-numeric, bad check digit, spaces, hyphens —
  so each row keeps the defect it demonstrates rather than being made valid, and
  its one contrast row is now genuinely valid.

  `11-mixed-sectors.csv` still rejects its battery rows, and that is not a data
  defect: `detect_sector` reads the sector from the first data row and the import
  endpoint is per-sector, so a file mixing sectors is validated entirely against
  the first one. Its GTINs are corrected; the mixing behaviour is a property of
  the design.
- **An import no longer reports about eighteen quintillion successes.** A row
  can fail several checks, so the error list is longer than the number of
  rejected rows. `successCount` was `total_rows - all_errors.len()`, which
  underflows as soon as any row fails twice — and `usize` wraps rather than
  panics in release builds, so the API returned a number near `usize::MAX` and
  the CLI printed it verbatim:

  ```
  Import complete: 18446744073709551613 created, 8 failed
  ```

  Both counts are now per row, which is what their names and the line that
  renders them always implied: `successCount` is the rows that were not
  rejected, and `errorCount` the rows that were, counted once each however many
  checks a row failed. Success is deliberately not "wrote a record" — a row
  already up to date, or one that conflicted, writes nothing and is still not a
  failure. The
  `errors` array is unchanged and still carries one entry per failed field, so
  `errorCount` and `errors.length` are deliberately different numbers — now
  documented as such in the API description.

  Every existing fixture failed at most one check per row, so the two counts
  coincided and the defect stayed invisible. The regression test uses a row that
  fails two.

- **A profile pointed at a remote node no longer keeps localhost service URLs.**
  `odal profile create prod --vault-url https://node.example.com/vault` wrote a
  profile whose `identity_url` and `resolver_url` were still `localhost`, and
  neither command took a flag to set them — hand-editing `config.toml` was the
  only remedy, which nothing in either command's help text suggested existed.

  Both commands now accept `--node-url`, which settles the vault and identity
  URLs together: the single-binary node serves both sub-routers on one origin,
  so a normal install states one URL rather than three. `--vault-url` still
  works and is rejected alongside `--node-url`, since the two describe the same
  thing at different depths and a silent precedence rule would be undiscoverable.

  **The resolver is not derived from the node's origin, and is not going to be.**
  It is a separately deployed process on its own host, so guessing it would only
  replace one wrong answer with another. It takes `--resolver-url`, and a profile
  that infers `kind = prod` while keeping the localhost resolver now says so, at
  `create`, at `init`, and in `profile show` — the last of those so a profile
  written by an earlier version, which never saw the warning, still explains
  itself when an operator goes looking. The guided console prompts for it
  instead, since the operator is right there.

  **The on-disk file was also disagreeing with the CLI.** `load` normalises
  service URLs on the way in but the write path did not, so `config.toml` showed
  a localhost identity URL while every command that reported one showed the
  correct remote host. Profiles are now normalised on the way out too, so the
  file says what the CLI will do.

- **An unconfigured CLI now says so, instead of blaming the credential.** On a
  machine with no `config.toml`, every command that talks to the node reached
  localhost anyway and reported `Unauthorized — Missing or invalid Authorization
  header.` — pointing at a credential, when the actual state was that nothing
  had been configured yet. `profile list` already reported it correctly, so the
  signal existed and simply was not used. Both now say the same sentence, from
  one string, and the commands that need a credential exit non-zero while
  `profile list` still exits `0`.

  An API key supplied through `ODAL_API_KEY` with no profile on disk is a
  legitimate deployment, so the absence of **both** a profile and a credential
  is what identifies a fresh install.

  `odal status` and `odal schema check` are deliberately exempt: they read
  public endpoints and authenticate nothing, so on an unconfigured machine
  probing the localhost defaults is a truthful answer rather than a misleading
  one. Every other command that reaches the node goes through the check.

- **`odal stats` no longer prints a raw RFC 7807 body.** Against the same node,
  the same HTTP 401 rendered as a sentence from `odal key list` and as a JSON
  dump — `requestId`, `status` and `type` included — from `odal stats`, which
  was the one call site of fifty-nine that formatted the response itself
  instead of going through the shared renderer. It now goes through it too.

- **The OpenAPI lint runs.** The recipe existed and nothing invoked it, and the
  same OpenAPI 3.0 `nullable` defect reached `main` twice as a result. It is now
  a CI job, with Redocly pinned to one version in both the recipe and the
  workflow so the two cannot disagree about what the spec is allowed to contain.

- **The spec declares W3C VC Data Model 2.0**, matching the `credentials/v2`
  context the code actually emits.


- **`WasmPluginHost` now serves an unplugged sector from a real registry.** It
  returned a hard-coded `ComplianceResult::passthrough()` inline, so
  `PassthroughRegistry` — and therefore the per-sector `ComplianceStrategy` seam
  it dispatches through — **never ran in the node**, whatever `dpp-domain`
  documented about it being the extension point a compliance tier wires into.
  The host now holds an `Arc<dyn ComplianceRegistry>` fallback, defaulted to
  `PassthroughRegistry`, and `with_fallback` replaces it.

  Both halves are asserted by a test that fails on the previous behaviour: the
  fallback is consulted when no plugin is loaded, and its result is returned
  verbatim rather than replaced by a bare passthrough.

  **No behaviour changes until this engine repins.** `PassthroughRegistry` in
  the pinned `dpp-core` 0.17.0 is a unit struct registering no strategies, so
  every sector still takes the same bare passthrough it did before. The strategy
  dispatch it delegates to arrives with the next core version; this removes the
  bypass that would have kept it unreachable when it does.

- **`just build-plugins` no longer copies a months-old binary and reports
  success.** It read the built artifact from `sector-<name>/target`, which the
  sector plugins have not been built into since they moved to a shared cargo
  workspace — cargo writes to `plugins/target`. Stale per-member target
  directories from the older layout are still on disk, `ls | head -n1` found one,
  and `cp` succeeded. The battery plugin shipped here ran two months behind its
  source as a result.

  The recipe now names the artifact rather than globbing, errors when it is
  absent, and refuses to copy one older than its own source.

- **`just check-plugins`**, wired into `just check`: fails when an installed
  `plugins/*.wasm` is older than the source it was built from. Nothing noticed a
  stale plugin binary before, because nothing looked. Skips cleanly when the
  sibling `dpp-core` checkout is absent, so CI — which has neither that checkout
  nor these unsigned dev artifacts — is unaffected.


- **An exhausted seal row was terminal forever.** `enqueue` used
  `ON CONFLICT DO NOTHING`, so a passport whose seal burned its retry budget
  during a provider outage stayed published and unsealed with no way back short
  of re-publishing — which changes the very signature the seal attests to. An
  `exhausted` row is now re-armed, because it has no artifact and nothing was
  delivered to pay for; a `sealed` row still never is, since that would buy the
  same attestation twice. Caught by review before the feature shipped.

### Removed


- The `csc` module. It modelled the Cloud Signature Consortium `credentials/sign`
  flow with OAuth2 and JAdES, which is not the API, the auth model, or the
  envelope format of the provider being onboarded.

## [0.11.0] - 2026-08-04

Pins `dpp-core` 0.15.0 and opens the AAS door. The two belong in one release:
the projection has existed in core for several releases with no consumer, and
0.15.0 is the first version of it that emits a valid document — so this is the
first pin on which serving it over HTTP is an honest thing to do.

### Added

- **The AAS projection is served over content negotiation.** `GET /dpp/{id}`
  with `Accept: application/aas+json` returns an IDTA Asset Administration
  Shell Environment. This is the first time the AAS projection has been
  reachable over HTTP at all — it has existed in the core library for several
  releases with no consumer.

  It is built from the **verified signed public payload**, never the live
  database row, for the same reason the JSON-LD door is: body and signature
  must agree by construction. An Environment assembled from current state would
  drift from the view the operator actually signed.

  Field selection is not made here. `dpp_aas::build_aas_environment` filters the
  passport through the disclosure seam before any mapper sees it, so the door
  cannot widen what a public caller receives. A test asserts, field by field,
  that none of battery's eight restricted or individual-tier fields appears in
  the public output — battery because it has the most non-public fields of any
  product group, and because `stateOfHealthPct` was once served publicly.

  A passport with no GTIN — unsold-goods reports and untyped sectors, neither of
  which identifies a trade item — has no AAS asset identity, and returns `406`
  rather than an Environment with an invented `globalAssetId`.

  The Environment is **unsigned**, and every `200` says where the signed thing
  is: `Link: <…/dpp/{id}>; rel="alternate"; type="application/ld+json"`. The
  public proof covers the canonical payload, not this serialisation of it, so
  attaching the signature here would hand a verifier a proof that fails against
  the bytes it arrived with. `alternate` rather than `canonical` because the two
  representations share one URL and are separated only by `Accept` — a
  `canonical` relation would point the resource at itself. Errors carry no
  `Link`.

  AAS reads are recorded as the `json` scan variant. Telling them apart from
  JSON-LD reads would need a migration, since the `variant` column is
  `CHECK`-constrained, and is only worth doing if the distinction is ever needed.

- **A cross-door gate: the AAS door may withhold no less than the JSON-LD
  door.** The two representations reach the same passport at the same URL
  through entirely separate code — one filters here in the resolver, the other
  delegates field selection to the core library — and each had its own masking
  test with nothing comparing them. That is the shape that drifts: both tests
  keep passing while the two definitions of "public" separate.

  The comparison is driven from the served passport rather than a hand-written
  list: any key the JSON-LD door dropped must also be absent from the AAS
  projection. Structural names the AAS invents are not in the source, so they
  cannot be used to smuggle a field past it.

  The battery fixture now carries all ten of the fields battery's catalog entry
  classifies non-public, up from three. Five of the eight assertions in the
  existing AAS masking test named fields the fixture never carried, and could
  not have failed.

- **`coreVersion` on `/api/v1/info` and `/health`**, reporting the `dpp-core`
  version the node was built against.

### Breaking

- **The evidence dossier manifest carries `core_version`.** A dossier recorded
  only the node version, so it attested a compliance determination without
  naming the code that computed it — the regulatory logic, schemas and
  disclosure policy behind a verdict live in the core library, and the two
  version lines move independently.

  *Migration:* the manifest uses `deny_unknown_fields`, so this is a format
  change rather than an optional addition. No dossier exists outside tests, so
  format `"1"` is simply defined to include it rather than carrying an optional
  field permanently.

- **An unacceptable `Accept` on `/dpp/{id}` now returns `406`** instead of
  falling through to JSON-LD.

  *Migration:* deliberately narrow, and almost certainly affects nobody. An
  absent, empty, `*/*`, `application/*`, `application/json` or
  `application/ld+json` header all still reach the JSON-LD default — `*/*` is
  what curl and most HTTP clients send, and treating it as unacceptable would
  break every existing consumer. Only a header naming something the route
  genuinely cannot produce (`application/pdf`, say) now returns `406`, and the
  response names the three types that are available.

### Fixed

- **`Accept` weights are honoured.** `q=0` means "not acceptable" (RFC 9110
  §12.5.1), and naming a type then weighting it to zero is the standard way to
  say *anything but this*. `Accept: application/aas+json;q=0, application/ld+json`
  was served AAS — the one representation it asked not to receive. This route
  now agrees with `dpp-digital-link`'s own `Accept` parser, which has always
  honoured `q`.

- **`text/*` resolves to HTML instead of `406`.** Its sibling `application/*`
  was already honoured; refusing the text subtype wildcard was an oversight, not
  a policy. Narrow by design: `text/*` selects HTML only when nothing
  JSON-shaped is also acceptable, so `Accept: text/*, application/json` returns
  JSON-LD exactly as before.

- **The local-core development override was missing two crates.** `dpp-vc` and
  `dpp-aas` were split out of their former homes in `dpp-core` 0.13.0 but never
  added to `.cargo/config.toml.example`, so `just core-local` silently produced
  a build with those two resolved from the registry and everything else from the
  working tree.

- **`wasmtime` 46.0.1 → 46.0.2**, clearing RUSTSEC-2026-0222 and
  RUSTSEC-2026-0223 — low-severity advisories against the Wasm sandbox's
  internal state handling: type indices mixing between engines, and preemption
  during bulk operations.

  Shipped ahead of this release on its own, because it had to be. The advisories
  were published on 2026-07-31, the same day `main` last ran CI, so nothing
  re-ran to surface them: `main` was failing its own security audit and every
  new branch inherited the failure. A security fix gated behind an unrelated
  dependency repin is a security fix that waits for a release cycle.

### Changed

- **Pinned to `dpp-core` 0.15.0.** Two things come with it.

  Port traits dispatch on the sector's catalog key rather than the `Sector`
  enum, so `PluginHost` and `ComplianceRegistry` implementations take `&str` and
  call sites pass `Sector::catalog_key()`. No wire or database change.

  More importantly for the door above: **0.15.0 is the first release whose AAS
  projection is actually valid.** Every earlier one emitted a document no AAS
  parser would accept — `assetKind` missing, submodel references as bare
  `{"id": …}` objects, `modelType: "Reference"` on an element class that does
  not exist, empty arrays where the metamodel requires `minItems: 1`, and a
  `kind` member on the shell that no JSON Schema catches because IDTA sets
  `additionalProperties` nowhere. Serving AAS over HTTP on any earlier pin would
  have published invalid documents to integrators.

  Core now validates every Environment against metamodel 3.0, 3.1 **and** 3.2
  and must satisfy all three, so this door's output is not tied to one
  revision's reading of a rule.

- **Line endings are normalised to LF** via a first `.gitattributes`, and PR
  titles are gated on conventional commits in CI. The title gate exists because
  a squashed PR *is* a commit on `main`, and several landed as prose or as a
  branch name before anything checked.

## [0.10.0] - 2026-07-31

Pins `dpp-core` 0.13.0. Cut as a checkpoint ahead of the `dpp-core` 0.14.0
repin, so the audience-scoped access work and three core repins land on a tag
rather than accumulating unreleased.

### Breaking

- **Pinned to `dpp-core` 0.13.0.** This entry read *"Pinned to `dpp-core`
  0.11.0"* and was two repins stale — corrected on release. The 0.11.0 items
  below are unchanged and still apply; what 0.12.0 and 0.13.0 added on top is
  recorded in the three entries that follow.

- **`Passport` gains `disclosure_signatures`** (`dpp-core` 0.12.0), a
  per-audience signature map. Stored passports carry it; the audience-scoped
  read routes below are what serve from it.

- **Core crate layout moved under the boundary refactor** (`dpp-core` 0.13.0).
  The AAS projection and the verifiable-credential layer were carved into
  `dpp-aas` and `dpp-vc`, so imports move: `dpp_crypto::TrustedIssuerRegistry`
  is now `dpp_vc::TrustedIssuerRegistry`. **This repo does not depend on
  `dpp-aas` at all** — the AAS projection has no engine consumer and is not
  reachable over HTTP.
  *Migration:* re-point `TrustedIssuerRegistry` imports; no wire or database
  change.

- **The resolver serves `dpp-core`'s inlined JSON-LD context** (`dpp-core`
  0.13.0) instead of referencing remote context URLs. Both previous URLs
  returned 404, so any consumer that actually dereferenced the context failed;
  nothing was deployed, so nothing received them. The vocabulary is now inlined
  rather than hosted, because serving a context document is a commitment to keep
  a URL resolving for as long as any passport references it — years, under ESPR
  retention.

- **Retention is read from the sector catalog, with a floor applied rather than
  a refusal** (`dpp-core` 0.13.0). A sector whose catalog retention falls below
  the statutory floor previously caused the vault to refuse; it now clamps to
  the floor.
- **Sector country fields collapsed onto `countryOfOrigin`.** Aluminium,
  construction, detergent, furniture, steel, textile and toy previously used
  `countryOfManufacture` / `countryOfProduction` / `countryOfManufacturing`;
  `MaterialEntry`'s `originCountry` becomes `countryOfOrigin` too. The
  passport-level `manufacturerCountry` is a **different** field and is
  unchanged. *Migration:* CSV import templates are updated in place — the
  column is now `countryOfOrigin` (and `material_N_countryOfOrigin`); a file
  built from an older template will fail validation with a missing-required-
  field error naming the new column.
- **Passports stored under 0.10.0 or earlier are not readable.** There is no
  `serde` alias for the old field names, so an existing `doc` row either fails
  to deserialise (the six sectors where the field is required) or silently
  loses the value (textile's top-level field and `MaterialEntry`, both
  optional). No migration ships: there are no deployed nodes and no operator
  data, so a migration would be code that never runs. *Migration:* drop and
  re-seed any development or staging database.
- **The public view changed, so signatures over it changed.** `stateOfHealthPct`
  and `lintResult` are now correctly excluded (both were disclosed; the state-of-
  health leak is present in published 0.10.0 and earlier). Because
  `publicJwsSignature` signs the public view, **a passport published before this
  release will not verify against a view recomputed after it** — the bytes
  differ. Continuity snapshots render through the same path and diverge the same
  way, and the BOM graph pins components to a parent by `publicJwsHash`, which
  also changes. All of these are correctness fixes; they are listed as breaking
  because they invalidate artefacts produced earlier.
- **The QR data-carrier URL changed for every passport.** `short_serial` was cut
  from the leading bytes of a UUIDv7 — a millisecond timestamp — so serials
  sorted in creation order and decoded to the creation instant. It now derives
  from the random tail. The resolver is GTIN-keyed, so resolution is unaffected,
  but a previously printed label no longer matches a freshly generated one.
- **The local-admin credential is now sent as `Authorization: Basic`, not
  `Bearer`.** `auth_middleware` routes on the scheme: `Bearer` reaches only the
  API-key providers, `Basic` only the local-admin provider. Previously both
  arrived on the same chain, so a `Bearer base64(user:pass)` token
  authenticated as admin — the scheme was decorative, and `AUTH.md` documented
  a `Basic` header the middleware never accepted. *Migration:* send
  `Authorization: Basic base64(user:pass)`. `odal bootstrap` and the console
  first-run flow already do; any script minting the first API key by hand must
  change, and will get a 401 until it does.
- **The node refuses to boot when `DATABASE_URL` connects as a superuser
  role.** A superuser owns the audit table, so the append-only trigger cannot
  bind it and the tamper-evidence guarantee silently stops holding. *Migration:*
  connect as `odal_app` (or any non-superuser); `DATABASE_MIGRATE_URL` is
  unaffected and still needs a privileged role.

### Fixed

- **The electronics public page never showed a repairability score.** The
  section read `repairabilityScore` as a scalar, but `ElectronicsData` carries a
  `RepairabilityScore` struct (`{ overall, criteria }`) — it has done since
  before 0.10.0 — so the lookup always missed and rendered a dash. The section's
  own test asserted against a hand-written bare float, which is why nothing
  caught it. Furniture's field really is a scalar and was always correct.

### Security

- Every dependency path carrying a known advisory is gone rather than
  suppressed: the AWS SDK's legacy `rustls` alias feature (rustls 0.21 /
  rustls-webpki 0.101.7, three advisories, present in the published image) and
  the pre-0.41 `quick-xml` reached through `calamine` on the untrusted-XLSX
  import path. `cargo audit` against an unsuppressed lockfile goes from 8
  vulnerabilities and 5 warnings to 1 — an orphaned `rsa` entry that is not in
  any resolved build graph. `image` is now PNG-only, dropping an OpenEXR
  decoder stack the QR encoder never used.
- Suppressions are now a dated, code-anchored register
  (`.cargo/audit.toml` + `scripts/check-audit-register.sh`, in CI): each entry
  states its reachability as a checked category, the code fact that makes it
  true, an owner, and an expiry after which CI fails. Categories are verified
  against both a default build and the feature set the published image builds
  with — a claim true only outside the shipped artefact is not a claim about
  what operators run.
- Third-party GitHub Actions are pinned to full commit SHAs, and `Cargo.lock`
  is tracked, so CI no longer resolves an unreviewed graph on every run.

## [0.9.0] - 2026-07-27

### Added

- Privacy-safe scan telemetry: aggregate resolution counts per passport, per day,
  per surface — no IP, user agent, session, or per-event row exists in the schema,
  so nothing about the scanner can leak. The resolver counts terminal-view
  resolutions (`/dpp/{id}` html + json) in memory and flushes them to the node's
  mTLS-gated `POST /vault/internal/scan-batch` (`CN=odal-resolver`); QR-image
  renders are tracked as a **separate** metric and never summed into scans; the
  `/01/{gtin}` redirect is not counted (its followed terminal view is). Operators
  read the counts back via `GET /vault/api/v1/dpp/{id}/stats` and
  `GET /vault/api/v1/stats`. Aggregates are pruned on a rolling 24-month horizon.
  Off unless `SCAN_INGEST_URL` is configured on the resolver.
- CLI surfacing of scan telemetry: `odal stats` (operator-wide rollup) and
  `odal passport stats <id>` (per passport), both with `--days` and `--json`.
- The identity service's mTLS client-cert middleware moved to `dpp-common::mtls`
  and is now parameterised by the allowed subject CN, so the vault's scan-ingest
  route and identity's internal endpoints share one audited implementation.

### Fixed

- **mTLS internal endpoints now fail closed when `MTLS_PROXY_SHARED_SECRET` is
  unset**, instead of the previous fail-open behaviour. Any deployment of
  `/internal/sign`, `/internal/verify`, `/internal/keys/rotate`, or
  `/internal/scan-batch` that has not yet configured the proxy-binding secret
  will start returning 401 until it does — set `MTLS_PROXY_SHARED_SECRET`, or
  `MTLS_ALLOW_INSECURE=true` for local dev/CI.
- The resolver's in-memory scan counter is now bounded (50,000 tracked keys per
  metric) instead of growing without limit if the ingest endpoint is down or
  under high-cardinality traffic; a batch rejected with a 4xx is dropped instead
  of being retried forever.
- The registry-sync, webhook, and continuity-snapshot outbox `mark_*` methods
  now fail closed on an unknown row id instead of silently no-op'ing.

## [0.8.0] - 2026-07-21

### Added

- Signed sector-plugin hot-install: an admin can install or update a sector
  plugin at runtime with no node restart. The node verifies the artifact's
  detached signature against its pinned publisher key, gates the declared ABI,
  instantiate-smokes it, persists it so a restart re-loads the same set, and
  atomically hot-swaps it into service — fail-closed and last-good, so a rejected
  artifact never overwrites the live file or the running plugin. Both a portable
  `.wasm` (compiled on the node) and a precompiled `.cwasm` (loaded only if it
  matches this node's engine) are accepted.
- New endpoint: `POST /api/v1/plugins` (admin-scoped, `multipart/form-data`:
  `wasm` + `sig`, optional `sector`). New CLI: `odal plugin install <file>`
  (uploads the file and its sibling `<file>.sig`).
- Static continuity tier: publishing, suspending, archiving, or declaring
  end-of-life on a passport now queues a reconcile that a background drain
  converges against object storage — a published passport's signed public
  JSON and a rendered, banner-marked HTML page stay reachable at a stable path
  even while the node itself is down. An hourly repair sweep requeues any
  passport whose static-tier state has drifted from the database, covering
  reconciles lost between commit and enqueue as well as retries that were
  exhausted.
- The passport page renderer moved into its own shared crate (`dpp-render`) so
  the live resolver read and the continuity snapshot render through one
  implementation, closing the "two renderers" drift risk.
- Full GS1 Digital Link AI-shape resolution: `/01/{gtin}[/10/{batch}][/21/{serial}]`
  now resolves on the GTIN for every AI combination this node's own printed
  carrier can produce, not just the bare GTIN.
- `odal key use` and `odal bootstrap --admin-pass` accept the secret on stdin,
  warning when it is instead passed as a literal CLI argument (shell history
  and process-list exposure).

### Changed

- The plugin host now enforces ABI compatibility at load: a plugin whose
  declared ABI the running host cannot honour is refused (fail-closed) instead
  of being loaded and left to fail at dispatch. This applies to boot-time
  discovery as well as runtime install.
- The public passport view is now served from the payload actually signed at
  publish time, not re-derived from the live row. A field that is public but
  still mutable after publish (e.g. `lintResult`, re-stamped by every relint)
  could previously drift from the frozen `publicJwsSignature` still attached
  to it, so a consumer verifying the served body against its own signature
  saw a mismatch that was not tampering.
- `dpp-types`' content hasher now re-exports `dpp-core`'s canonical
  implementation instead of a local copy, closing a duplicate-implementation
  gap. Output is byte-identical to the prior implementation (verified against
  a golden value on the persisted audit chain hash).

### Fixed

- The GTIN-based resolver route (`/01/{gtin}`) never verified a passport's JWS
  against the operator DID, unlike every other resolver route — it served
  whatever the vault returned unverified.
- `dpp-vault` posted to `/internal/verify`, a route `dpp-identity` never
  mounted; signature verification on transfer acceptance always silently
  failed on any deployment running the standalone identity service.
- `IdentityHttpClient::sign_passport` reparsed its own input payload as a W3C
  verifiable credential, which fails for every real caller — publish,
  evidence generation, and transfer all sign non-credential-shaped payloads —
  whenever the identity service runs as a separate microservice.
- `GET /api/v1/dpp/by-identity` existed as a handler but was never mounted in
  the vault's router; the CSV/XLSX importer's identity-based matching was
  calling a dead endpoint.
- `ALLOW_UNSIGNED_PLUGINS` (the documented variable, and what `dpp-node`'s own
  error message told operators to set) and `DPP_ALLOW_UNSIGNED_PLUGINS` (what
  the loader actually checked) were two different environment variables
  gating the same decision — following the documented instructions silently
  loaded zero plugins.
- The textile CSV importer was the one sector (of five) whose validator
  skipped GTIN checksum validation; the shipped example template itself
  carried two invalid-checksum GTINs as a result of that gap.
- A structurally malformed signature segment on `/internal/verify` returned
  `500` instead of failing closed with `{"valid": false}`.
- Recording a passport status-change intent overwrote the EU registry-sync
  queue state, so suspending or deactivating a passport before its
  registration drained silently and permanently dropped that registration.

## [0.6.0] - 2026-07-13

This release consumes **dpp-core 0.8.0**, which adds the passport reference
types, the bounded graph cycle/depth check, and the schema-lens registry the
lineage, graph, and view features below build on.

### Added

- Second-life lineage: a passport may cite a `parentPassportRef` (its
  predecessor). The reference is verified by hash-pinning the referenced
  passport's published JWS — passports do not publish an issuer DID, so this is
  integrity-pinning, not signature verification. The resolver exposes the
  `predecessor`/`successor` linkset.
- Bill-of-materials graph: a passport may carry `componentRefs`.
  `GET /api/v1/dpp/{dppId}/verify-tree` walks the component tree recursively and
  verifies each node with bounded depth and node caps, path-based cycle
  detection (diamonds are not cycles), and fail-closed handling. Evidence
  dossiers embed and attest the component-graph report so tampering with it is
  detectable; the resolver exposes the `hasComponent` linkset.
- Schema views: `?schema_view=<version>` on the public reads (by id and by
  GTIN) serves the passport upcast through the registered schema lenses,
  returning `{ passport, schemaView }`.
- Evidence dossiers are now persisted: migration `0021_evidence_dossier.sql`
  adds an append-only `odal.evidence_dossier` table, backed by
  `PgEvidenceDossierRepo`.
- New evidence endpoints: `POST /api/v1/dpp/{dppId}/evidence` generates and
  stores a dossier; `GET /api/v1/evidence/{id}` fetches one; `POST
  /api/v1/evidence/{id}/verify` verifies a stored dossier; `POST
  /api/v1/evidence/verify` verifies an uploaded dossier document.
- `odal verify <dossier-id | file>` now verifies against the node instead of
  reading a local file only — same exit-code convention (0 verified, 1
  tamper, 2 unreadable/unparseable/unreachable).
- Signed outbound webhooks: operators register receiver URLs and the node POSTs
  each passport event to them, HMAC-SHA256 signed. Migration `0022_webhooks.sql`
  adds `odal.webhook_subscription` + a durable `odal.webhook_delivery` outbox,
  backed by `PgWebhookRepo`; a background drain delivers with backoff and
  survives restarts.
- New endpoints: `GET`/`POST /api/v1/webhooks`, `DELETE /api/v1/webhooks/{id}`,
  `POST /api/v1/webhooks/{id}/test` (admin-scoped). New CLI: `odal webhook
  list | add | remove | test`. See `docs/guides/WEBHOOKS.md` for receiver
  signature verification.
- New event `dpp.passport.transferred`, emitted on transfer initiate/accept so
  webhooks (and NATS) fire on handovers — previously transfer only wrote an
  audit entry.
- `WEBHOOK_ALLOW_PRIVATE_TARGETS` (default off): opt-in to deliver to private/
  loopback receivers on a self-hosted node. Off by default, an SSRF guard
  requires https + a public host.
- Fuzz and property tests: cargo-fuzz targets (`parse_csv`,
  `verify_dossier_json`) and proptest suites for the CSV parser, audit types,
  the outbound-URL SSRF guard, and component-graph grading.

### Changed

- An update that fails schema validation now returns `422 Unprocessable Entity`
  instead of `500 Internal Server Error`.
- The evidence dossier wire format (`DossierV1`, `DossierManifest`,
  `SignedLayer`) and the audit-trail wire type (`AuditEntry`) are now defined
  in this repo's `dpp-types` crate. The verification engine (signature,
  hash-chain, and transfer-chain checks) now lives in `dpp-vault`'s
  `domain::verify` module and verifies JWS signatures via `dpp-crypto`
  directly.
- `odal passport evidence <id>` now generates and stores a dossier (`POST`)
  instead of exporting one on the fly (`GET`).

### Removed

- The `dpp-evidence` crate dependency. Its dossier format and verification
  engine are dissolved into this repository (see Changed); the crate itself
  was removed from `dpp-core` and its crates.io release deleted.

### Breaking

- `GET /api/v1/dpp/{dppId}/evidence` now returns stored-dossier summaries
  instead of assembling a dossier on the fly. To get a dossier document,
  `POST` to the same path first, then `GET /api/v1/evidence/{id}`.
- `odal verify` requires a reachable node; it no longer verifies a local
  file with zero network.

## [0.5.0] - 2026-07-08

### Added

- **Evidence dossier export** (N02): `GET /vault/api/v1/dpp/{dppId}/evidence`
  assembles a self-contained, signed dossier proving a passport's full proof
  chain — both JWS signatures, DID document snapshots, the hash-chained audit
  trail, and (when present) the transfer chain and end-of-life record. New
  CLI: `odal passport evidence <id>`. Documented in `api/openapi.yaml`.
- **`odal verify <file>`**: verifies an evidence dossier fully offline using
  `dpp-evidence`'s `verify_dossier_json`, zero trust in the issuing node.
  Reports each check (`manifest_signature`, `content_integrity`,
  `full_view_signature`, `public_view_signature`, `audit_chain`,
  `transfer_chain`, `input_fidelity`, …) and exits 0 (verified), 1 (tamper
  detected), or 2 (not a valid dossier). Also available from the console's
  top-level `Verify` menu item.

### Changed

- `dpp-vault`/`dpp-types` now depend on `dpp-core`'s `dpp-evidence` crate
  (`dpp-evidence = "0.7.0"`) for the dossier wire format and the audit-trail
  type — `dpp-types::audit` re-exports `AuditEntry` from there instead of
  defining it locally (the hash-chain algorithm now has exactly one
  implementation, not a duplicate-by-doc-comment one).

### Breaking

- `IdentityPort` gains a new required method, `own_did_document`. Any custom
  `IdentityPort` implementation must add it.
- `AuditEntry::new`'s third parameter changes from `&AuthContext` to a plain
  actor string. *Migration:* `AuditEntry::new(id, action, auth, prev, new)` ->
  `AuditEntry::new(id, action, &auth.user_id, prev, new)`.

## [0.4.0] - 2026-07-06

### Changed

- dpp-core dependency pins bumped to 0.6.0, adding `dpp-rules` (with the
  `bundle` feature) as a direct dependency — unblocks the signed
  Compliance-Current ruleset bundle loader (`dpp-node::infra::ruleset`,
  added in 0.3.0), which needs `dpp_rules::bundle` to verify and hot-swap
  bundles.

## [0.3.0] - 2026-07-04

### Fixed

- Passport literals in integration tests and vault code missing the `seal`
  field after the dpp-core 0.5.0 bump (`Passport.seal: Option<SealedEnvelope>`).

### Changed

- dpp-core dependency pins bumped 0.4.1 -> 0.5.0.

## [0.2.0] - 2026-07-03

### Added

- **Registry-sync outbox** (`dpp-types::RegistrySyncOutbox`,
  `dpp-dal::PgRegistrySyncRepo`, `dpp-node::infra::registry_drain`): a durable,
  drainable retry queue for EU registry registration. Each passport publish
  enqueues an outbox row; a drain worker registers due rows against
  `RegistrySyncPort`, records the terminal (`registered`/`rejected`) or
  transient (backoff) outcome, and surfaces drain-pass stats to metrics.
- **Tamper-evident audit hash chain** (migration `0015_audit_hash_chain.sql`,
  `dpp-types::audit`): every audit entry now carries `entry_hash` (SHA-256
  over the JCS-canonicalised entry content folded with `prev_hash`), linking
  it to its predecessor. Computed in the app so canonicalisation matches
  verification exactly; the existing append-only trigger already forbids
  UPDATE/DELETE, so the chain cannot be silently rewritten.
- **Ghost-honesty trust-tier guard** (`dpp-types::trust::NodeTrustReport`):
  every trust port (seal, registry sync, archive, …) reports the tier that
  produced it — `Ghost` (placeholder), `Sandbox` (real service, non-production),
  or `Live` — and a production node fails to boot if a required port resolves
  to a ghost. List-driven: a newly wired port only inherits the guard by being
  registered in `NodeTrustReport::ports`.
- **Compliance-Current signed ruleset bundle loader**
  (`dpp-node::infra::ruleset`): rulesets ship as versioned bundles whose
  manifest is signed (compact EdDSA JWS) by an offline publisher key distinct
  from any operator key. The node pins the publisher public key, verifies
  fail-closed, and can hot-swap the active bundle without a restart. The
  bundle format and fail-closed verification live in `dpp_rules::bundle`
  (dpp-core, Apache-2.0); this crate supplies the concrete verifier, signing,
  disk reads, and hot-swappable runtime state.
- **End-of-life declaration and transfer-of-responsibility handshake**
  (`dpp-vault::handlers::eol`, `handlers::transfer`, `dpp-dal::repo_transfer`;
  migrations `0016_deactivated_state.sql`, `0017_passport_transfer.sql`):
  operators can declare a passport's end-of-life (recycled / destroyed /
  exported / lost, with derogation citation where required) and hand off
  responsibility for a passport to another operator via a signed handshake.
- **Facility and operator-identifier retire-not-delete**
  (`dpp-vault::domain::registry_identity_service`, migration
  `0013_facility_retire.sql`): facilities and operator identifiers are retired
  rather than deleted, with append-only audit and enriched registry payloads,
  so a published passport's provenance survives retirement of its source
  facility or identifier.
- Production runbook (`docs/ops/PRODUCTION-RUNBOOK.md`) for running Odal Node
  with real operators.

### Fixed

- `RUSTSEC-2026-0194` (quick-xml) mitigated with an attribute-count precheck
  in the integrator.
- An intermittent false failure in the tampered-signature ruleset test.

### Changed

- dpp-core dependency requirement bumped to `^0.3.0`.

## [0.1.0] - 2026-07-01

Initial release of the dpp-engine workspace, on PostgreSQL as the primary
and only datastore.

### Added

- `/metrics` Prometheus endpoint and HTTP metrics middleware on the node.
- Postgres integration suite `pg_integration.rs` (T1–T5: round-trip parity,
  retention/audit immutability triggers, key-prefix uniqueness, patch-merge
  semantics) plus a dedicated CI lane. Single-tenant, no RLS.
- Wasm plugin host hardening: memory limiter and fail-closed
  `PLUGIN_SIGNING_KEY` validation at startup.
- `reqwest` on `rustls-tls` (no OpenSSL requirement in the node image).

#### dpp-types

- `OperatorConfig` and `UpdateOperatorConfig` types for operator management.
- `OperatorConfigRepository` trait for operator config persistence.
- `AuthContext` with `user_id`, `plan` fields (no operator scope — single-tenant).
- `AuthProvider` trait for pluggable authentication.
- `AuditEntry` with `operator_id` scoping.
- `ApiKey`, `ApiKeyRecord`, `ApiKeyRepository` trait (no operator scoping —
  namespace isolation provides the boundary).
- `STANDALONE_OPERATOR_ID` constant for single-operator MVP.

#### dpp-dal

- `PgDal` — PostgreSQL connection pool (sqlx, single-tenant, no RLS).
- `PgPassportRepo` implementing `PassportRepository` from dpp-core.
- `PgAuditRepo` for append-only audit trail.
- `PgOperatorConfigRepo` for operator config CRUD.
- `PgApiKeyRepo` for API key management.
- Schema migrations via `PgDal::migrate` (`ops/pg/0001_extensions_roles_schemas.sql` through `0012_registry_identity_grants.sql`).

#### dpp-vault

- 27 Axum HTTP endpoints for passport CRUD, operator config, facilities, operator identifiers, and API key management.
- `CompositeAuthProvider` chaining `ApiKeyAuthProvider` and `LocalAuthProvider`.
- `PassportService` orchestrating create, update, publish, suspend, archive.
- `OperatorService` for operator config get/upsert.
- `ApiKeyService` for key lifecycle (create, list, revoke).

#### dpp-identity

- 5 HTTP endpoints: health, ready, DID document, JWS signing, key rotation.
- `KeyStore` integration for Ed25519 key management.

#### dpp-integrator

- 4 HTTP endpoints: health, CSV template download, file upload import, job status polling.
- `InMemoryJobStore` for tests.
- Batch import pipeline with per-row validation and error reporting.

#### dpp-common

- `EventBus` trait with `DppEvent` versioned envelope.
- `NoOpEventBus` for deployments without NATS.
- Well-known event subjects (`dpp.passport.*`, `dpp.import.*`).
- RFC 7807 `HttpProblem` error type.

#### dpp-plugin-host

- Wasmtime-based sandbox for sector Wasm plugins.
- 10M fuel, 64 MiB memory, deny-all WASI.
- `ComplianceRegistry` implementation that dispatches to loaded plugins.
- Fallback to `PassthroughRegistry` when no plugin is available.

#### dpp-node

- Single-binary MVP assembling vault + identity + integrator on one port.
- `NatsEventBus` — NATS JetStream publisher with 7-day retention.
- `PgJobStore` — persistent job store backed by PostgreSQL.
- `NodeConfig` — unified env-based configuration.
- Background cleanup task for expired import jobs (every 6 hours).
- Wasm plugin host boot from `PLUGINS_DIR`.
- Smoke tests (Tier 1: no DB, Tier 2: testcontainers).

#### dpp-resolver

- 4 HTTP endpoints: health, ready, content-negotiated passport read, QR code PNG.
- Redis-backed cache.

#### ops

- PostgreSQL schema migrations in `ops/pg/0001_extensions_roles_schemas.sql` through `0012_registry_identity_grants.sql`.
- Docker Compose for dev infrastructure (PostgreSQL, Redis, NATS).
- `odal` CLI bootstrap flow (`odal bootstrap`) for operator config + first API key.
- `ops/demo/` — CSV/XLSX import fixtures and JSON samples.

[0.1.0]: https://github.com/odal-node/dpp-engine/releases/tag/v0.1.0
