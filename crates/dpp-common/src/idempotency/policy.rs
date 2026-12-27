//! Which routes accept an idempotency key, and what may be stored for each.
//!
//! # The test is effect, not verb
//!
//! A route is keyed when a replay would **create a second thing, or spend
//! something that cannot be un-spent**. It is not keyed when a second call
//! converges on the same state.
//!
//! That distinction is why `PUT /dpp/{dppId}` and every lifecycle transition
//! are absent below. They converge — and the honest qualification is that they
//! converge in *state*, not in *effects*: a second publish appends an audit row
//! and re-signs. The seal outbox already handles its half (migration 0028 keys
//! on `(passport_id, payload_hash)`, so re-enqueuing unchanged content is
//! free), and a duplicate audit entry is a faithful record that the operation
//! was invoked twice.
//!
//! # A key on an unkeyed route is refused
//!
//! [`policy_for`] returning `None` on a routed operation is not "ignore the
//! header". The middleware answers `400`. A method not served for a keyed path
//! is left to the router, which answers `405` instead.

use axum::http::Method;

/// What the middleware may store for one keyed route.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RoutePolicy {
    /// JSON member names stripped from the response before it is stored.
    ///
    /// Non-empty for exactly the two routes whose success body carries a
    /// secret shown once. Storing those verbatim would park a live credential
    /// in a table for a day, breaking a property the code states explicitly:
    /// the secret is returned once and listings expose only the prefix.
    ///
    /// The replay therefore differs in shape from the first response — the only
    /// such divergence in the set, and a deliberate one. A pointer-to-resource
    /// design would have diverged for *every* route, and could not have worked
    /// for these two at all, since the secret is not readable from the resource
    /// afterwards.
    pub redact: &'static [&'static str],
    /// Inserted as `true` alongside a redaction, so the replay says plainly
    /// that the secret was already delivered and is unrecoverable — which is
    /// the fact the operator needs in order to act (revoke the orphan, or find
    /// where the first response went).
    pub secret_already_delivered_marker: bool,
}

impl RoutePolicy {
    /// A route whose response may be stored and replayed verbatim.
    const fn verbatim() -> Self {
        Self {
            redact: &[],
            secret_already_delivered_marker: false,
        }
    }

    /// A route whose response carries a once-only secret.
    const fn secret_bearing(redact: &'static [&'static str]) -> Self {
        Self {
            redact,
            secret_already_delivered_marker: true,
        }
    }
}

/// The keyed routes, by method and **matched route template**.
///
/// Templates, not concrete URIs: the template identifies the operation and is
/// drawn from a bounded set, so a caller cannot mint unbounded distinct store
/// rows by varying a path parameter.
///
/// Paths are as the service crate registers them, before the node's `nest`
/// prefix — `axum`'s `MatchedPath` reports the full nested template, so the
/// prefixes appear here too. The route-coverage half of the OpenAPI contract
/// test is what keeps these strings honest against the routers.
const KEYED: &[(Method, &str, RoutePolicy)] = &[
    // ── Creates: a new row with a server-minted id ───────────────────────────
    (Method::POST, "/vault/api/v1/dpp", RoutePolicy::verbatim()),
    (
        Method::POST,
        "/vault/api/v1/dpp/{dppId}/evidence",
        RoutePolicy::verbatim(),
    ),
    (
        Method::POST,
        "/vault/api/v1/plugins",
        RoutePolicy::verbatim(),
    ),
    // Retire-not-delete (migrations 0013 and 0014 revoked the DELETE grants),
    // so an accidental duplicate here is permanent — the sharpest case in the
    // set after the two secret-bearing ones.
    (
        Method::POST,
        "/vault/api/v1/facilities",
        RoutePolicy::verbatim(),
    ),
    (
        Method::POST,
        "/vault/api/v1/operator-identifiers",
        RoutePolicy::verbatim(),
    ),
    // A discard record, and the route serves no DELETE — so a duplicate is
    // permanent in the same way a facility is, with a regulatory edge the
    // others do not have: Art. 24 is disclosed publicly for a financial year,
    // and a discard counted twice overstates what the operator actually did.
    (
        Method::POST,
        "/vault/api/v1/discard-records",
        RoutePolicy::verbatim(),
    ),
    // Publishing creates an append-only version and signs a report. A lost
    // response must replay the same version rather than minting a correction.
    (
        Method::POST,
        "/vault/api/v1/unsold-goods/disclosures",
        RoutePolicy::verbatim(),
    ),
    // Issuance mints a credential and stores nothing: the node keeps no record
    // of what it signed, and publishes no status list, so a duplicate cannot be
    // found afterwards and could not be withdrawn if it were. A lost response
    // is therefore the sharpest case in the set — the caller has no way to tell
    // whether a live credential is loose.
    //
    // `verbatim`, deliberately, though the body carries a bearer credential.
    // The two `secret_bearing` routes below redact because the resource
    // survives the response and the orphan can be revoked from the listing;
    // here neither is true, so redacting would leave the retry with nothing to
    // recover and force a re-issue — which is a *second* live credential, the
    // exact outcome the key exists to prevent. Replaying the JWS is what makes
    // the retry safe. It rests in the store for the retention window, having
    // already crossed the wire, and lapses on its own.
    (
        Method::POST,
        "/vault/api/v1/credentials",
        RoutePolicy::verbatim(),
    ),
    // Rotating the node's signing key creates nothing a caller can look up, and
    // it spends something that cannot be un-spent: each rotation archives the key
    // it replaces, and an archived key stays published for as long as anything it
    // signed is live, so a replay leaves one more key in the DID document for good
    // and moves the current key off the one the first answer named. `verbatim`:
    // the answer carries key ids and algorithms and no secret.
    (
        Method::POST,
        "/vault/api/v1/signing-key/rotate",
        RoutePolicy::verbatim(),
    ),
    // ── Creates whose response carries a once-only secret ────────────────────
    (
        Method::POST,
        "/vault/api/v1/api-keys",
        RoutePolicy::secret_bearing(&["secret"]),
    ),
    (
        Method::POST,
        "/vault/api/v1/webhooks",
        RoutePolicy::secret_bearing(&["secret"]),
    ),
    // ── The importer: one job, which then creates passports ──────────────────
    (
        Method::POST,
        "/integrator/api/v1/import/{productGroup}",
        RoutePolicy::verbatim(),
    ),
    // ── The one keyed route that creates nothing ─────────────────────────────
    //
    // Scan ingest is an *additive* write —
    // `count = odal.scan_telemetry.count + EXCLUDED.count` — so a re-sent
    // window is added twice. That is not "a second resource" but it is the same
    // harm under the same test: a replay spends something that cannot be
    // un-spent, because there is no way to subtract a count nobody knows was
    // double-added.
    //
    // It is also the only route with a caller that actually retries today. The
    // resolver holds a failed window and re-sends it byte-for-byte under a
    // stable key; before that it folded the window back into its live counters,
    // which double-counted every request the node committed but never managed
    // to acknowledge.
    (
        Method::POST,
        "/vault/internal/scan-batch",
        RoutePolicy::verbatim(),
    ),
    // Amend converges in state: the first call supersedes the predecessor, and
    // a second call cannot mint another successor. It is the exception to the
    // rule above because, without a key, a lost first response leaves the caller
    // unable to recover the successor's id; the retry gets a conflict instead
    // of the first outcome. `verbatim`: the response carries no secret.
    (
        Method::POST,
        "/vault/api/v1/dpp/{dppId}/amend",
        RoutePolicy::verbatim(),
    ),
];

/// The policy for `method` + `template`, or `None` when the route is not keyed.
#[must_use]
pub fn policy_for(method: &Method, template: &str) -> Option<RoutePolicy> {
    KEYED
        .iter()
        .find(|(m, p, _)| m == method && *p == template)
        .map(|(_, _, policy)| *policy)
}

/// Every keyed route, as `(method, route template)`.
///
/// Exposed so the OpenAPI contract test can compare this table against the
/// published description: a keyed route whose operation does not declare the
/// `Idempotency-Key` parameter and the `409` it can answer is a route whose
/// retry protection no client knows to use, and an operation that declares
/// them while absent here documents a header the middleware answers `400` to.
/// Two routes had drifted the first way before this check existed.
///
/// Returns the table rather than restating it, for the same reason the refusal
/// message in the integrator's template handler is derived: a second list
/// beside this one would be a second thing to keep in step.
pub fn keyed_routes() -> impl Iterator<Item = (&'static Method, &'static str)> {
    KEYED
        .iter()
        .map(|(method, template, _)| (method, *template))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_creates_are_keyed_and_the_transitions_are_not() {
        assert!(policy_for(&Method::POST, "/vault/api/v1/dpp").is_some());
        assert!(policy_for(&Method::POST, "/vault/api/v1/dpp/{dppId}/amend").is_some());
        // Converges: a second publish reaches the same state.
        assert!(policy_for(&Method::POST, "/vault/api/v1/dpp/{dppId}/publish").is_none());
        // A read wearing POST.
        assert!(policy_for(&Method::POST, "/vault/api/v1/dpp/validate").is_none());
        // Method matters: GET on a keyed path is not keyed.
        assert!(policy_for(&Method::GET, "/vault/api/v1/dpp").is_none());
    }

    /// A rotation of the signing key is not a create, and a replay of it is the
    /// worst kind: it rotates again and archives the key the first call installed.
    #[test]
    fn rotating_the_signing_key_is_keyed_because_a_replay_would_rotate_again() {
        assert!(policy_for(&Method::POST, "/vault/api/v1/signing-key/rotate").is_some());
    }

    /// A route that takes personal data creates a thing and is still not keyed.
    ///
    /// The store keeps a SHA-256 of the raw request body for a day. For this route
    /// the body is the personal data, so the hash would outlive the erasure of the
    /// record it was made from, and the hash of a short or guessable value is not
    /// anonymous. A retry stores a second record, which the passport's listing
    /// finds. Adding the route to [`KEYED`] fails here, and the reason is above.
    #[test]
    fn a_route_that_takes_personal_data_is_never_keyed() {
        assert!(
            policy_for(&Method::POST, "/vault/api/v1/dpp/{dppId}/personal-data").is_none(),
            "the idempotency store would keep a hash of the personal data"
        );
    }

    #[test]
    fn only_the_two_secret_bearing_creates_redact() {
        let redacting: Vec<&str> = KEYED
            .iter()
            .filter(|(_, _, p)| !p.redact.is_empty())
            .map(|(_, path, _)| *path)
            .collect();
        assert_eq!(
            redacting,
            vec!["/vault/api/v1/api-keys", "/vault/api/v1/webhooks"],
            "a new redacting route is a deliberate divergence in replay shape \
             and must be argued for, not added quietly"
        );
    }

    /// Guards the count rather than the contents, so adding or removing a keyed
    /// route is a visible decision. The list itself is asserted above by kind,
    /// and `dpp-node`'s `idempotency_policy` suite asserts every template here
    /// is a route the assembled node actually serves.
    ///
    /// Eleven creates, the additive scan ingest, the signing-key rotation and
    /// amend's lost-result recovery.
    #[test]
    fn the_keyed_set_is_fourteen_routes() {
        assert_eq!(KEYED.len(), 14);
    }

    /// Two entries for the same operation would make `policy_for` depend on
    /// declaration order, and the second would be unreachable.
    #[test]
    fn no_operation_is_listed_twice() {
        for (i, (m, p, _)) in KEYED.iter().enumerate() {
            assert!(
                !KEYED[i + 1..].iter().any(|(m2, p2, _)| m2 == m && p2 == p),
                "{m} {p} is listed twice"
            );
        }
    }
}
