//! Router for the public DPP resolver.

use std::time::Duration;

use axum::{
    Router,
    extract::{Path, Request, State},
    http::{HeaderValue, Method, StatusCode, header},
    middleware::map_response,
    response::{IntoResponse, Response},
    routing::get,
};
use tower_http::cors::{Any, CorsLayer};

use dpp_common::request_id::RequestLayers as _;

use crate::{
    handlers::{
        health::{health_handler, ready_handler},
        resolve_aas::{AAS_MEDIA_TYPE, resolve_aas_handler},
        resolve_by_gtin::{resolve_by_gtin_handler, unserved_path_handler},
        resolve_html::resolve_html_handler,
        resolve_json::{SignedRepresentation, resolve_json_handler},
        resolve_qr::resolve_qr_handler,
        resolver_description::resolver_description_handler,
    },
    state::AppState,
};

/// Build the Axum router with all resolver routes and middleware layers.
///
/// Mounts health probes, content-negotiated DPP resolution, QR PNG generation,
/// the GS1 Digital Link (`/01/{gtin}`) routes and the resolver description file.
/// Attaches tracing, Prometheus metrics, `x-request-id` propagation and CORS.
pub fn build(state: AppState) -> Router {
    Router::new()
        .route("/health", get(health_handler))
        .route("/ready", get(ready_handler))
        .route(
            "/dpp/{dppId}",
            get(content_negotiation_handler).layer(map_response(bound_downstream_caching)),
        )
        .route(
            "/dpp/{dppId}/qr",
            get(resolve_qr_handler).layer(map_response(bound_downstream_caching)),
        )
        // Every AI combination this node's carrier can print must resolve; all
        // of them key on the GTIN, and one handler reads the path. See
        // `handlers::resolve_by_gtin`.
        .route("/01/{gtin}", get(resolve_by_gtin_handler))
        .route("/01/{gtin}/21/{serial}", get(resolve_by_gtin_handler))
        .route("/01/{gtin}/10/{batch}", get(resolve_by_gtin_handler))
        .route(
            "/01/{gtin}/10/{batch}/21/{serial}",
            get(resolve_by_gtin_handler),
        )
        // A consumer product variant (AI 22) and a third-party extension (AI 235)
        // are valid qualifiers of a GTIN that this node never prints. They are
        // accepted and take no part in the lookup; see the handler.
        .route("/01/{gtin}/22/{variant}", get(resolve_by_gtin_handler))
        .route(
            "/01/{gtin}/22/{variant}/21/{serial}",
            get(resolve_by_gtin_handler),
        )
        .route(
            "/01/{gtin}/22/{variant}/10/{batch}",
            get(resolve_by_gtin_handler),
        )
        .route(
            "/01/{gtin}/22/{variant}/10/{batch}/21/{serial}",
            get(resolve_by_gtin_handler),
        )
        .route("/01/{gtin}/235/{extension}", get(resolve_by_gtin_handler))
        // What makes this a GS1 resolver to a client that asks (GS1-CRSV1, 3).
        .route(
            "/.well-known/gs1resolver",
            get(resolver_description_handler),
        )
        .fallback(unserved_path_handler)
        .method_not_allowed_fallback(method_not_allowed_handler)
        .with_request_layers()
        .layer(cors())
        .with_state(state)
}

/// Say how long a proxy or CDN may keep a served passport, in every representation and
/// whether it was just built or came from this resolver's own cache. One that is told
/// nothing applies a rule of its own, and can show a suspended passport as active for
/// as long as that says.
///
/// Only a served passport. An error says nothing about how long it holds.
async fn bound_downstream_caching(mut response: Response) -> Response {
    if response.status() == StatusCode::OK {
        response.headers_mut().insert(
            header::CACHE_CONTROL,
            HeaderValue::from_static("public, max-age=30, stale-while-revalidate=15"),
        );
    }
    response
}

async fn method_not_allowed_handler() -> impl IntoResponse {
    dpp_common::http_problem::Problem::new(StatusCode::METHOD_NOT_ALLOWED, "Method Not Allowed")
        .with_detail("This path does not serve that method.")
}

/// Cross-origin access for the whole resolver (GS1-CRSV1, 2.2).
///
/// The layer also answers every `OPTIONS` request, preflight or not, with the
/// methods listed, which is the `OPTIONS` support the standard asks for there.
/// Open to every origin, because everything it serves is public and it sets no
/// cookie and reads no credential; `*` is therefore the right answer rather than
/// an echo of the caller's origin. `Link` and `Location` are exposed so a browser
/// application can read the context a linkset points at and a redirect's target.
fn cors() -> CorsLayer {
    CorsLayer::new()
        .allow_origin(Any)
        .allow_methods([Method::GET, Method::HEAD, Method::OPTIONS])
        .allow_headers(Any)
        .expose_headers([header::LINK, header::LOCATION])
        .max_age(Duration::from_secs(86_400))
}

/// Route to HTML, the signed view as data, or an AAS Environment based on the
/// `Accept` header (RFC 9110 §12.4). Anything this route cannot produce gets
/// `406`.
async fn content_negotiation_handler(
    state: State<AppState>,
    path: Path<String>,
    request: Request,
) -> axum::response::Response {
    let accept = request
        .headers()
        .get(header::ACCEPT)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");

    let headers = request.headers().clone();

    let res_req = dpp_digital_link::ResolutionRequest::from_accept_header(accept);
    let representation = accepted_representation(accept);
    // `text/*` selects html only when none of the data representations is also
    // acceptable, so a client offering both keeps receiving data.
    let wants_html = matches!(
        res_req.media_type,
        Some(dpp_digital_link::DppMediaType::Html)
    ) || (accept_names_text_wildcard(accept) && representation.is_none());
    let wants_aas = accept_names_aas(accept);

    // Keep a handle for telemetry before `state`/`path` are moved into the handler.
    let scan_counter = state.scan_counter.clone();
    let dpp_id = path.0.clone();

    let mut response = if wants_aas {
        resolve_aas_handler(state, path).await.into_response()
    } else if wants_html {
        resolve_html_handler(state, path).await.into_response()
    } else if let Some(representation) = representation {
        resolve_json_handler(state, headers, path, representation)
            .await
            .into_response()
    } else {
        // Anything we cannot produce gets 406 rather than a body the caller did
        // not ask for. Deliberately narrow: see `accepted_representation` for
        // what still reaches the default.
        return not_acceptable(accept);
    };

    // Count a scan only on a genuine terminal-view success (200) — the html/json
    // handlers return their own non-2xx status for not-found/gone/unverifiable,
    // so this never counts a miss, and it counts one physical scan once. The GS1
    // `/01/{gtin}` redirect deliberately does not reach here and is not counted.
    if let Some(counter) = scan_counter
        && response.status().is_success()
    {
        // Every read that is not HTML counts as `Json`: it is a machine read of
        // the passport, which is what that variant records. Splitting it would
        // need a migration — the `variant` column is CHECK-constrained to
        // ('html','json') — and is only worth doing if the volume of one ever
        // needs to be told apart from the others.
        let variant = if wants_html {
            dpp_common::scan::ScanVariant::Html
        } else {
            dpp_common::scan::ScanVariant::Json
        };
        counter.record_scan(&dpp_id, variant);
    }

    response
        .headers_mut()
        .insert(header::VARY, HeaderValue::from_static("Accept"));

    response
}

/// The media ranges in an `Accept` header, lowercased, each with its weight: `1`
/// where the header states none that can be read, and `0` where it refuses the
/// type.
fn weighted_ranges(accept: &str) -> Vec<(String, f32)> {
    accept
        .split(',')
        .filter_map(|entry| {
            let mut parts = entry.trim().split(';');
            let media = parts.next()?.trim();
            if media.is_empty() {
                return None;
            }
            let weight = parts
                .find_map(|param| {
                    let (name, value) = param.trim().split_once('=')?;
                    name.eq_ignore_ascii_case("q")
                        .then(|| value.trim().parse::<f32>().ok())?
                })
                .filter(|weight| !weight.is_nan())
                .unwrap_or(1.0);
            Some((media.to_ascii_lowercase(), weight))
        })
        .collect()
}

/// The media ranges in an `Accept` header the client is actually willing to
/// take, lowercased, with `q=0` entries dropped.
///
/// RFC 9110 §12.5.1: `q=0` means "not acceptable". Listing a type and then
/// rejecting it is the standard way to say *anything but this*, and reading the
/// name while ignoring the weight inverts the client's request — `Accept:
/// application/aas+json;q=0, application/ld+json` was served AAS, which is the
/// one representation it asked not to receive.
///
/// The order is the header's. Between html and data `DppMediaType` ranks them,
/// between the data representations [`accepted_representation`] does, and AAS is
/// chosen by name.
pub(crate) fn acceptable_ranges(accept: &str) -> Vec<String> {
    weighted_ranges(accept)
        .into_iter()
        .filter(|(_, weight)| *weight > 0.0)
        .map(|(media, _)| media)
        .collect()
}

/// Whether the `Accept` header explicitly asks for the AAS media type.
///
/// Matched by name rather than through `DppMediaType`, which models the GS1
/// link-type vocabulary and folds anything unrecognised into `Custom`.
fn accept_names_aas(accept: &str) -> bool {
    acceptable_ranges(accept)
        .iter()
        .any(|media| media == AAS_MEDIA_TYPE)
}

/// The representation of the signed view this `Accept` prefers, or `None` when it
/// takes none of them.
///
/// Each type has the weight of the most specific range that covers it (RFC 9110
/// §12.5.1), so one refused or marked down by name stays so beside a wildcard. The
/// highest weight wins. At equal weight a name goes before a wildcard, and then the
/// range written first: JSON-LD clients send `application/ld+json,
/// application/json` and mean the first.
///
/// An absent or empty header and a bare wildcard stand for the plain payload. Those
/// cases are load-bearing: `*/*` is what curl and most HTTP clients send by default,
/// and a missing header means the client accepts anything.
fn accepted_representation(accept: &str) -> Option<SignedRepresentation> {
    let ranges = weighted_ranges(accept);
    if ranges.is_empty() {
        return Some(SignedRepresentation::Payload);
    }
    SignedRepresentation::ALL
        .into_iter()
        .filter_map(|representation| {
            let (specificity, position) = [representation.media_type(), "application/*", "*/*"]
                .iter()
                .enumerate()
                .find_map(|(specificity, range)| {
                    let position = ranges.iter().position(|(media, _)| media == range)?;
                    Some((specificity, position))
                })?;
            let weight = ranges[position].1;
            (weight > 0.0).then_some((representation, weight, (specificity, position)))
        })
        // The first of equals, which under one wildcard is the order of `ALL`.
        .min_by(|(_, a, a_range), (_, b, b_range)| b.total_cmp(a).then(a_range.cmp(b_range)))
        .map(|(representation, ..)| representation)
}

/// Whether the `Accept` header carries the `text/*` subtype wildcard.
///
/// Deliberately does **not** cover `text/html`: which of html and json wins
/// when both are named is `DppMediaType`'s decision, and taking it over here
/// would change what an existing `Accept: text/html, application/json` client
/// receives. This only covers the range that `DppMediaType` folds into
/// `Custom` and that therefore used to earn a `406` — while its sibling
/// `application/*` was honoured. That asymmetry was an oversight, not a policy.
fn accept_names_text_wildcard(accept: &str) -> bool {
    acceptable_ranges(accept)
        .iter()
        .any(|media| media == "text/*")
}

/// `406` naming what this route can actually produce, so a client can correct
/// itself without reading documentation.
fn not_acceptable(accept: &str) -> axum::response::Response {
    let problem = dpp_common::http_problem::Problem::new(
        axum::http::StatusCode::NOT_ACCEPTABLE,
        "Not Acceptable",
    )
    .with_detail(format!(
        "No representation matches '{accept}'. This resource is available as \
         text/html, application/json, application/ld+json, application/jose, \
         or {AAS_MEDIA_TYPE}."
    ));
    let mut response = (
        axum::http::StatusCode::NOT_ACCEPTABLE,
        [(header::CONTENT_TYPE, "application/problem+json")],
        serde_json::to_string(&problem).unwrap_or_default(),
    )
        .into_response();
    response
        .headers_mut()
        .insert(header::VARY, HeaderValue::from_static("Accept"));
    response
}
