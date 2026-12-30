//! `dpp-common` — shared infrastructure: event bus, telemetry, RFC 9457 errors,
//! HTTP metrics, and request-id injection.

pub mod config;
pub mod event;
pub mod event_codes;
pub mod extract;
pub mod http_problem;
pub mod idempotency;
pub mod json_body;
pub mod metrics;
pub mod mtls;
pub mod outbound;
pub mod plugin_admin;
pub mod request_id;
pub mod ruleset_admin;
pub mod scan;
pub mod secret;
pub mod shutdown;
pub mod signing_key_admin;
pub mod telemetry;
pub mod url_guard;
