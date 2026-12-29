//! Tracing subscriber initialisation (JSON or pretty, driven by `LOG_FORMAT`).

use tracing_subscriber::{EnvFilter, fmt, layer::SubscriberExt, util::SubscriberInitExt};

/// Initialise `tracing` with a JSON or pretty formatter driven by `log_level`.
///
/// Set `LOG_FORMAT=pretty` for human-readable terminal output during local
/// development; leave unset (or any other value) for JSON in production.
///
/// Call once at binary startup before any spans are created.
/// No-op if the subscriber is already set (safe to call in tests).
#[allow(
    clippy::let_underscore_must_use,
    reason = "the only error is that a subscriber is set already"
)]
pub fn init(log_level: &str) {
    let filter = filter(log_level);

    let use_pretty = std::env::var("LOG_FORMAT")
        .map(|v| v.eq_ignore_ascii_case("pretty"))
        .unwrap_or(false);

    if use_pretty {
        let _ = tracing_subscriber::registry()
            .with(filter)
            .with(fmt::layer().pretty())
            .try_init();
    } else {
        let _ = tracing_subscriber::registry()
            .with(filter)
            .with(fmt::layer().json())
            .try_init();
    }
}

/// The target of the span that carries a request's id.
pub(crate) const REQUEST_SPAN_TARGET: &str = "dpp_request";

/// What a `LOG_LEVEL` lets through, and the request span whatever it says.
///
/// A span the filter drops takes its fields off every line inside it, and a
/// value such as `off,dpp_vault=debug` drops every target it does not name.
pub(crate) fn filter(log_level: &str) -> EnvFilter {
    let request_span = format!("{REQUEST_SPAN_TARGET}=error")
        .parse()
        .expect("a directive written here");
    EnvFilter::try_new(log_level)
        .unwrap_or_else(|_| EnvFilter::new("info"))
        .add_directive(request_span)
}
