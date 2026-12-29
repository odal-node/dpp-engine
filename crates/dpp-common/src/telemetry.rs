//! The one start-up of the log, for every program here: JSON or pretty, as
//! `LOG_FORMAT` says, filtered as `LOG_LEVEL` says.

use std::future::Future;
use std::process::ExitCode;
use std::str::FromStr;

use anyhow::{Context, anyhow};
use tracing_subscriber::{
    EnvFilter, filter::Directive, filter::LevelFilter, fmt, layer::SubscriberExt,
    util::SubscriberInitExt,
};

/// Start the log, run `program`, and turn how it ended into the exit code. A
/// program that fails says why on one error line, its whole error chain in it.
///
/// `LOG_LEVEL` and `LOG_FORMAT` are read here, before any other setting, so that
/// the reason a program does not start is a log line. Load `.env` before this: it
/// may hold either.
///
/// Set `LOG_FORMAT=pretty` for human-readable terminal output during local
/// development; leave unset (or any other value) for JSON in production.
///
/// A `LOG_LEVEL` that cannot be read ends the program before `program` runs.
pub async fn run(program: impl Future<Output = anyhow::Result<()>>) -> ExitCode {
    let ended = match init() {
        Ok(()) => program.await,
        Err(refusal) => Err(refusal),
    };
    match ended {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            tracing::error!("{error:#}");
            ExitCode::FAILURE
        }
    }
}

/// Set the subscriber. Where `LOG_LEVEL` is refused it is set at `info`, so that
/// the refusal is written like any other line.
#[allow(
    clippy::let_underscore_must_use,
    reason = "the only error is that a subscriber is set already"
)]
fn init() -> anyhow::Result<()> {
    let level = std::env::var_os("LOG_LEVEL").unwrap_or_default();
    let (filter, read) = match filter(&level.to_string_lossy()) {
        Ok(filter) => (filter, Ok(())),
        Err(refusal) => (filter("info")?, Err(refusal)),
    };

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
    read
}

/// The target of the span that carries a request's id.
pub(crate) const REQUEST_SPAN_TARGET: &str = "dpp_request";

/// What a `LOG_LEVEL` lets through: what it says, `info` where it says nothing,
/// and whatever it says, the request span and the line [`run`] ends on.
///
/// A span the filter drops takes its fields off every line inside it, and a
/// value such as `off,dpp_vault=debug` drops every target it does not name.
pub(crate) fn filter(log_level: &str) -> anyhow::Result<EnvFilter> {
    let mut parts: Vec<&str> = log_level
        .split(',')
        .map(str::trim)
        .filter(|part| !part.is_empty())
        .collect();
    for part in &parts {
        // The library reads a bare word that is no level as the name of a
        // target, and then lets nothing else through.
        if part.contains(['=', '[']) {
            Directive::from_str(part).map(drop).with_context(|| {
                format!(
                    "LOG_LEVEL: \"{part}\" cannot be read. A level is off, error, warn, \
                         info, debug or trace"
                )
            })?;
        } else {
            LevelFilter::from_str(part).map_err(|_| {
                anyhow!(
                    "LOG_LEVEL: \"{part}\" is not a level (off, error, warn, info, debug or \
                     trace). To let through everything from a crate, write {part}=trace"
                )
            })?;
        }
    }
    if parts.is_empty() {
        parts.push("info");
    }

    let mut filter = EnvFilter::try_new(parts.join(",")).context("LOG_LEVEL cannot be read")?;
    for target in [REQUEST_SPAN_TARGET, module_path!()] {
        let kept = format!("{target}=error");
        filter = filter.add_directive(kept.parse().context("a directive written here")?);
    }
    Ok(filter)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Each value a `LOG_LEVEL` may have, with the directives it stands for, and
    /// each one that is refused, with what the refusal has to name.
    #[test]
    fn a_log_level_is_read_as_written_or_refused() {
        let accepted: [(&str, &[&str]); 12] = [
            ("", &["info"]),
            ("  ", &["info"]),
            (" , ", &["info"]),
            ("info", &["info"]),
            ("WARN", &["warn"]),
            ("off", &["off"]),
            ("5", &["trace"]),
            ("0", &["off"]),
            ("debug,", &["debug"]),
            ("dpp_vault=debug,info", &["dpp_vault=debug", "info"]),
            (" dpp_vault=debug , info ", &["dpp_vault=debug", "info"]),
            ("off,dpp_vault=trace", &["dpp_vault=trace", "off"]),
        ];
        // What is added whatever the value says.
        let kept = [
            format!("{REQUEST_SPAN_TARGET}=error"),
            format!("{}=error", module_path!().trim_end_matches("::tests")),
        ];
        for (value, directives) in accepted {
            let read = filter(value).unwrap_or_else(|e| panic!("{value:?}: {e:#}"));
            let mut read: Vec<String> = read.to_string().split(',').map(str::to_owned).collect();
            read.sort();
            let mut expected: Vec<String> = directives.iter().map(|d| (*d).to_owned()).collect();
            expected.extend_from_slice(&kept);
            expected.sort();
            assert_eq!(read, expected, "{value:?}");
        }

        for (value, named) in [
            ("inof", ["\"inof\"", "inof=trace"]),
            ("dpp_vault", ["\"dpp_vault\"", "dpp_vault=trace"]),
            ("info,dpp_vault", ["\"dpp_vault\"", "dpp_vault=trace"]),
            ("6", ["\"6\"", "6=trace"]),
            ("dpp_vault=debgu", ["\"dpp_vault=debgu\"", "trace"]),
            ("info,dpp_vault=debgu", ["\"dpp_vault=debgu\"", "trace"]),
        ] {
            let refusal = match filter(value) {
                Ok(read) => panic!("{value:?} was read as {read}"),
                Err(e) => format!("{e:#}"),
            };
            assert!(refusal.contains("LOG_LEVEL"), "{refusal}");
            for part in named {
                assert!(refusal.contains(part), "no {part} in: {refusal}");
            }
        }
    }
}
