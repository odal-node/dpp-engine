//! `odal verify` — verify a stored dossier (by id) or an uploaded dossier
//! file against the node, or verify a dossier file locally.
//!
//! Exit codes match `VerificationReport::exit_code`'s documented convention:
//! 0 verified, 1 tamper detected, 3 intact but nobody confirms who signed. A
//! target that couldn't be reached, read, or parsed as a dossier is exit 2 —
//! `action_verify` returns `Err` for that, never a report. So is a `--did-file` or
//! `--did-url` that names nothing usable. An issuer that does not answer is 3.

use anyhow::Result;

use crate::{
    core::verify::{action_verify, action_verify_offline, load_issuer},
    stateless::render::render_verification_report,
};

pub async fn run_verify(
    target: &str,
    offline: bool,
    did_file: Option<&str>,
    did_url: Option<&str>,
) -> Result<()> {
    let result = if offline {
        match load_issuer(did_file, did_url).await {
            Ok(issuer) => action_verify_offline(target, &issuer),
            Err(e) => Err(e),
        }
    } else {
        let (client, cfg) = crate::http::load_client()?;
        action_verify(target, &client, &cfg).await
    };
    match result {
        Ok(report) => {
            render_verification_report(&report, target);
            std::process::exit(report.exit_code());
        }
        Err(e) => {
            eprintln!("{e:?}");
            std::process::exit(2);
        }
    }
}
