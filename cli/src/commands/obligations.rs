//! `odal obligations` — which dated obligations are coming, and from which act.

use anyhow::Result;
use chrono::{Days, NaiveDate, Utc};
use serde_json::Value;

use crate::{core::obligations::action_obligations, stateless::render::plain};

/// How far ahead to look when no last day is given. The acts give years of notice,
/// and a passport start is worth knowing of when the product is designed.
const YEARS_AHEAD: u64 = 5;

pub async fn run_obligations(
    from: Option<NaiveDate>,
    to: Option<NaiveDate>,
    json: bool,
) -> Result<()> {
    let (client, cfg) = crate::http::load_client()?;
    let from = from.unwrap_or_else(|| Utc::now().date_naive());
    let to = to.unwrap_or(from + Days::new(YEARS_AHEAD * 365));
    let answer = action_obligations(from, to, &client, &cfg).await?;
    if json {
        println!("{}", serde_json::to_string_pretty(&answer)?);
        return Ok(());
    }

    let list = |key: &str| answer[key].as_array().cloned().unwrap_or_default();
    let events = list("events");
    if events.is_empty() {
        println!("Nothing takes effect between {from} and {to}.");
    }
    for event in &events {
        let text = |key: &str| plain(event[key].as_str().unwrap_or("—"));
        println!(
            "{}  {}",
            text("date"),
            event["productGroup"]
                .as_str()
                .map_or_else(String::new, plain)
        );
        println!("  {}", text("summary"));
        // A date is only as good as what it rests on, so it is never shown alone.
        println!("  {} ({})", text("citation"), text("basis"));
        let announced = event["notices"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|n| n["announced"] == Value::Bool(true))
            .count();
        if announced > 0 {
            println!("  {announced} notice(s) sent");
        }
        println!();
    }
    for conflict in list("conflicts") {
        let text = |key: &str| plain(conflict[key].as_str().unwrap_or("—"));
        println!(
            "Disagreement: {} takes effect on {} for this build, and on {} for the signed \
             ruleset. The build's date is the one used.",
            text("id"),
            text("buildDate"),
            text("bundleDate"),
        );
    }
    Ok(())
}
