//! `odal obligations` — which dated obligations are coming, and from which act.

use anyhow::Result;
use chrono::{Months, NaiveDate, Utc};
use serde_json::Value;

use crate::{core::obligations::action_obligations, stateless::render::plain};

/// How far ahead to look when no last day is given. The acts give years of notice,
/// and a passport start is worth knowing of when the product is designed.
const YEARS_AHEAD: u32 = 5;

/// The same day [`YEARS_AHEAD`] years on, or the last of February for the 29th.
fn years_ahead(from: NaiveDate) -> NaiveDate {
    from.checked_add_months(Months::new(YEARS_AHEAD * 12))
        .unwrap_or(NaiveDate::MAX)
}

pub async fn run_obligations(
    from: Option<NaiveDate>,
    to: Option<NaiveDate>,
    json: bool,
) -> Result<()> {
    let (client, cfg) = crate::http::load_client()?;
    let from = from.unwrap_or_else(|| Utc::now().date_naive());
    let to = to.unwrap_or_else(|| years_ahead(from));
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
            // Recorded, and queued for the webhooks. Whether one arrived is not here.
            println!("  {announced} notice(s) announced");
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn five_years_on_is_the_same_day() {
        let day = |text: &str| text.parse::<NaiveDate>().expect("a day");
        assert_eq!(years_ahead(day("2022-08-18")), day("2027-08-18"));
        assert_eq!(years_ahead(day("2024-02-29")), day("2029-02-28"));
    }
}
