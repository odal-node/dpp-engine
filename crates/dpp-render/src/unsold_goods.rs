//! Public rendering of core's yearly unsold-goods disclosures.

use std::fmt::Write as _;

use chrono::NaiveDate;
use dpp_domain::unsold_goods::{FinancialYear, UnsoldGoodsReport, annex_i_table};

use crate::esc::esc;

/// One immutable version shown on the public disclosure page.
pub struct DisclosurePagePublication {
    /// The publication UUID used by the JSON and JWS routes.
    pub id: String,
    /// The financial year this version covers.
    pub financial_year: FinancialYear,
    /// The one-based version within the year.
    pub version: i32,
    /// The date the report or sustainability report was published.
    pub published_on: NaiveDate,
    /// Whether this is the latest version for its financial year.
    pub latest: bool,
    /// The report, absent when the operator published a sustainability-report link.
    pub report: Option<UnsoldGoodsReport>,
    /// The external report URL, absent for a signed report.
    pub sustainability_report_url: Option<String>,
}

/// Render core-formatted table cells without restating any disclosure wording or formatting.
pub fn disclosure_table(header_cells: &[String], rows: &[Vec<String>]) -> String {
    let mut html = String::from(r#"<table aria-label="Unsold-goods disclosure"><thead><tr>"#);
    for cell in header_cells {
        let _ = write!(html, "<th scope=\"col\">{}</th>", esc(cell));
    }
    html.push_str("</tr></thead><tbody>");
    for row in rows {
        html.push_str("<tr>");
        for cell in row {
            let _ = write!(html, "<td>{}</td>", esc(cell));
        }
        html.push_str("</tr>");
    }
    html.push_str("</tbody></table>");
    html
}

/// Render every published year, with the current report and earlier versions linked.
pub fn disclosure_page(publications: &[DisclosurePagePublication]) -> String {
    let mut html = String::from(
        r#"<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width,initial-scale=1">
  <title>Unsold-goods disclosures</title>
  <style>
    *{box-sizing:border-box;margin:0;padding:0}
    body{font-family:system-ui,-apple-system,sans-serif;background:#f3f4f6;color:#111827;padding:1rem}
    main{background:#fff;border-radius:10px;box-shadow:0 2px 12px rgba(0,0,0,.08);max-width:1100px;margin:0 auto;padding:2rem}
    h1{font-size:1.4rem;margin-bottom:1.25rem}
    h2{font-size:1.1rem;margin:1.75rem 0 .75rem}
    h3{font-size:1rem;margin:1rem 0 .4rem}
    table{width:100%;border-collapse:collapse;margin:.5rem 0 1rem}
    th,td{text-align:left;padding:.5rem .4rem;border-bottom:1px solid #e5e7eb;vertical-align:top}
    th{font-weight:600;background:#f9fafb}
    a{color:#1d4ed8}
    .publication-links{display:flex;gap:1rem;margin:.75rem 0}
    .report-header{max-width:720px}
    .report-header th{width:34%}
    @media(max-width:640px){main{padding:1rem}table{font-size:.8rem}th,td{padding:.35rem .25rem}}
  </style>
</head>
<body>
  <main>
    <h1>Unsold-goods disclosures</h1>"#,
    );

    let mut current_year = None;
    for publication in publications {
        let year = (
            publication.financial_year.start,
            publication.financial_year.end,
        );
        if current_year != Some(year) {
            if current_year.is_some() {
                html.push_str("</section>");
            }
            current_year = Some(year);
            let _ = write!(
                html,
                "<section><h2>Financial year {} to {}</h2>",
                esc(&year.0.to_string()),
                esc(&year.1.to_string())
            );
        }

        let id = esc(&publication.id);
        let date = esc(&publication.published_on.to_string());
        if publication.latest {
            let _ = write!(
                html,
                "<p>Version {} published on {date}.</p>",
                publication.version
            );
            if let Some(report) = &publication.report {
                render_report(&mut html, report);
            } else if let Some(url) = &publication.sustainability_report_url {
                let url = esc(url);
                let _ = write!(
                    html,
                    "<p>This year's disclosure appears in the sustainability report: <a href=\"{url}\" rel=\"noopener noreferrer\">Read the report</a>.</p>"
                );
            }
        } else {
            let _ = write!(
                html,
                "<p>Earlier version {} published on {date}.</p>",
                publication.version
            );
            if let Some(url) = &publication.sustainability_report_url {
                let url = esc(url);
                let _ = write!(
                    html,
                    "<p><a href=\"{url}\" rel=\"noopener noreferrer\">Read the sustainability report</a>.</p>"
                );
            }
        }

        if publication.report.is_some() {
            let _ = write!(
                html,
                "<nav class=\"publication-links\" aria-label=\"Version links\"><a href=\"./disclosures/{id}\">JSON</a><a href=\"./disclosures/{id}/table\">Embeddable table</a><a href=\"./disclosures/{id}/jws\">Detached JWS</a></nav>"
            );
        }
    }
    if current_year.is_some() {
        html.push_str("</section>");
    }
    html.push_str("\n  </main>\n</body>\n</html>");
    html
}

fn render_report(html: &mut String, report: &UnsoldGoodsReport) {
    let table = annex_i_table(report);
    html.push_str("<table class=\"report-header\" aria-label=\"Disclosure header\"><tbody>");
    for field in [
        &table.header.entity_name,
        &table.header.identifier,
        &table.header.identifier_type,
        &table.header.disclosure_type,
        &table.header.financial_year_start,
        &table.header.financial_year_end,
    ] {
        let _ = write!(
            html,
            "<tr><th scope=\"row\">{}</th><td>{}</td></tr>",
            esc(&field.label),
            esc(&field.value)
        );
    }
    html.push_str("</tbody></table>");
    if !table.header.undertakings.is_empty() {
        html.push_str("<h3>Included undertakings</h3><ul>");
        for undertaking in &table.header.undertakings {
            let _ = write!(html, "<li>{}</li>", esc(undertaking));
        }
        html.push_str("</ul>");
    }

    let headers: Vec<_> = table
        .columns
        .iter()
        .map(|column| column.heading.clone())
        .collect();
    let rows: Vec<Vec<_>> = table
        .rows
        .iter()
        .map(|row| row.cells().into_iter().map(str::to_owned).collect())
        .collect();
    html.push_str(&disclosure_table(&headers, &rows));
    for field in [&table.measures_taken, &table.measures_planned] {
        let _ = write!(
            html,
            "<h3>{}</h3><p>{}</p>",
            esc(&field.label),
            esc(&field.value)
        );
    }
}

#[cfg(test)]
mod tests {
    use super::{DisclosurePagePublication, disclosure_page, disclosure_table};
    use chrono::NaiveDate;
    use dpp_domain::unsold_goods::FinancialYear;

    #[test]
    fn disclosure_table_escapes_core_cells() {
        let html = disclosure_table(
            &["Description".to_owned()],
            &[vec!["<script>alert(1)</script> & \"quoted\"".to_owned()]],
        );

        assert!(html.contains("<th scope=\"col\">Description</th>"));
        assert!(html.contains("&lt;script&gt;alert(1)&lt;/script&gt; &amp; &quot;quoted&quot;"));
        assert!(!html.contains("<script>"));
    }

    #[test]
    fn disclosure_page_shows_links_and_escapes_sustainability_urls() {
        let html = disclosure_page(&[DisclosurePagePublication {
            id: "00000000-0000-7000-8000-000000000001".to_owned(),
            financial_year: FinancialYear {
                start: NaiveDate::from_ymd_opt(2026, 1, 1).unwrap(),
                end: NaiveDate::from_ymd_opt(2026, 12, 31).unwrap(),
            },
            version: 1,
            published_on: NaiveDate::from_ymd_opt(2027, 1, 15).unwrap(),
            latest: true,
            report: None,
            sustainability_report_url: Some("https://example.test/report?x=\"<script>".to_owned()),
        }]);

        assert!(html.contains("Financial year 2026-01-01 to 2026-12-31"));
        assert!(html.contains("2027-01-15"));
        assert!(html.contains("&quot;&lt;script&gt;"));
        assert!(!html.contains("<script>"));
    }
}
