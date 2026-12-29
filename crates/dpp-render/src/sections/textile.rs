//! Textile product group HTML section, including the fibre-composition bar chart.

use crate::esc::esc;
use crate::fields::{f64_field, str_field};

pub(super) fn build_textile_section(p: &serde_json::Value) -> String {
    let sd = match p.get("productGroupData") {
        Some(v) => v,
        None => return String::new(),
    };

    let country = str_field(sd, "countryOfOrigin", "-");
    let care = str_field(sd, "careInstructions", "-");
    let chemical = str_field(sd, "chemicalComplianceStandard", "-");
    let recycled = f64_field(sd, "recycledContentPct", "-", |v| format!("{v:.1}%"));

    // Fibre composition bar
    let fibres: Vec<(&str, f64)> = sd
        .get("fibreComposition")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|e| {
                    let name = e.get("fibre")?.as_str()?;
                    let pct = e.get("pct")?.as_f64()?;
                    Some((name, pct))
                })
                .collect()
        })
        .unwrap_or_default();

    let fibre_bar = build_fibre_bar(&fibres);
    let fibre_legend = build_fibre_legend(&fibres);

    format!(
        r#"<h2>Textile Information</h2>
    <table aria-label="Textile data">
      <tr><th scope="row">Country of Manufacturing</th><td>{country}</td></tr>
      <tr><th scope="row">Care Instructions</th><td>{care}</td></tr>
      <tr><th scope="row">Chemical Compliance</th><td>{chemical}</td></tr>
      <tr><th scope="row">Recycled Content</th><td>{recycled}</td></tr>
      <tr>
        <th scope="row">Fibre Composition</th>
        <td>
          {fibre_bar}
          {fibre_legend}
        </td>
      </tr>
    </table>"#
    )
}

/// Palette of accessible colours for fibre composition segments.
const FIBRE_COLOURS: &[&str] = &[
    "#2563eb", "#16a34a", "#d97706", "#dc2626", "#7c3aed", "#0891b2", "#059669", "#b45309",
    "#9333ea", "#0284c7",
];

fn build_fibre_bar(fibres: &[(&str, f64)]) -> String {
    if fibres.is_empty() {
        return String::new();
    }
    let segs: String = fibres
        .iter()
        .enumerate()
        .map(|(i, (name, pct))| {
            let colour = FIBRE_COLOURS[i % FIBRE_COLOURS.len()];
            let name = esc(name);
            let label = if *pct >= 10.0 {
                format!("{pct:.0}%")
            } else {
                String::new()
            };
            format!(
                r#"<div class="fibre-seg" style="width:{pct:.1}%;background:{colour}" title="{name}: {pct:.1}%">{label}</div>"#
            )
        })
        .collect();
    // `role="img"` makes the bar one picture, so its label is all a screen reader
    // gets of it.
    let composition: Vec<String> = fibres
        .iter()
        .map(|(name, pct)| format!("{} {pct:.1}%", esc(name)))
        .collect();
    let composition = composition.join(", ");
    format!(
        r#"<div class="fibre-bar" role="img" aria-label="Fibre composition: {composition}">{segs}</div>"#
    )
}

fn build_fibre_legend(fibres: &[(&str, f64)]) -> String {
    if fibres.is_empty() {
        return String::new();
    }
    let items: String = fibres
        .iter()
        .enumerate()
        .map(|(i, (name, pct))| {
            let colour = FIBRE_COLOURS[i % FIBRE_COLOURS.len()];
            let name = esc(name);
            format!(
                r#"<span style="display:inline-flex;align-items:center;gap:.25rem;margin:.2rem .4rem 0 0;font-size:.75rem"><span style="display:inline-block;width:10px;height:10px;background:{colour};border-radius:2px;flex-shrink:0" aria-hidden="true"></span>{name} {pct:.1}%</span>"#
            )
        })
        .collect();
    format!(r#"<div style="margin-top:.4rem">{items}</div>"#)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn full_data_populates_all_fields() {
        let p = crate::sections::typed_fixture(serde_json::json!({
            "productGroup": "textile",
            "productIdentifier": { "scheme": "gs1", "gtin": "09506000134352" },
            "countryOfOrigin": "Germany",
            "careInstructions": "Machine wash cold",
            "chemicalComplianceStandard": "OEKO-TEX Standard 100",
            "recycledContentPct": 32.5,
            "fibreComposition": [
                { "fibre": "Organic Cotton", "pct": 80.0 },
                { "fibre": "Elastane", "pct": 20.0 },
            ],
        }));
        let html = build_textile_section(&p);
        assert!(html.contains("Germany"));
        assert!(html.contains("Machine wash cold"));
        assert!(html.contains("OEKO-TEX Standard 100"));
        assert!(html.contains("32.5%"));
        assert!(html.contains("Organic Cotton"));
        assert!(html.contains("Elastane"));
    }

    /// Each fibre is as wide as its share and has a colour of its own, and only a share
    /// with room for it carries its number.
    #[test]
    fn the_fibre_bar_and_its_legend_name_every_fibre_and_its_share() {
        let bar = build_fibre_bar(&[("Cotton", 90.0), ("Elastane", 10.0), ("Other", 9.4)]);
        for segment in [
            r##"style="width:90.0%;background:#2563eb" title="Cotton: 90.0%">90%</div>"##,
            r##"style="width:10.0%;background:#16a34a" title="Elastane: 10.0%">10%</div>"##,
            r##"style="width:9.4%;background:#d97706" title="Other: 9.4%"></div>"##,
        ] {
            assert!(bar.contains(segment), "{segment} is not in {bar}");
        }
        // The eleventh fibre starts the colours again.
        assert!(
            build_fibre_bar(&[("Wool", 9.0); 11])
                .ends_with(r##"background:#2563eb" title="Wool: 9.0%"></div></div>"##)
        );

        // The legend gives each its name, its share and the same colour.
        let legend = build_fibre_legend(&[("Cotton", 90.6), ("Elastane", 9.4)]);
        let (cotton, elastane) = legend.split_once("Cotton 90.6%").unwrap();
        assert!(cotton.contains("background:#2563eb"), "{legend}");
        assert!(elastane.contains("background:#16a34a"), "{legend}");
        assert!(elastane.contains("Elastane 9.4%"), "{legend}");
    }

    #[test]
    fn the_bar_s_label_names_each_fibre_and_its_share() {
        let bar = build_fibre_bar(&[("Organic Cotton", 80.0), ("Elastane \"X\"", 20.0)]);
        assert!(
            bar.contains(
                r#"aria-label="Fibre composition: Organic Cotton 80.0%, Elastane &quot;X&quot; 20.0%""#
            ),
            "{bar}"
        );
        assert_eq!(bar.matches("aria-label").count(), 1, "{bar}");
    }

    #[test]
    fn missing_fields_fall_back_to_dashes() {
        let p = serde_json::json!({"productGroupData": {}});
        let html = build_textile_section(&p);
        assert!(html.contains("Textile Information"));
        assert!(html.contains(">-<"));
    }

    #[test]
    fn absent_product_group_data_returns_empty_string() {
        let p = serde_json::json!({});
        assert_eq!(build_textile_section(&p), "");
    }

    /// The textile product group catalog (`dpp-core/crates/dpp-domain/product groups/textile.json`)
    /// marks `svhcSubstances`, `disassemblyInstructions` and `sparePartsAvailable` as
    /// professional-tier, not public. This section is expected to receive an
    /// already-redacted Public-tier view and performs no filtering of its own — but
    /// it also never names these fields, so even an unredacted passport renders
    /// none of them. Guards that property against a future edit that starts
    /// serializing `productGroupData` wholesale instead of field-by-field.
    #[test]
    fn professional_tier_fields_are_never_rendered() {
        let p = serde_json::json!({"productGroupData": {
            "countryOfOrigin": "Germany",
            "svhcSubstances": "MARKER_SVHC_SUBSTANCE",
            "disassemblyInstructions": "MARKER_DISASSEMBLY_INSTRUCTIONS",
            "sparePartsAvailable": "MARKER_SPARE_PARTS",
        }});
        let html = build_textile_section(&p);
        assert!(!html.contains("MARKER_SVHC_SUBSTANCE"), "leaked: {html}");
        assert!(
            !html.contains("MARKER_DISASSEMBLY_INSTRUCTIONS"),
            "leaked: {html}"
        );
        assert!(!html.contains("MARKER_SPARE_PARTS"), "leaked: {html}");
    }
}
