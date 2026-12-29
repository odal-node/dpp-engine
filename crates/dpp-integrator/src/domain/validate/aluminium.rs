//! Aluminium row validation.

use std::collections::HashMap;

use dpp_domain::{
    passport::ManufacturerInfo,
    product_group::{AluminiumData, AluminiumProductionRoute, ProductGroup, ProductGroupData},
};

use crate::domain::fields::{
    optional_carrier_serial, optional_commodity_code, optional_date, optional_f64, optional_str,
    parse_gtin, require_f64, require_str,
};
use crate::domain::request::{CreatePassportRequest, RowError};

use super::Column;

/// The columns this validator reads, in template order. Envelope columns
/// (`placedOnMarketDate`, `commodityCode`, `carrierSerial`) are appended by `columns_for`.
pub(super) const COLUMNS: &[Column] = &[
    Column::required("productName"),
    Column::required("gtin"),
    Column::optional("batchId"),
    Column::required("manufacturerName"),
    Column::required("manufacturerCountry"),
    Column::required("alloyGrade"),
    Column::required("productionRoute"),
    Column::required("co2ePerTonneKg"),
    Column::required("recycledContentPct"),
    Column::required("countryOfOrigin"),
    Column::optional("annualProductionTonnes"),
];

/// Validate a single aluminium row and convert it to a vault `CreatePassportRequest`.
///
/// Expected CSV columns: `productName`, `batchId` (opt), `manufacturerName`,
/// `manufacturerCountry`, `gtin`, `alloyGrade`, `productionRoute`,
/// `co2ePerTonneKg`, `recycledContentPct`, `countryOfOrigin`,
/// `annualProductionTonnes` (opt).
pub fn validate_aluminium_row(
    row: &HashMap<String, String>,
    row_num: usize,
) -> Result<CreatePassportRequest, Vec<RowError>> {
    let mut errors: Vec<RowError> = Vec::new();

    let product_name = require_str(row, "productName", row_num, &mut errors);
    let batch_id = optional_str(row, "batchId");
    let manufacturer_name = require_str(row, "manufacturerName", row_num, &mut errors);
    let manufacturer_country = require_str(row, "manufacturerCountry", row_num, &mut errors);
    let gtin_raw = require_str(row, "gtin", row_num, &mut errors);
    let gtin = parse_gtin(gtin_raw.as_deref(), row_num, &mut errors);
    let alloy_grade = require_str(row, "alloyGrade", row_num, &mut errors);
    let production_route_raw = require_str(row, "productionRoute", row_num, &mut errors);
    let co2e = require_f64(row, "co2ePerTonneKg", row_num, &mut errors);
    let recycled = require_f64(row, "recycledContentPct", row_num, &mut errors);
    let country_of_origin = require_str(row, "countryOfOrigin", row_num, &mut errors);
    let annual = optional_f64(row, "annualProductionTonnes", row_num, &mut errors);

    // Envelope-level, so every product group reads them from the same columns.
    let placed_on_market_date = optional_date(row, "placedOnMarketDate", row_num, &mut errors);
    let commodity_code = optional_commodity_code(row, "commodityCode", row_num, &mut errors);
    let carrier_serial = optional_carrier_serial(row, "carrierSerial", row_num, &mut errors);

    if !errors.is_empty() {
        return Err(errors);
    }

    let production_route: AluminiumProductionRoute =
        serde_json::from_value(serde_json::Value::String(
            production_route_raw.expect("field verified present by errors.is_empty() guard above"),
        ))
        .unwrap_or(AluminiumProductionRoute::Other);

    Ok(CreatePassportRequest {
        product_name: product_name
            .expect("field verified present by errors.is_empty() guard above"),
        product_group: Some(ProductGroup::Aluminium),
        manufacturer: ManufacturerInfo {
            name: manufacturer_name
                .expect("field verified present by errors.is_empty() guard above"),
            // This template collects a country and no postal address, so
            // `address` carries the country — as it did before `country`
            // existed. Kept populated because `address` is required and the
            // create route refuses an empty one; the gap is the template's, not
            // this mapping's. The country now also reaches the field that can
            // actually be checked against ISO 3166-1.
            address: manufacturer_country
                .clone()
                .expect("field verified present by errors.is_empty() guard above"),
            registered_trade_name: None,
            electronic_address: None,
            country: manufacturer_country,
            did_web_url: None,
            registered_trade_mark: None,
            website: None,
            email: None,
            telephone: None,
            identifier: None,
        },
        materials: None,
        co2e_per_unit: None,
        repairability_score: None,
        product_group_data: Some(ProductGroupData::Aluminium(AluminiumData {
            product_identifier: dpp_domain::identifier::ProductIdentifier::gs1(
                gtin.expect("field verified present by errors.is_empty() guard above"),
            ),
            alloy_grade: alloy_grade
                .expect("field verified present by errors.is_empty() guard above"),
            production_route,
            co2e_per_tonne_kg: co2e
                .expect("field verified present by errors.is_empty() guard above"),
            recycled_content_pct: recycled
                .expect("field verified present by errors.is_empty() guard above"),
            country_of_origin: country_of_origin
                .expect("field verified present by errors.is_empty() guard above"),
            annual_production_tonnes: annual,
        })),
        batch_id,
        schema_version: None,
        placed_on_market_date,
        commodity_code,
        carrier_serial,
        // An import creates originals, never replacements: a successor is
        // declared deliberately by whoever knows what it replaces.
        supersedes_id: None,
        // A CSV cannot express these: each carries a URI *and* a hash of the
        // referenced passport's public signature, and a hash cannot be authored
        // by hand — an invented one produces a link that fails verification.
        // Absent because the format cannot carry them, not by oversight.
        derived_from: Vec::new(),
        // Empty for the same reason `derived_from` above is. A CSV column
        // cannot express a cross-operator predecessor, and core's lineage rule
        // asks that a status be supported by a derivation edge — so an
        // imported `repurposed` would be exactly the defect that rule catches.
        life_status: None,
        // A row cannot state the law that makes the operator answerable, so the node's own
        // statement applies.
        responsibility: None,
        personal_data: Default::default(),
        component_refs: Vec::new(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_row_aluminium_returns_err() {
        assert!(validate_aluminium_row(&HashMap::new(), 1).is_err());
    }

    /// The placed-on-market date survives import.
    ///
    /// It was absent from the import request entirely while the vault's own
    /// create route accepted it, so the same product imported rather than posted
    /// got a passport that could not say which law governed it — and, since the
    /// applicable-instrument set is frozen at that moment, could not say what it
    /// was issued under either.
    #[test]
    fn placed_on_market_date_reaches_the_request() {
        let mut row = aluminium_row();
        row.insert("placedOnMarketDate".into(), "2027-02-18".into());
        let req = validate_aluminium_row(&row, 1).expect("valid aluminium row");
        assert_eq!(
            req.placed_on_market_date,
            Some(chrono::NaiveDate::from_ymd_opt(2027, 2, 18).expect("a real date"))
        );
    }

    /// A commodity code reaches the request, and a bad one names its row.
    ///
    /// The vault rejects an invalid code too, but its error cannot say which row
    /// of a thousand-line spreadsheet carried it — which leaves the operator to
    /// find it by hand.
    #[test]
    fn commodity_code_is_validated_here_so_the_error_names_a_row() {
        let mut row = aluminium_row();
        row.insert("commodityCode".into(), "76042100".into());
        let req = validate_aluminium_row(&row, 1).expect("valid aluminium row");
        assert_eq!(req.commodity_code.as_deref(), Some("76042100"));

        row.insert("commodityCode".into(), "not-a-code".into());
        let errors = validate_aluminium_row(&row, 12).expect_err("invalid code must be refused");
        assert!(
            errors
                .iter()
                .any(|e| e.field == "commodityCode" && e.row == 12),
            "expected a commodityCode error naming row 12, got {errors:?}"
        );
    }

    /// A CSV cannot carry a passport reference, and the import path says so
    /// rather than leaving the fields to be forgotten.
    ///
    /// Each reference carries a URI *and* a hash of the referenced passport's
    /// public signature. A hash cannot be authored in a spreadsheet, and an
    /// invented one produces a link that fails verification — so absent is the
    /// only honest value here.
    #[test]
    fn passport_references_are_absent_because_csv_cannot_express_them() {
        let req = validate_aluminium_row(&aluminium_row(), 1).expect("valid row");
        assert!(req.derived_from.is_empty());
        assert!(req.component_refs.is_empty());
    }

    /// Absent is a legitimate answer; unparseable is not.
    ///
    /// Ignoring a malformed date would import a passport whose governing law is
    /// unknown while looking exactly like one where the operator deliberately
    /// left the column blank.
    #[test]
    fn a_malformed_placed_on_market_date_is_refused_not_dropped() {
        let mut row = aluminium_row();
        row.insert("placedOnMarketDate".into(), "18/02/2027".into());
        let errors = validate_aluminium_row(&row, 7).expect_err("malformed date must be refused");
        assert!(
            errors
                .iter()
                .any(|e| e.field == "placedOnMarketDate" && e.row == 7),
            "expected a placedOnMarketDate error, got {errors:?}"
        );

        // An absent column stays absent, with no error.
        let req = validate_aluminium_row(&aluminium_row(), 1).expect("valid row");
        assert_eq!(req.placed_on_market_date, None);
    }

    /// A carrier serial reaches the request, and a bad one names its row.
    ///
    /// The vault refuses a serial GS1 would reject too, but its answer cannot say
    /// which row of a long spreadsheet carried it. A blank cell attributes
    /// nothing, so the carrier prints the default derived from the passport id.
    #[test]
    fn carrier_serial_is_validated_here_so_the_error_names_a_row() {
        let mut row = aluminium_row();
        row.insert("carrierSerial".into(), "  SN-2026-0001 ".into());
        let req = validate_aluminium_row(&row, 1).expect("valid aluminium row");
        assert_eq!(
            req.carrier_serial.as_deref(),
            Some("SN-2026-0001"),
            "stray whitespace around a cell is trimmed, not refused"
        );

        row.insert("carrierSerial".into(), "SN 2026".into());
        let errors =
            validate_aluminium_row(&row, 9).expect_err("a serial GS1 would reject is refused");
        assert!(
            errors.iter().any(|e| e.field == "carrierSerial"
                && e.row == 9
                && e.message.contains("outside GS1 CSET 82")),
            "expected a carrierSerial error naming row 9 and the rule, got {errors:?}"
        );

        row.insert("carrierSerial".into(), "   ".into());
        let req = validate_aluminium_row(&row, 1).expect("a blank cell is not an error");
        assert_eq!(req.carrier_serial, None, "blank attributes nothing");
    }

    fn aluminium_row() -> HashMap<String, String> {
        HashMap::from([
            ("productName".into(), "6xxx Extrusion".into()),
            ("manufacturerName".into(), "Sample Aluminium AS".into()),
            ("manufacturerCountry".into(), "NO".into()),
            ("gtin".into(), "09506000134352".into()),
            ("alloyGrade".into(), "6xxx".into()),
            ("productionRoute".into(), "secondary-recycled".into()),
            ("co2ePerTonneKg".into(), "2.1".into()),
            ("recycledContentPct".into(), "75.0".into()),
            ("countryOfOrigin".into(), "NO".into()),
        ])
    }

    #[test]
    fn valid_aluminium_row_produces_request() {
        let row = aluminium_row();
        let req = validate_aluminium_row(&row, 1).expect("valid aluminium row");
        assert_eq!(req.product_group, Some(ProductGroup::Aluminium));
        // The country column reaches the field that can be checked against
        // ISO 3166-1, and still backs `address`, which this template has nothing
        // better to put in.
        assert_eq!(req.manufacturer.country.as_deref(), Some("NO"));
        assert_eq!(req.manufacturer.address, "NO");
        match req.product_group_data.unwrap() {
            ProductGroupData::Aluminium(d) => {
                assert_eq!(d.recycled_content_pct, 75.0);
                assert!(matches!(
                    d.production_route,
                    AluminiumProductionRoute::SecondaryRecycled
                ));
            }
            _ => panic!("expected aluminium product_group data"),
        }
    }
}
