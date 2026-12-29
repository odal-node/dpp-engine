//! Tyre row validation.

use std::collections::HashMap;

use dpp_domain::{
    passport::ManufacturerInfo,
    product_group::{ProductGroup, ProductGroupData, TyreData},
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
    Column::required("tyreClass"),
    Column::required("fuelEfficiencyClass"),
    Column::required("wetGripClass"),
    Column::required("externalRollingNoiseDb"),
    Column::optional("noisePerformanceClass"),
    Column::optional("rollingResistanceNPerKn"),
    Column::optional("recycledRubberPct"),
    Column::optional("co2ePerTyreKg"),
];

/// Validate a single tyre row and convert it to a vault `CreatePassportRequest`.
///
/// Expected CSV columns: `productName`, `batchId` (opt), `manufacturerName`,
/// `manufacturerCountry`, `gtin`, `tyreClass`, `fuelEfficiencyClass`,
/// `wetGripClass`, `externalRollingNoiseDb`,
/// `noisePerformanceClass` (opt), `rollingResistanceNPerKn` (opt),
/// `recycledRubberPct` (opt), `co2ePerTyreKg` (opt).
pub fn validate_tyre_row(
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
    let tyre_class = require_str(row, "tyreClass", row_num, &mut errors);
    let fuel_class = require_str(row, "fuelEfficiencyClass", row_num, &mut errors);
    let wet_class = require_str(row, "wetGripClass", row_num, &mut errors);
    let noise_db = require_f64(row, "externalRollingNoiseDb", row_num, &mut errors);
    let noise_class = optional_str(row, "noisePerformanceClass");
    let rolling_res = optional_f64(row, "rollingResistanceNPerKn", row_num, &mut errors);
    let recycled_rubber = optional_f64(row, "recycledRubberPct", row_num, &mut errors);
    let co2e = optional_f64(row, "co2ePerTyreKg", row_num, &mut errors);

    // Envelope-level, so every product group reads them from the same columns.
    let placed_on_market_date = optional_date(row, "placedOnMarketDate", row_num, &mut errors);
    let commodity_code = optional_commodity_code(row, "commodityCode", row_num, &mut errors);
    let carrier_serial = optional_carrier_serial(row, "carrierSerial", row_num, &mut errors);

    if !errors.is_empty() {
        return Err(errors);
    }

    Ok(CreatePassportRequest {
        product_name: product_name
            .expect("field verified present by errors.is_empty() guard above"),
        product_group: Some(ProductGroup::Tyre),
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
        co2e_per_unit: co2e,
        repairability_score: None,
        product_group_data: Some(ProductGroupData::Tyre(TyreData {
            product_identifier: dpp_domain::identifier::ProductIdentifier::gs1(
                gtin.expect("field verified present by errors.is_empty() guard above"),
            ),
            tyre_class: tyre_class
                .expect("field verified present by errors.is_empty() guard above"),
            fuel_efficiency_class: fuel_class
                .expect("field verified present by errors.is_empty() guard above"),
            wet_grip_class: wet_class
                .expect("field verified present by errors.is_empty() guard above"),
            external_rolling_noise_db: noise_db
                .expect("field verified present by errors.is_empty() guard above"),
            noise_performance_class: noise_class,
            rolling_resistance_n_per_kn: rolling_res,
            recycled_rubber_pct: recycled_rubber,
            co2e_per_tyre_kg: co2e,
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
    fn empty_row_tyre_returns_err() {
        assert!(validate_tyre_row(&HashMap::new(), 1).is_err());
    }

    fn tyre_row() -> HashMap<String, String> {
        HashMap::from([
            ("productName".into(), "Summer Tyre 205/55R16".into()),
            ("manufacturerName".into(), "Sample Reifen GmbH".into()),
            ("manufacturerCountry".into(), "DE".into()),
            ("gtin".into(), "09506000134352".into()),
            ("tyreClass".into(), "C1".into()),
            ("fuelEfficiencyClass".into(), "B".into()),
            ("wetGripClass".into(), "A".into()),
            ("externalRollingNoiseDb".into(), "68.0".into()),
        ])
    }

    #[test]
    fn valid_tyre_row_produces_request() {
        let row = tyre_row();
        let req = validate_tyre_row(&row, 1).expect("valid tyre row");
        assert_eq!(req.product_group, Some(ProductGroup::Tyre));
        assert_eq!(req.manufacturer.country.as_deref(), Some("DE"));
        assert_eq!(req.manufacturer.address, "DE");
        match req.product_group_data.unwrap() {
            ProductGroupData::Tyre(d) => {
                assert_eq!(d.tyre_class, "C1");
                assert_eq!(d.external_rolling_noise_db, 68.0);
            }
            _ => panic!("expected tyre product_group data"),
        }
    }
}
