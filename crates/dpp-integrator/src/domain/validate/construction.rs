//! Construction-product row validation.

use std::collections::HashMap;

use dpp_domain::{
    passport::ManufacturerInfo,
    product_group::{ConstructionData, ProductGroup, ProductGroupData},
};

use crate::domain::fields::{
    optional_bool, optional_carrier_serial, optional_commodity_code, optional_date, optional_f64,
    optional_str, parse_gtin, require_f64, require_str,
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
    Column::required("productFamily"),
    Column::required("countryOfOrigin"),
    Column::required("co2ePerFunctionalUnitKg"),
    Column::required("functionalUnit"),
    Column::optional("recycledContentPct"),
    Column::optional("epdUrl"),
    Column::optional("ceMarking"),
];

/// Validate a single construction-product row and convert it to a vault
/// `CreatePassportRequest`.
///
/// `functionalUnit` is required alongside `co2ePerFunctionalUnitKg` because the
/// figure is meaningless without it: 620 kg CO2e per tonne of cement and per
/// cubic metre of concrete are different claims, and a number whose unit is
/// implied is a number a reader has to guess at.
pub fn validate_construction_row(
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
    let product_family = require_str(row, "productFamily", row_num, &mut errors);
    let country_of_origin = require_str(row, "countryOfOrigin", row_num, &mut errors);
    let co2e = require_f64(row, "co2ePerFunctionalUnitKg", row_num, &mut errors);
    let functional_unit = require_str(row, "functionalUnit", row_num, &mut errors);
    let recycled = optional_f64(row, "recycledContentPct", row_num, &mut errors);
    let epd_url = optional_str(row, "epdUrl");
    let ce_marking = optional_bool(row, "ceMarking", row_num, &mut errors);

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
        product_group: Some(ProductGroup::Construction),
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
        product_group_data: Some(ProductGroupData::Construction(ConstructionData {
            product_identifier: dpp_domain::identifier::ProductIdentifier::gs1(
                gtin.expect("field verified present by errors.is_empty() guard above"),
            ),
            product_family: product_family
                .expect("field verified present by errors.is_empty() guard above"),
            country_of_origin: country_of_origin
                .expect("field verified present by errors.is_empty() guard above"),
            co2e_per_functional_unit_kg: co2e
                .expect("field verified present by errors.is_empty() guard above"),
            functional_unit: functional_unit
                .expect("field verified present by errors.is_empty() guard above"),
            recycled_content_pct: recycled,
            epd_url,
            ce_marking,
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
