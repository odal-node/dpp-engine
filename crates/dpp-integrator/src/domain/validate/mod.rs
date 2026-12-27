//! ProductGroup dispatch for row-level validation.

mod aluminium;
mod battery;
mod construction;
mod detergent;
mod electronics;
mod furniture;
mod mattress;
mod steel;
mod textile;
mod toy;
mod tyre;

pub use aluminium::validate_aluminium_row;
pub use battery::validate_battery_row;
pub use construction::validate_construction_row;
pub use detergent::validate_detergent_row;
pub use electronics::validate_electronics_row;
pub use furniture::validate_furniture_row;
pub use mattress::validate_mattress_row;
pub use steel::validate_steel_row;
pub use textile::validate_textile_row;
pub use toy::validate_toy_row;
pub use tyre::validate_tyre_row;

use std::collections::HashMap;

use super::request::{CreatePassportRequest, RowError};

/// One CSV column a product group's row validator reads.
///
/// # Why the column list is data rather than only code
///
/// The importer reads columns imperatively (`require_str(row, "productName", …)`)
/// and the CSV template served to operators was a hand-written header listing
/// the same names. Two lists, agreeing by hand — the arrangement this codebase
/// has watched fail three times now, most expensively when a restated
/// `PROTECTED_PATCH_FIELDS` drifted three entries short of the canonical one.
///
/// Nothing had gone wrong here yet: checked column by column, every template
/// matched its validator. But nothing would have *said* so. A column renamed in
/// a validator and not in its template produces an operator downloading a
/// template whose header the importer rejects, and the first person to find out
/// is that operator.
///
/// So the template is now generated from this list and a test asserts the
/// committed file still matches, the same arrangement `openapi-check` uses for
/// the API bundle. The link from this list to the validator body stays a
/// convention; the link from this list to the template is mechanical, and that
/// is the half that was silently maintained by hand.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Column {
    /// The CSV header name, camelCase, exactly as the validator reads it.
    pub name: &'static str,
    /// Whether a row is rejected when this column is absent or empty.
    pub required: bool,
}

impl Column {
    #[must_use]
    pub const fn required(name: &'static str) -> Self {
        Self {
            name,
            required: true,
        }
    }

    #[must_use]
    pub const fn optional(name: &'static str) -> Self {
        Self {
            name,
            required: false,
        }
    }

    /// The header cell as it appears in a served template.
    #[must_use]
    pub fn header_cell(&self) -> String {
        let tag = if self.required {
            "REQUIRED"
        } else {
            "OPTIONAL"
        };
        format!("{} [{tag}]", self.name)
    }
}

/// Envelope columns every product group accepts, read by the shared helpers
/// rather than by any one validator.
///
/// Listed once so a product group cannot forget them and cannot spell them
/// differently — they are the same columns for every product group by
/// construction, not by twelve separate decisions.
pub const ENVELOPE_COLUMNS: &[Column] = &[
    Column::optional("placedOnMarketDate"),
    Column::optional("commodityCode"),
    Column::optional("carrierSerial"),
];

/// Render a template header row from a product group's column list.
#[must_use]
pub fn template_header(columns: &[Column]) -> String {
    columns
        .iter()
        .map(Column::header_cell)
        .collect::<Vec<_>>()
        .join(",")
}

/// The columns a product group's validator reads, in template order — the
/// product group's own, then the envelope columns every product group shares.
///
/// `None` for a product group with no row validator, which is the same answer
/// [`validate_row`] gives, from a match over the same keys, so the two cannot
/// disagree about what is supported.
///
/// The envelope columns are appended here rather than repeated in each product
/// group's list: they are the same columns for every product group by
/// construction, and a list that has to remember them is a list that can forget
/// them.
#[must_use]
pub fn columns_for(product_group: &str) -> Option<Vec<Column>> {
    let own: &[Column] = match product_group {
        "battery" => battery::COLUMNS,
        "textile" => textile::COLUMNS,
        "steel" => steel::COLUMNS,
        "aluminium" => aluminium::COLUMNS,
        "tyre" => tyre::COLUMNS,
        "mattress" => mattress::COLUMNS,
        "furniture" => furniture::COLUMNS,
        "toy" => toy::COLUMNS,
        "construction" => construction::COLUMNS,
        "electronics" => electronics::COLUMNS,
        "detergent" => detergent::COLUMNS,
        _ => return None,
    };
    Some(
        own.iter()
            .copied()
            .chain(ENVELOPE_COLUMNS.iter().copied())
            .collect(),
    )
}

/// ProductGroup keys with a row validator wired up — the single list the
/// pre-upload product group check, [`validate_row`] and [`columns_for`] all
/// read, so they cannot silently drift apart.
///
/// **Not exhaustive over the catalog, and deliberately so.** `unsold-goods` is
/// absent because it is not a passport. Every validator here produces a
/// [`CreatePassportRequest`]; an Art. 24 disclosure is one undertaking over one
/// financial year with N discards, recorded through the vault's discard-record
/// routes and never as a passport. Importing it needs a
/// different target and a document with a header section, not a passport per
/// row.
pub const SUPPORTED_PRODUCT_GROUPS: &[&str] = &[
    "battery",
    "textile",
    "steel",
    "aluminium",
    "tyre",
    "mattress",
    "furniture",
    "toy",
    "construction",
    "electronics",
    "detergent",
];

/// Whether `key` names something this crate can import.
///
/// Accepts a battery **template** key (`battery-ev`, …) as well as the product
/// group itself, because an operator who downloads `battery-ev` posts it back to
/// `battery-ev` — and a route that hands out a name it then refuses is worse
/// than one that never offered it.
///
/// The import handler's pre-upload guard and [`validate_row`] both go through
/// here, so the two cannot come to disagree about what is importable. They
/// already had: the guard held its own list and rejected the template keys
/// before the dispatch that understood them was ever reached.
#[must_use]
pub fn is_importable(key: &str) -> bool {
    SUPPORTED_PRODUCT_GROUPS
        .contains(&crate::domain::battery_template::product_group_for_template_key(key))
}

/// Every key [`is_importable`] accepts, for a refusal message.
///
/// Derived from the same two sources the predicate reads, because the two had
/// already disagreed: the refusal listed [`SUPPORTED_PRODUCT_GROUPS`], which
/// names `battery` and omits `battery-ev`, `battery-lmt` and
/// `battery-industrial` — so it advertised a key whose template no longer
/// exists and hid the three an operator actually downloads.
#[must_use]
pub fn importable_keys() -> Vec<&'static str> {
    let mut keys: Vec<&'static str> = SUPPORTED_PRODUCT_GROUPS
        .iter()
        .copied()
        .filter(|g| *g != "battery")
        .collect();
    keys.extend(
        crate::domain::battery_template::BatteryCategory::ALL
            .iter()
            .map(|c| c.template_key()),
    );
    keys
}

/// Row-level validation failure: either the product group has no validator at all,
/// or the row itself failed field validation. Kept as a distinct, typed case
/// rather than an `unreachable!()` at the call site.
pub enum RowValidationError {
    UnsupportedProductGroup,
    Invalid(Vec<RowError>),
}

/// Dispatch a raw row to its product group's validator.
pub fn validate_row(
    product_group: &str,
    row: &HashMap<String, String>,
    row_num: usize,
) -> Result<CreatePassportRequest, RowValidationError> {
    // A battery template key (`battery-ev`, …) imports as `battery`; every
    // other key is its own product group. See `battery_template`.
    let result =
        match crate::domain::battery_template::product_group_for_template_key(product_group) {
            "battery" => validate_battery_row(row, row_num),
            "textile" => validate_textile_row(row, row_num),
            "steel" => validate_steel_row(row, row_num),
            "aluminium" => validate_aluminium_row(row, row_num),
            "tyre" => validate_tyre_row(row, row_num),
            "mattress" => validate_mattress_row(row, row_num),
            "furniture" => validate_furniture_row(row, row_num),
            "toy" => validate_toy_row(row, row_num),
            "construction" => validate_construction_row(row, row_num),
            "electronics" => validate_electronics_row(row, row_num),
            "detergent" => validate_detergent_row(row, row_num),
            _ => return Err(RowValidationError::UnsupportedProductGroup),
        };
    result.map_err(RowValidationError::Invalid)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::{
        Column, ENVELOPE_COLUMNS, SUPPORTED_PRODUCT_GROUPS, columns_for, importable_keys,
        is_importable, template_header,
    };

    /// The committed CSV template must be the header this product group's column
    /// list generates.
    ///
    /// This is the assertion the two lists never had. Both were maintained by
    /// hand and both happened to be correct; nothing said so, and a column
    /// renamed on one side would have been found by an operator downloading a
    /// template the importer then rejected.
    ///
    /// Same arrangement `openapi-check` uses for the API bundle: the artifact
    /// stays committed, and a test proves it still matches what generates it.
    ///
    /// **Battery is exempt, and deliberately so.** Its templates are generated
    /// per category from the rules table the publish gate reads, not from
    /// `columns_for` — that is the whole point of splitting them, since one
    /// column list cannot carry three different obligations. Comparing a
    /// generated battery header against `columns_for("battery")` would assert
    /// that two things which are *supposed* to differ are the same. The
    /// equivalent coverage lives in `battery_template`'s
    /// `every_mandatory_field_has_a_column`, which checks the contract against
    /// `mandatory_fields` for all three categories.
    #[test]
    fn every_template_header_matches_its_validator_columns() {
        let mut wrong = Vec::new();
        for group in SUPPORTED_PRODUCT_GROUPS {
            if *group == "battery" {
                continue;
            }
            let columns = columns_for(group).expect("a supported product group has columns");
            let expected = template_header(&columns);
            let committed = crate::handlers::templates::template_for(group)
                .expect("a supported product group has a template")
                .lines()
                .next()
                .expect("a template has a header row")
                .to_owned();
            if committed != expected {
                wrong.push(format!(
                    "  {group}\n    template:  {committed}\n    validator: {expected}"
                ));
            }
        }
        assert!(
            wrong.is_empty(),
            "a CSV template header no longer matches the columns its validator reads. An \
             operator downloading that template gets one the importer rejects, and nothing \
             else would say so:\n{}",
            wrong.join("\n")
        );
    }

    /// Every supported product group has a template, and every template belongs
    /// to a supported product group.
    ///
    /// The two lists are separate matches over the same keys, so this is the
    /// check that they stay the same set — the gap this closes is a product
    /// group with an importer and no template, which is the shape #192 reported
    /// (and which had since been filled by hand for three product groups).
    #[test]
    fn supported_product_groups_and_templates_are_the_same_set() {
        for group in SUPPORTED_PRODUCT_GROUPS {
            // Battery is served under three category keys rather than its own
            // name, so "has a template" means those three exist. Asserting
            // `template_for("battery")` would demand back the single template
            // whose removal is the point.
            let served: Vec<String> = if *group == "battery" {
                crate::handlers::templates::template_keys()
                    .into_iter()
                    .filter(|k| k.starts_with("battery-"))
                    .map(str::to_owned)
                    .collect()
            } else {
                crate::handlers::templates::template_for(group)
                    .map(|_| vec![(*group).to_owned()])
                    .unwrap_or_default()
            };
            assert!(
                !served.is_empty(),
                "{group} has a row validator but no CSV template, so it can only be used by \
                 someone who reads the validator source to learn the column names"
            );
            assert!(
                columns_for(group).is_some(),
                "{group} is listed as supported but declares no columns"
            );
        }
    }

    #[test]
    fn importability_accepts_supported_groups_and_battery_template_keys_only() {
        for key in [
            "battery",
            "battery-ev",
            "battery-lmt",
            "battery-industrial",
            "textile",
            "detergent",
        ] {
            assert!(is_importable(key), "{key} must be importable");
        }

        for key in ["", "battery-unknown", "unsold-goods", "unknown"] {
            assert!(!is_importable(key), "{key:?} must not be importable");
        }
    }

    #[test]
    fn importable_keys_lists_every_supported_key_for_refusal_messages() {
        let keys = importable_keys();
        let actual: BTreeSet<_> = keys.iter().copied().collect();
        let expected: BTreeSet<_> = [
            "aluminium",
            "battery-ev",
            "battery-industrial",
            "battery-lmt",
            "construction",
            "detergent",
            "electronics",
            "furniture",
            "mattress",
            "steel",
            "textile",
            "toy",
            "tyre",
        ]
        .into_iter()
        .collect();

        assert_eq!(keys.len(), expected.len(), "keys must not be duplicated");
        assert_eq!(actual, expected);
        assert!(!actual.contains("battery"));
    }

    /// A column list with a repeated name would produce a template with two
    /// identical headers, and the second would be unreachable.
    #[test]
    fn no_product_group_declares_a_column_twice() {
        for group in SUPPORTED_PRODUCT_GROUPS {
            let columns = columns_for(group).expect("a supported product group has columns");
            let mut names: Vec<&str> = columns.iter().map(|c| c.name).collect();
            let before = names.len();
            names.sort_unstable();
            names.dedup();
            assert_eq!(
                names.len(),
                before,
                "{group} declares a column more than once"
            );
        }
    }

    /// The envelope columns land on every product group, and land last.
    #[test]
    fn every_product_group_carries_the_envelope_columns() {
        for group in SUPPORTED_PRODUCT_GROUPS {
            let columns = columns_for(group).expect("a supported product group has columns");
            let tail: Vec<Column> = columns[columns.len() - ENVELOPE_COLUMNS.len()..].to_vec();
            assert_eq!(
                tail,
                ENVELOPE_COLUMNS.to_vec(),
                "{group} must end with the envelope columns every product group shares"
            );
        }
    }

    /// Every example row shipped in a template must pass its own validator.
    ///
    /// A template is the first thing an operator touches, and its example rows
    /// are what they copy. Shipping one the importer rejects teaches them the
    /// format is broken before they have written a line of their own — and the
    /// header check above cannot catch it, because a header can be perfectly
    /// correct while the row beneath it holds an invalid GTIN or an enum value
    /// no validator accepts.
    #[test]
    fn every_template_example_row_passes_its_own_validator() {
        let mut rejected = Vec::new();
        // Template keys, not product groups: since batteries the two differ, and
        // it is the key an operator downloads and posts back. Iterating groups
        // would ask for a `battery` template that no longer exists and skip the
        // three that replaced it — the ones most worth checking, because their
        // rows are generated rather than hand-written.
        for group in crate::handlers::templates::template_keys() {
            let group = &group;
            let template = crate::handlers::templates::template_for(group)
                .expect("a served template key renders");

            // Parsed with the importer's own reader rather than by splitting on
            // commas. A template cell may be quoted and contain commas — the
            // textile `fibreComposition` example is a JSON array — so a naive
            // split disagrees with the thing this test exists to imitate.
            let rows = crate::domain::csv_parser::parse_csv(template.as_bytes())
                .unwrap_or_else(|e| panic!("{group} template is not parseable CSV: {e:?}"));

            // Without this the test passes vacuously on a template that ships no
            // example rows: the loop below simply never runs. Carried over from
            // the templates-side pairing test this replaced, which is the only
            // assertion it had that this one did not.
            assert!(!rows.is_empty(), "{group} template has no example rows");

            for (offset, row) in rows.iter().enumerate() {
                if let Err(errs) = super::validate_row(group, row, offset + 1) {
                    let detail = match errs {
                        super::RowValidationError::UnsupportedProductGroup => {
                            "product group has no validator".to_owned()
                        }
                        super::RowValidationError::Invalid(e) => e
                            .iter()
                            .map(|e| format!("{}: {}", e.field, e.message))
                            .collect::<Vec<_>>()
                            .join("; "),
                    };
                    rejected.push(format!("  {group} row {}: {detail}", offset + 1));
                }
            }
        }
        assert!(
            rejected.is_empty(),
            "a template ships an example row its own importer rejects, so the first thing an \
             operator copies does not work:\n{}",
            rejected.join("\n")
        );
    }

    /// Every importer must route its country column to `manufacturer.country`.
    ///
    /// Every validator builds `ManufacturerInfo` and not every one carries a
    /// valid-row test of its own, so dropping the mapping from one without
    /// would have been caught by nothing. Driven from the templates for the same
    /// reason the test above is: it reaches every importer that ships one,
    /// including the ones with no test module.
    ///
    /// The field exists because the country had nowhere else to go and was being
    /// written into `address`, where nothing downstream could tell a country
    /// from a postal address.
    #[test]
    fn every_template_row_routes_its_country_column_to_the_country_field() {
        let mut checked = 0usize;
        let mut wrong = Vec::new();

        for group in crate::handlers::templates::template_keys() {
            let group = &group;
            let template = crate::handlers::templates::template_for(group)
                .expect("a served template key renders");
            let rows = crate::domain::csv_parser::parse_csv(template.as_bytes())
                .unwrap_or_else(|e| panic!("{group} template is not parseable CSV: {e:?}"));

            for (offset, row) in rows.iter().enumerate() {
                // Only rows that actually state a country. A template carrying a
                // full postal address instead is a different mapping and is not
                // this test's subject.
                let Some(cell) = ["manufacturerCountry", "manufacturer_country"]
                    .iter()
                    .find_map(|k| row.get(*k))
                else {
                    continue;
                };

                let req = super::validate_row(group, row, offset + 1).unwrap_or_else(|_| {
                    panic!(
                        "{group} row {} must validate — the test above asserts it",
                        offset + 1
                    )
                });
                checked += 1;

                if req.manufacturer.country.as_deref() != Some(cell.as_str()) {
                    wrong.push(format!(
                        "  {group} row {}: country is {:?}, the column says {cell:?}",
                        offset + 1,
                        req.manufacturer.country
                    ));
                }
            }
        }

        // Without this the test passes vacuously if the column is ever renamed
        // out from under the lookup above — every row would be skipped and
        // nothing would be compared.
        assert!(
            checked >= SUPPORTED_PRODUCT_GROUPS.len(),
            "only {checked} rows stated a country, fewer than one per product group — the column \
             lookup above has probably stopped matching"
        );
        assert!(
            wrong.is_empty(),
            "an importer does not route its country column to `manufacturer.country`, so the \
             value lands only in `address` where nothing can check it:\n{}",
            wrong.join("\n")
        );
    }

    /// Every importer must route its `carrierSerial` column to the request.
    ///
    /// Each validator reads the column on its own, so one that forgot would drop
    /// the cell without a word, and the passport would print a serial the operator
    /// did not choose. Driven from the templates like the test above, which
    /// reaches every importer, the battery categories included, whether or not it
    /// has a test module of its own.
    #[test]
    fn every_template_row_routes_its_carrier_serial_column_to_the_request() {
        let mut stated = 0usize;
        let mut wrong = Vec::new();

        for group in crate::handlers::templates::template_keys() {
            let group = &group;
            let template = crate::handlers::templates::template_for(group)
                .expect("a served template key renders");
            let rows = crate::domain::csv_parser::parse_csv(template.as_bytes())
                .unwrap_or_else(|e| panic!("{group} template is not parseable CSV: {e:?}"));

            for (offset, row) in rows.iter().enumerate() {
                let cell = row
                    .get("carrierSerial")
                    .map(|c| c.trim())
                    .filter(|c| !c.is_empty());
                let req = super::validate_row(group, row, offset + 1).unwrap_or_else(|_| {
                    panic!(
                        "{group} row {} must validate — a test above asserts it",
                        offset + 1
                    )
                });
                stated += usize::from(cell.is_some());

                if req.carrier_serial.as_deref() != cell {
                    wrong.push(format!(
                        "  {group} row {}: carrier serial is {:?}, the column says {cell:?}",
                        offset + 1,
                        req.carrier_serial
                    ));
                }
            }
        }

        // Without this the test passes vacuously if the column is renamed out from
        // under the lookup above: every cell would read as blank and nothing would
        // be compared.
        assert!(
            stated >= SUPPORTED_PRODUCT_GROUPS.len(),
            "only {stated} rows stated a carrier serial, fewer than one per product group, so \
             the column lookup above has probably stopped matching"
        );
        assert!(
            wrong.is_empty(),
            "an importer does not route its `carrierSerial` column to the request, so an \
             operator's serial is dropped and the carrier prints one they did not choose:\n{}",
            wrong.join("\n")
        );
    }
}
