//! `GET /api/v1/templates/{product group}` — serve the canonical CSV import template for a product group.

use axum::{
    extract::{FromRequestParts, Path, Query},
    http::{HeaderMap, StatusCode, header, request::Parts},
    response::{IntoResponse, Response},
};
use dpp_common::http_problem;
use serde::{Deserialize, Serialize};
use std::borrow::Cow;

use crate::domain::battery_template::{self, BatteryCategory};

/// Where a template's bytes come from.
///
/// Two kinds, because the battery templates cannot be files. What a battery owes
/// is decided **per category** by `dpp_rules`, and a committed CSV drifts the
/// moment that table moves — which is exactly how a fifteen-column battery
/// template survived the arrival of the publish-time content gate and went on
/// producing drafts that could never be published. A generated one is derived
/// from the same table the gate reads, so the two cannot disagree.
enum Source {
    /// A CSV committed under `templates/`, embedded at compile time.
    Embedded(&'static str),
    /// Rendered from the battery column contract for one category.
    Generated(BatteryCategory),
}

impl Source {
    fn render(&self) -> Cow<'static, str> {
        match self {
            Self::Embedded(csv) => Cow::Borrowed(*csv),
            Self::Generated(category) => Cow::Owned(battery_template::render_csv(*category)),
        }
    }
}

/// One table, because this list had three homes and they disagreed: a `match`,
/// a hand-written "Valid values:" sentence inside its own 404, and the API
/// description (which named two of the five). Lookup, refusal message and the
/// golden-pairing test all read from here, so adding a template is one edit and
/// none of the three can go stale.
///
/// `battery` is deliberately **absent**. It served a fifteen-column template
/// whose own example rows imported fine and then failed publish on around forty
/// missing mandatory data points, because a battery's obligation depends on its
/// category and one file cannot carry three different ones. The three
/// category-specific keys replace it; the 404 below names them.
struct Template {
    /// The path segment this template is served under.
    key: &'static str,
    source: Source,
    filename: &'static str,
}

fn templates() -> Vec<Template> {
    let mut out = vec![
        Template {
            key: "textile",
            source: Source::Embedded(include_str!("../../templates/textile-v1.csv")),
            filename: "odal-textile-template.csv",
        },
        Template {
            key: "steel",
            source: Source::Embedded(include_str!("../../templates/steel-v1.csv")),
            filename: "odal-steel-template.csv",
        },
        Template {
            key: "aluminium",
            source: Source::Embedded(include_str!("../../templates/aluminium-v1.csv")),
            filename: "odal-aluminium-template.csv",
        },
        Template {
            key: "tyre",
            source: Source::Embedded(include_str!("../../templates/tyre-v1.csv")),
            filename: "odal-tyre-template.csv",
        },
        Template {
            key: "mattress",
            source: Source::Embedded(include_str!("../../templates/mattress-v1.csv")),
            filename: "odal-mattress-template.csv",
        },
        Template {
            key: "furniture",
            source: Source::Embedded(include_str!("../../templates/furniture-v1.csv")),
            filename: "odal-furniture-template.csv",
        },
        Template {
            key: "toy",
            source: Source::Embedded(include_str!("../../templates/toy-v1.csv")),
            filename: "odal-toy-template.csv",
        },
        Template {
            key: "construction",
            source: Source::Embedded(include_str!("../../templates/construction-v1.csv")),
            filename: "odal-construction-template.csv",
        },
        Template {
            key: "electronics",
            source: Source::Embedded(include_str!("../../templates/electronics-v1.csv")),
            filename: "odal-electronics-template.csv",
        },
        Template {
            key: "detergent",
            source: Source::Embedded(include_str!("../../templates/detergent-v1.csv")),
            filename: "odal-detergent-template.csv",
        },
    ];
    // Derived from the category list rather than written out, so a category
    // added to the contract gets a route without anyone remembering to add one.
    for category in BatteryCategory::ALL {
        out.push(Template {
            key: category.template_key(),
            source: Source::Generated(*category),
            filename: match category {
                BatteryCategory::Ev => "odal-battery-ev-template.csv",
                BatteryCategory::Lmt => "odal-battery-lmt-template.csv",
                BatteryCategory::Industrial => "odal-battery-industrial-template.csv",
            },
        });
    }
    out
}

/// The product groups this endpoint serves, for the refusal message. Derived,
/// never restated.
fn served_keys() -> String {
    templates()
        .iter()
        .map(|t| t.key)
        .collect::<Vec<_>>()
        .join(", ")
}

/// The CSV template served under `key`, or `None` if nothing is served there.
///
/// Separate from the handler so the drift tests in `domain::validate` can read
/// what an operator would actually download. A template nobody can read from a
/// test is a template nothing can check.
///
/// Takes a **template key**, not a product group — since batteries these are no
/// longer the same thing. `battery-ev` is a key; `battery` is a product group
/// and is served by nothing. Reads [`templates()`] rather than carrying its own
/// lookup, because that list previously had three homes that disagreed and a
/// second lookup beside it would re-create the problem.
///
/// Returns `Cow` because half the templates are committed files borrowed at
/// compile time and half are rendered per call.
#[must_use]
pub fn template_for(key: &str) -> Option<Cow<'static, str>> {
    templates()
        .iter()
        .find(|t| t.key == key)
        .map(|t| t.source.render())
}

/// Every key this endpoint serves, for tests that need to walk the real set.
#[must_use]
pub fn template_keys() -> Vec<&'static str> {
    templates().iter().map(|t| t.key).collect()
}

/// Query parameters for the template download endpoint.
#[derive(Debug, Deserialize, Serialize)]
pub struct TemplateQuery {
    /// Requested format. Accepts `"csv"` (default); other formats return 406.
    pub format: Option<String>,
}

impl<S> FromRequestParts<S> for TemplateQuery
where
    S: Send + Sync,
{
    type Rejection = Response;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        match Query::<Self>::from_request_parts(parts, state).await {
            Ok(Query(query)) => Ok(query),
            Err(rejection) => Err(http_problem::bad_request(rejection.body_text()).into_response()),
        }
    }
}

/// `GET /api/v1/templates/{product group}[?format=csv]`
///
/// Returns the canonical import CSV template for the requested product group.
/// Other formats, including XLSX, return 406.
pub async fn get_template(Path(product_group): Path<String>, query: TemplateQuery) -> Response {
    let format = query.format.as_deref().unwrap_or("csv");

    // RFC 9457, like every other error surface here. These two answered a bare
    // string with `text/plain`, while `GET /schemas/{pg}` and
    // `GET /product-groups/{pg}` — same crate, same failure class — already
    // answered `application/problem+json`.
    if format != "csv" {
        return http_problem::Problem::new(StatusCode::NOT_ACCEPTABLE, "Not Acceptable")
            .with_detail(
                "Only CSV template downloads are available. Omit `format` or set it to `csv`; \
                 download the CSV and open it with a spreadsheet application if needed.",
            )
            .into_response();
    }

    let all = templates();
    let Some(template) = all.iter().find(|t| t.key == product_group.as_str()) else {
        // `battery` is the one refusal worth explaining rather than listing
        // past: it is the obvious thing to ask for, it used to work, and the
        // reason it no longer does is the reason there are now three.
        let hint = if product_group == "battery" {
            " A battery's mandatory content depends on its category, so there is no single \
             battery template — choose `battery-ev`, `battery-lmt` or `battery-industrial`."
        } else {
            ""
        };
        return http_problem::not_found(format!(
            "No template available for product_group: '{product_group}'. Valid values: {}.{hint}",
            served_keys()
        ))
        .into_response();
    };
    let content = template.source.render().into_owned();
    let filename = template.filename;

    let mut headers = HeaderMap::new();
    headers.insert(
        header::CONTENT_TYPE,
        "text/csv; charset=utf-8".parse().unwrap(),
    );
    headers.insert(
        header::CONTENT_DISPOSITION,
        format!("attachment; filename=\"{filename}\"")
            .parse()
            .unwrap(),
    );
    headers.insert(
        header::CACHE_CONTROL,
        "max-age=3600, public".parse().unwrap(),
    );

    (StatusCode::OK, headers, content).into_response()
}

#[cfg(test)]
mod template_validator_pairing {
    use super::{BatteryCategory, templates};

    // The row-validation pairing test that stood here is now
    // `validate::tests::every_template_example_row_passes_its_own_validator`,
    // which asserts the same property over the same `templates()` list and
    // reports *every* rejected row rather than panicking on the first. Its
    // `!rows.is_empty()` guard came from here. One home, and it is the one
    // beside the validators the rows are checked against.

    /// The table is the only list; this is what makes "the only" true.
    ///
    /// The check is on what a template *imports as*, not on its key. A template whose rows import
    /// as a product group the rest of the node does not know would serve a CSV
    /// nothing can import — that is the property worth asserting. The served
    /// key is a routing detail and is deliberately allowed to differ, which is
    /// how `battery-ev` can be a template without inventing a product group.
    #[test]
    fn every_template_imports_as_a_known_product_group() {
        let known = dpp_domain::catalog::ProductGroupCatalog::new();
        for template in templates() {
            let imports_as =
                crate::domain::battery_template::product_group_for_template_key(template.key);
            assert!(
                known.get(imports_as).is_some(),
                "{} imports as `{imports_as}`, which is not in the product-group catalog",
                template.key
            );
        }
    }

    /// Three battery templates, one per category the guidance covers, and no
    /// bare `battery` key.
    ///
    /// The bare key is the trap this work removed: it served a template that
    /// imported cleanly and could never be published. Asserting its absence
    /// keeps someone from restoring it as a convenience.
    #[test]
    fn battery_is_served_per_category_and_not_bare() {
        let keys: Vec<&str> = templates().iter().map(|t| t.key).collect();
        assert!(
            !keys.contains(&"battery"),
            "a bare `battery` template cannot satisfy three different obligations"
        );
        for category in BatteryCategory::ALL {
            assert!(
                keys.contains(&category.template_key()),
                "no template for {}",
                category.as_str()
            );
        }
    }
}

/// The test that defines the template gap as closed.
///
/// A template that parses and validates is not enough — that was already true
/// of the fifteen-column one, and its rows still could not be published. This
/// drives the whole path an operator drives: fetch the template, import its own
/// example row, and ask the publish-time content gate whether anything is
/// missing.
#[cfg(test)]
mod template_publishes {
    use super::{BatteryCategory, Source, templates};
    use crate::domain::battery_template;
    use crate::domain::{csv_parser, validate};
    use dpp_domain::product_group::ProductGroupData;

    /// Every mandatory data point for the category is present and non-null in
    /// the `BatteryData` the importer builds from the template's example row.
    ///
    /// This is the publish gate's own question, asked of the importer's output:
    /// `mandatory_fields` is what `check_mandatory_content` iterates, so a
    /// category passing here is a category whose template produces a publishable
    /// passport. Before this work it failed roughly forty times per category.
    #[test]
    fn every_battery_template_row_satisfies_the_publish_content_gate() {
        for template in templates() {
            let Source::Generated(category) = template.source else {
                continue;
            };
            let csv = template.source.render();
            let rows = csv_parser::parse_csv(csv.as_bytes()).expect("template parses");
            let row = rows.first().expect("template has an example row");

            let request = validate::validate_battery_row(row, 1)
                .unwrap_or_else(|e| panic!("{} example row failed import: {e:?}", template.key));
            let ProductGroupData::Battery(data) = request
                .product_group_data
                .expect("an imported battery carries product-group data")
            else {
                panic!("{} did not import as a battery", template.key);
            };

            let json = serde_json::to_value(&*data).expect("battery data serialises");
            for facts in [
                battery_template::facts_before_due_diligence(),
                battery_template::facts_from_due_diligence(),
            ] {
                let missing: Vec<&str> = dpp_rules::batteries::passport_content::mandatory_fields(
                    category.as_str(),
                    facts,
                )
                .filter(|f| {
                    f.split('.')
                        .try_fold(&json, |block, member| block.get(member))
                        .is_none_or(serde_json::Value::is_null)
                })
                .collect();
                assert!(
                    missing.is_empty(),
                    "the {} template imports a passport still missing {} mandatory data point(s) \
                     of a battery placed {:?}: {missing:?}",
                    category.as_str(),
                    missing.len(),
                    facts.placed_on_market
                );
            }
        }
    }

    /// The example row is the one an operator copies, so it has to say when the
    /// two due diligence columns are filled: a battery placed on or after
    /// 18 August 2028, declared under Art. 47. An example that left them blank
    /// would teach the opposite.
    #[test]
    fn the_example_fills_the_due_diligence_columns_for_a_battery_placed_from_the_date() {
        let from = chrono::NaiveDate::from_ymd_opt(2028, 8, 18).expect("a real date");
        for category in BatteryCategory::ALL {
            let csv = battery_template::render_csv(*category);
            let rows = crate::domain::csv_parser::parse_csv(csv.as_bytes()).expect("parses");
            let row = rows.first().expect("template has an example row");

            let placed = row
                .get("placedOnMarketDate")
                .and_then(|d| chrono::NaiveDate::parse_from_str(d, "%Y-%m-%d").ok())
                .unwrap_or_else(|| {
                    panic!(
                        "the {} example has no placedOnMarketDate",
                        category.as_str()
                    )
                });
            assert!(
                placed >= from,
                "the {} example places its battery before 18 August 2028",
                category.as_str()
            );
            for column in ["dueDiligenceUrl", "dueDiligenceOperatorScope"] {
                assert!(
                    row.get(column).is_some(),
                    "the {} example leaves {column} blank for a battery placed from the date",
                    category.as_str()
                );
            }
        }
    }

    /// The categories are actually different, so the templates are not three
    /// copies of one file with a different `batteryType`.
    #[test]
    fn the_three_templates_differ_from_one_another() {
        let rendered: Vec<String> = BatteryCategory::ALL
            .iter()
            .map(|c| battery_template::render_csv(*c))
            .collect();
        assert_ne!(rendered[0], rendered[1], "ev and lmt must differ");
        assert_ne!(rendered[1], rendered[2], "lmt and industrial must differ");
        assert_ne!(rendered[0], rendered[2], "ev and industrial must differ");
    }

    /// The three templates must not address the same passport.
    ///
    /// `the_three_templates_differ_from_one_another` above is not enough, and
    /// the gap between the two is where a real defect lived: the three files
    /// differed in their data points and shared `gtin` and `batchId`. All three
    /// import under the `battery` product group, and the importer matches on
    /// `(product group, GTIN, batch)` — so importing two of them updated one
    /// passport instead of creating two, and the first category's content was
    /// overwritten with no error. Observed live before this test existed:
    /// three imports, three `successCount: 1`, one id, `batteryType` left as
    /// whichever went last.
    ///
    /// Asserted on the rendered CSV rather than on the identity table, so it
    /// covers the row an operator actually downloads.
    #[test]
    fn no_two_templates_import_as_the_same_passport() {
        let identity_of = |category: BatteryCategory| -> (String, String) {
            let csv = battery_template::render_csv(category);
            let rows = crate::domain::csv_parser::parse_csv(csv.as_bytes()).expect("parses");
            let row = rows.first().expect("template has an example row").clone();
            let get = |key: &str| {
                row.get(key)
                    .unwrap_or_else(|| panic!("{} has no `{key}` column", category.as_str()))
                    .clone()
            };
            (get("gtin"), get("batchId"))
        };

        let mut seen: Vec<(BatteryCategory, (String, String))> = Vec::new();
        for category in BatteryCategory::ALL {
            let id = identity_of(*category);
            if let Some((other, _)) = seen.iter().find(|(_, prev)| *prev == id) {
                panic!(
                    "the {} and {} templates share the identity {id:?}, so importing both \
                     updates one passport instead of creating two",
                    other.as_str(),
                    category.as_str()
                );
            }
            seen.push((*category, id));
        }
    }
}

/// What the template route refuses, and how: the two answers a client can get
/// instead of a template.
#[cfg(test)]
mod template_refusals {
    use axum::{Router, body::Body, http::Request, routing::get};
    use tower::ServiceExt;

    use super::{StatusCode, get_template};

    async fn get_refusal(uri: &str, expected: StatusCode) -> serde_json::Value {
        let app = Router::new().route("/api/v1/templates/{productGroup}", get(get_template));
        let resp = app
            .oneshot(Request::builder().uri(uri).body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(resp.status(), expected, "{uri}");
        assert_eq!(
            resp.headers()
                .get("content-type")
                .and_then(|v| v.to_str().ok()),
            Some("application/problem+json"),
            "a refusal is an RFC 9457 problem, not a bare string"
        );
        let bytes = axum::body::to_bytes(resp.into_body(), 100_000)
            .await
            .unwrap();
        serde_json::from_slice(&bytes).unwrap()
    }

    #[tokio::test]
    async fn an_xlsx_template_is_not_implemented_and_points_at_the_csv() {
        let problem = get_refusal(
            "/api/v1/templates/battery-ev?format=xlsx",
            StatusCode::NOT_ACCEPTABLE,
        )
        .await;

        assert!(
            problem["detail"]
                .as_str()
                .is_some_and(|d| d.contains("CSV template")),
            "the problem tells the caller what to download instead: {problem}"
        );
    }

    #[tokio::test]
    async fn the_xlsx_refusal_does_not_depend_on_the_product_group_existing() {
        // The format is checked before the group, so a caller asking for a
        // spreadsheet of nothing in particular is told about the format.
        get_refusal(
            "/api/v1/templates/no-such-group?format=xlsx",
            StatusCode::NOT_ACCEPTABLE,
        )
        .await;
    }

    #[tokio::test]
    async fn an_unknown_template_format_is_not_acceptable() {
        let problem = get_refusal(
            "/api/v1/templates/battery-ev?format=pdf",
            StatusCode::NOT_ACCEPTABLE,
        )
        .await;

        assert!(
            problem["detail"]
                .as_str()
                .is_some_and(|detail| detail.contains("Only CSV template downloads")),
            "the problem explains the supported format: {problem}"
        );
    }

    #[tokio::test]
    async fn duplicate_format_parameters_are_problem_documents() {
        get_refusal(
            "/api/v1/templates/battery-ev?format=csv&format=csv",
            StatusCode::BAD_REQUEST,
        )
        .await;
    }

    #[tokio::test]
    async fn an_unknown_product_group_is_not_found_and_lists_what_is_served() {
        let problem = get_refusal("/api/v1/templates/no-such-group", StatusCode::NOT_FOUND).await;

        let detail = problem["detail"].as_str().expect("a detail");
        assert!(detail.contains("'no-such-group'"), "{detail}");
        assert!(
            detail.contains("battery-ev"),
            "the refusal lists the keys that are served: {detail}"
        );
        assert!(
            !detail.contains("choose `battery-ev`"),
            "only a request for `battery` earns the explanation: {detail}"
        );
    }

    #[tokio::test]
    async fn a_request_for_the_bare_battery_template_is_told_to_choose_a_category() {
        let problem = get_refusal("/api/v1/templates/battery", StatusCode::NOT_FOUND).await;

        let detail = problem["detail"].as_str().expect("a detail");
        assert!(
            detail.contains("choose `battery-ev`, `battery-lmt` or `battery-industrial`"),
            "{detail}"
        );
    }
}
