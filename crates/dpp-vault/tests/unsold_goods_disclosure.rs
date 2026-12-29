#![cfg(feature = "integration-tests")]
//! Unsold-goods drafts are computed from core records and the evidence the node holds.

mod helpers;

use dpp_types::DiscardRecordStore;
use helpers::{
    PgContainer, TestClient, make_jwt, make_jwt_scoped, seed_complete_operator, start_postgres,
    start_vault,
};
use serde_json::{Value, json};

const OPERATOR: &str = "00000000-0000-0000-0000-000000000077";

struct Setup {
    _pg: PgContainer,
    dal: dpp_dal::pg::PgDal,
    base: String,
    write: String,
    admin: String,
}

async fn setup(size: Option<dpp_domain::unsold_goods::EnterpriseSize>) -> Setup {
    let pg = start_postgres().await;
    let base = start_vault(pg.dal.clone()).await;
    seed_complete_operator(&pg.dal).await;
    if let Some(size) = size {
        use dpp_types::operator::{
            OperatorConfig, OperatorConfigRepository, STANDALONE_OPERATOR_ID,
        };

        let mut config = OperatorConfig::empty(STANDALONE_OPERATOR_ID);
        config.legal_name = "Test Operator GmbH".into();
        config.address = "Unter den Linden 1, Berlin".into();
        config.country = "DE".into();
        config.contact_email = "ops@test.example".into();
        config.enterprise_size = Some(size);
        dpp_dal::pg::PgOperatorConfigRepo::new(pg.dal.clone())
            .upsert(config)
            .await
            .expect("state the operator's size");
    }
    Setup {
        dal: pg.dal.clone(),
        _pg: pg,
        base,
        write: make_jwt_scoped(OPERATOR, "write"),
        admin: make_jwt(OPERATOR),
    }
}

fn disclosure_body() -> Value {
    json!({
        "financialYear": { "start": "2026-01-01", "end": "2026-12-31" },
        "entity": {
            "name": "Test Operator GmbH",
            "identifier": { "type": "euid", "value": "DE-TEST-123" },
            "scope": { "type": "standalone" }
        },
        "lineDescriptions": [{ "cnCategories": ["42"], "description": "Clothing" }],
        "measuresTaken": "Repair and resale options were prioritised.",
        "measuresPlanned": "Forecast demand more closely."
    })
}

fn discard(day: &str) -> Value {
    json!({
        "discardedOn": day,
        "cnCodes": ["420300"],
        "description": "Jackets",
        "units": { "value": 100 },
        "weight": { "grams": 100000 },
        "packagingIncluded": false,
        "treatment": "recycling",
        "receiver": { "name": "Recycler" },
        "reason": "damagedOrContaminated"
    })
}

async fn store_record(setup: &Setup, record: Value) -> Value {
    let response = TestClient::new(&setup.base, &setup.write)
        .post_json(
            "/api/v1/discard-records",
            json!({ "record": record, "passportIds": [] }),
        )
        .await;
    assert_eq!(
        response.status().as_u16(),
        201,
        "{}",
        response.text().await.unwrap_or_default()
    );
    response.json().await.expect("stored record JSON")
}

async fn store_legacy_record(setup: &Setup, day: &str, record: Value) -> Value {
    let record: dpp_domain::unsold_goods::DiscardRecord =
        serde_json::from_value(record).expect("legacy core record");
    let stored = dpp_dal::pg::PgDiscardRecordRepo::new(setup.dal.clone())
        .create(&record, "1.0.0", &[])
        .await
        .expect("a legacy discard row");
    assert_eq!(stored.record.discarded_on.to_string(), day);
    json!({ "id": stored.id })
}

async fn attach_delivery(
    setup: &Setup,
    record_id: &str,
    bytes: &'static [u8],
    units: u64,
    grams: u64,
) {
    let form = reqwest::multipart::Form::new()
        .text("kind", "deliveryDocumentation")
        .text("units", units.to_string())
        .text("grams", grams.to_string())
        .part(
            "file",
            reqwest::multipart::Part::bytes(bytes.to_vec()).file_name("delivery.pdf"),
        );
    let response = reqwest::Client::new()
        .post(format!(
            "{}/api/v1/discard-records/{record_id}/evidence",
            setup.base
        ))
        .bearer_auth(&setup.write)
        .multipart(form)
        .send()
        .await
        .expect("attach delivery evidence");
    assert_eq!(
        response.status().as_u16(),
        201,
        "{}",
        response.text().await.unwrap_or_default()
    );
}

async fn draft(setup: &Setup, body: Value) -> reqwest::Response {
    TestClient::new(&setup.base, &setup.admin)
        .post_json("/api/v1/unsold-goods/disclosures/draft", body)
        .await
}

#[tokio::test(flavor = "multi_thread")]
async fn draft_aggregates_records_reports_exclusions_and_compares_delivery_figures() {
    let setup = setup(None).await;
    let counted = store_record(&setup, discard("2026-02-01")).await;

    let mut no_categories = discard("2026-03-01");
    no_categories["cnCodes"] = json!([]);
    let excluded_category = store_legacy_record(&setup, "2026-03-01", no_categories).await;

    let mut no_weight = discard("2026-04-01");
    no_weight["weight"]["grams"] = json!(0);
    let excluded_weight = store_legacy_record(&setup, "2026-04-01", no_weight).await;

    let counted_id = counted["id"].as_str().expect("record id");
    attach_delivery(&setup, counted_id, b"delivery-one", 95, 100000).await;

    let response = draft(&setup, disclosure_body()).await;
    assert_eq!(
        response.status().as_u16(),
        200,
        "{}",
        response.text().await.unwrap_or_default()
    );
    let answer: Value = response.json().await.expect("draft response");
    assert_eq!(answer["report"]["lines"].as_array().unwrap().len(), 1);
    assert_eq!(answer["excluded"].as_array().unwrap().len(), 2);
    assert!(
        answer["excluded"]
            .as_array()
            .unwrap()
            .iter()
            .any(|entry| { entry["id"] == excluded_category["id"] && entry["why"].is_string() })
    );
    assert!(
        answer["excluded"]
            .as_array()
            .unwrap()
            .iter()
            .any(|entry| { entry["id"] == excluded_weight["id"] && entry["why"].is_string() })
    );
    let undocumented = &answer["undocumentedDerogations"][0]["records"][0];
    assert_eq!(undocumented["id"], counted["id"], "named by its stored id");
    assert!(undocumented["missing"][0]["anyOf"].is_array(), "{answer}");
    assert_eq!(
        answer["deliveryComparison"]["units"]["isWithinTolerance"],
        true
    );
    assert_eq!(
        answer["deliveryComparison"]["weight"]["isWithinTolerance"],
        true
    );

    attach_delivery(&setup, counted_id, b"delivery-two", 16, 16000).await;
    let response = draft(&setup, disclosure_body()).await;
    assert_eq!(
        response.status().as_u16(),
        200,
        "{}",
        response.text().await.unwrap_or_default()
    );
    let answer: Value = response.json().await.expect("second draft response");
    assert_eq!(
        answer["deliveryComparison"]["units"]["isWithinTolerance"],
        false
    );
    assert_eq!(
        answer["deliveryComparison"]["weight"]["isWithinTolerance"],
        false
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn draft_refuses_duplicate_descriptions_and_unknown_fields_but_empty_year_is_a_draft() {
    let setup = setup(None).await;
    let mut duplicate = disclosure_body();
    duplicate["lineDescriptions"] = json!([
        { "cnCategories": ["42", "42"], "description": "First" },
        { "cnCategories": ["42"], "description": "Second" }
    ]);
    assert_eq!(draft(&setup, duplicate).await.status(), 422);

    for place in [
        "",
        "/financialYear",
        "/entity",
        "/entity/identifier",
        "/entity/scope",
        "/lineDescriptions/0",
    ] {
        let mut unknown = disclosure_body();
        unknown.pointer_mut(place).expect("an object")["unexpected"] = json!(true);
        let refused = draft(&setup, unknown).await;
        assert_eq!(refused.status(), 422, "in `{place}`");
        let problem: Value = refused.json().await.expect("a problem document");
        assert!(
            problem["detail"]
                .as_str()
                .is_some_and(|detail| detail.contains("unexpected")),
            "in `{place}`: {problem}"
        );
    }

    let mut no_category = disclosure_body();
    no_category["lineDescriptions"][0]["cnCategories"] = json!([]);
    assert_eq!(draft(&setup, no_category).await.status(), 422);

    let response = draft(&setup, disclosure_body()).await;
    assert_eq!(
        response.status(),
        200,
        "{}",
        response.text().await.unwrap_or_default()
    );
    let answer: Value = response.json().await.expect("empty-year draft");
    assert!(answer["report"]["lines"].as_array().unwrap().is_empty());
    assert!(!answer["schemaErrors"].as_array().unwrap().is_empty());
}

/// A document two records cite is one document with one figure.
#[tokio::test(flavor = "multi_thread")]
async fn a_document_two_records_cite_is_compared_once() {
    let setup = setup(None).await;
    for day in ["2026-02-01", "2026-02-02"] {
        let record = store_record(&setup, discard(day)).await;
        let id = record["id"].as_str().expect("record id");
        attach_delivery(&setup, id, b"one note for both", 200, 200_000).await;
    }

    let response = draft(&setup, disclosure_body()).await;
    assert_eq!(response.status(), 200);
    let comparison = response.json::<Value>().await.expect("a draft")["deliveryComparison"].take();
    assert_eq!(comparison["documents"], 1, "{comparison}");
    assert_eq!(comparison["units"]["documented"], 200, "{comparison}");
    assert_eq!(comparison["conflictingDocuments"], json!([]));
}

#[tokio::test(flavor = "multi_thread")]
async fn only_admin_can_read_a_draft_and_micro_enterprises_are_exempt() {
    let setup = setup(Some(dpp_domain::unsold_goods::EnterpriseSize::Micro)).await;
    let response = TestClient::new(&setup.base, &setup.write)
        .post_json("/api/v1/unsold-goods/disclosures/draft", disclosure_body())
        .await;
    assert_eq!(response.status(), 403);

    let response = draft(&setup, disclosure_body()).await;
    assert_eq!(
        response.status(),
        200,
        "{}",
        response.text().await.unwrap_or_default()
    );
    let answer: Value = response.json().await.expect("micro draft");
    assert_eq!(answer["exempt"], true);
}

/// A medium enterprise is exempt until 19 July 2030. A year is exempt only if its
/// last day is: the year that date falls in has discards the obligation binds.
#[tokio::test(flavor = "multi_thread")]
async fn a_medium_enterprise_is_not_exempt_for_the_year_its_exemption_ends_in() {
    let setup = setup(Some(dpp_domain::unsold_goods::EnterpriseSize::Medium)).await;
    let exempt_for = |start: &str, end: &str| {
        let mut body = disclosure_body();
        body["financialYear"] = serde_json::json!({ "start": start, "end": end });
        body
    };

    let before = draft(&setup, exempt_for("2029-01-01", "2029-12-31")).await;
    assert_eq!(before.status(), 200);
    let before: Value = before.json().await.expect("2029 draft");
    assert_eq!(before["exempt"], true, "{before}");

    let straddling = draft(&setup, exempt_for("2030-01-01", "2030-12-31")).await;
    assert_eq!(straddling.status(), 200);
    let straddling: Value = straddling.json().await.expect("2030 draft");
    assert_eq!(straddling["exempt"], false, "{straddling}");
}
