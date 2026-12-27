#![cfg(feature = "integration-tests")]
//! PostgreSQL publication version checks and append-only storage.

use chrono::NaiveDate;
use dpp_dal::{
    pg::{PgUnsoldGoodsDisclosureRepo, sqlx},
    test_harness::{start_pg, start_pg_before},
};
use dpp_domain::unsold_goods::FinancialYear;
use dpp_types::{
    NewUnsoldGoodsDisclosure, UnsoldGoodsDisclosureForm, UnsoldGoodsDisclosurePublishError,
    UnsoldGoodsDisclosureStore,
};
use uuid::Uuid;

fn date(value: &str) -> NaiveDate {
    NaiveDate::parse_from_str(value, "%Y-%m-%d").expect("date fixture")
}

fn report(year: FinancialYear, id: Uuid, supersedes: Option<Uuid>) -> NewUnsoldGoodsDisclosure {
    NewUnsoldGoodsDisclosure {
        id,
        financial_year: year,
        supersedes,
        published_on: date("2027-01-02"),
        form: UnsoldGoodsDisclosureForm::Report,
        schema_version: Some("2.1.0".to_owned()),
        jws: Some("header.payload.signature".to_owned()),
        report_url: None,
        record_ids: vec![Uuid::now_v7()],
    }
}

#[tokio::test]
async fn publications_append_versions_in_order_and_reject_stale_supersedes() {
    let pg = start_pg().await;
    let repo = PgUnsoldGoodsDisclosureRepo::new(pg.dal.clone());
    let year_2026 = FinancialYear {
        start: date("2026-01-01"),
        end: date("2026-12-31"),
    };
    let first = repo
        .publish(report(year_2026, Uuid::now_v7(), None))
        .await
        .expect("publish the first report");
    assert_eq!(first.version, 1);
    assert!(first.supersedes.is_none());

    let missing = repo
        .publish(report(year_2026, Uuid::now_v7(), None))
        .await
        .expect_err("later versions must supersede the latest");
    assert!(matches!(
        missing,
        UnsoldGoodsDisclosurePublishError::Conflict(_)
    ));

    let stale = repo
        .publish(report(year_2026, Uuid::now_v7(), Some(Uuid::now_v7())))
        .await
        .expect_err("a non-latest supersedes id must conflict");
    assert!(matches!(
        stale,
        UnsoldGoodsDisclosurePublishError::Conflict(_)
    ));

    let year_2025 = FinancialYear {
        start: date("2025-01-01"),
        end: date("2025-12-31"),
    };
    let sustainability = repo
        .publish(NewUnsoldGoodsDisclosure {
            id: Uuid::now_v7(),
            financial_year: year_2025,
            supersedes: None,
            published_on: date("2026-03-04"),
            form: UnsoldGoodsDisclosureForm::SustainabilityReport,
            schema_version: None,
            jws: None,
            report_url: Some("https://reports.example.test/2025".to_owned()),
            record_ids: Vec::new(),
        })
        .await
        .expect("publish a sustainability report link");
    assert_eq!(
        sustainability.form,
        UnsoldGoodsDisclosureForm::SustainabilityReport
    );
    assert!(sustainability.jws.is_none());

    let first_with_supersedes = repo
        .publish(report(
            FinancialYear {
                start: date("2024-01-01"),
                end: date("2024-12-31"),
            },
            Uuid::now_v7(),
            Some(first.id),
        ))
        .await
        .expect_err("a first version cannot supersede another year");
    assert!(matches!(
        first_with_supersedes,
        UnsoldGoodsDisclosurePublishError::Validation(_)
    ));

    let second = repo
        .publish(report(year_2026, Uuid::now_v7(), Some(first.id)))
        .await
        .expect("correct the latest report");
    assert_eq!(second.version, 2);
    assert_eq!(second.supersedes, Some(first.id));

    let publications = repo.list().await.expect("list every version");
    assert_eq!(publications.len(), 3);
    assert_eq!(publications[0].id, second.id);
    assert_eq!(publications[1].id, first.id);
    assert_eq!(publications[2].id, sustainability.id);
}

#[tokio::test]
async fn disclosure_rows_cannot_be_updated_or_deleted() {
    let pg = start_pg().await;
    let repo = PgUnsoldGoodsDisclosureRepo::new(pg.dal.clone());
    let year = FinancialYear {
        start: date("2026-01-01"),
        end: date("2026-12-31"),
    };
    let stored = repo
        .publish(report(year, Uuid::now_v7(), None))
        .await
        .expect("publish a report");

    let update =
        sqlx::query("UPDATE odal.unsold_goods_disclosure SET published_on = $1 WHERE id = $2")
            .bind(date("2027-01-03"))
            .bind(stored.id)
            .execute(pg.dal.pool())
            .await;
    assert!(
        update.is_err(),
        "an immutable publication cannot be updated"
    );

    let delete = sqlx::query("DELETE FROM odal.unsold_goods_disclosure WHERE id = $1")
        .bind(stored.id)
        .execute(pg.dal.pool())
        .await;
    assert!(
        delete.is_err(),
        "an immutable publication cannot be deleted"
    );

    // The app role is stopped by its grants. The superuser gets past those, and is
    // stopped by the trigger.
    let admin = sqlx::PgPool::connect(&pg.admin_url)
        .await
        .expect("admin connect");
    for sql in [
        "UPDATE odal.unsold_goods_disclosure SET published_on = '2027-01-03' WHERE id = $1",
        "DELETE FROM odal.unsold_goods_disclosure WHERE id = $1",
    ] {
        let error = sqlx::query(sql)
            .bind(stored.id)
            .execute(&admin)
            .await
            .expect_err("the append-only trigger refuses the change");
        assert!(
            error.to_string().contains("ODAL_UNSOLD_GOODS_DISCLOSURE"),
            "{error}"
        );
    }
}

/// The upgrade removes the old table of disclosure lines only where it holds none.
#[tokio::test]
async fn the_old_disclosure_lines_survive_the_upgrade() {
    let drop_it = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../ops/pg/0057_drop_unsold_goods_report.sql"
    ))
    .expect("read migration 0057");
    for lines in [0_i64, 1] {
        let pg = start_pg_before("0057_").await;
        let admin = sqlx::PgPool::connect(&pg.admin_url)
            .await
            .expect("admin connect");
        for _ in 0..lines {
            sqlx::query(
                "INSERT INTO odal.unsold_goods_report
                     (operator_id, reporting_period, volume_kg, product_category, reason,
                      destination, country_of_disposal)
                 VALUES ('operator', '2026-Q1', 12.5, 'apparel', 'endOfSeason',
                         'recycling', 'DE')",
            )
            .execute(&admin)
            .await
            .expect("a line an earlier release wrote");
        }

        sqlx::raw_sql(sqlx::AssertSqlSafe(drop_it.clone()))
            .execute(&admin)
            .await
            .expect("apply migration 0057");

        let kept: bool =
            sqlx::query_scalar("SELECT to_regclass('odal.unsold_goods_report') IS NOT NULL")
                .fetch_one(&admin)
                .await
                .expect("look for the table");
        assert_eq!(kept, lines > 0, "with {lines} line(s) in it");
        if kept {
            let held: i64 = sqlx::query_scalar("SELECT count(*) FROM odal.unsold_goods_report")
                .fetch_one(&admin)
                .await
                .expect("count the lines");
            assert_eq!(held, lines);
        }
    }
}
