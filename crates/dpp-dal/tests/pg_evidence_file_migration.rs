#![cfg(feature = "integration-tests")]
//! Migration 0058 moves bytes without losing them, and keeps only bytes deletable.

use dpp_dal::test_harness::start_pg_before;
use sqlx::Row as _;

#[tokio::test(flavor = "multi_thread")]
async fn migration_0058_moves_existing_bytes_and_limits_the_delete_grant() {
    let pg = start_pg_before("0058_").await;
    let admin = sqlx::postgres::PgPoolOptions::new()
        .max_connections(1)
        .connect(&pg.admin_url)
        .await
        .expect("admin connection");
    let sha256 = "a".repeat(64);
    let bytes = b"pre-migration evidence\0bytes";
    sqlx::query("INSERT INTO odal.evidence_file (sha256, content) VALUES ($1, $2)")
        .bind(&sha256)
        .bind(bytes)
        .execute(&admin)
        .await
        .expect("insert a pre-migration evidence file");

    let sql = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../ops/pg/0058_evidence_file_content.sql"
    ))
    .expect("read migration 0058");
    sqlx::raw_sql(sqlx::AssertSqlSafe(sql))
        .execute(&admin)
        .await
        .expect("apply migration 0058");

    let metadata_exists: bool =
        sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM odal.evidence_file WHERE sha256 = $1)")
            .bind(&sha256)
            .fetch_one(&admin)
            .await
            .expect("check retained metadata");
    assert!(
        metadata_exists,
        "the content migration must retain the hash row"
    );
    let copied: Vec<u8> =
        sqlx::query("SELECT content FROM odal.evidence_file_content WHERE sha256 = $1")
            .bind(&sha256)
            .fetch_one(&admin)
            .await
            .expect("read migrated content")
            .get("content");
    assert_eq!(
        copied, bytes,
        "migration 0058 must move every original byte"
    );

    let app = dpp_dal::pg::PgDal::connect(&pg.app_url)
        .await
        .expect("app-role connection");
    let delete_bytes = "DELETE FROM odal.evidence_file_content WHERE sha256 = $1";
    for pool in [app.pool(), &admin] {
        let refused = sqlx::query(delete_bytes)
            .bind(&sha256)
            .execute(pool)
            .await
            .expect_err("bytes with no record of an erasure stay");
        assert!(
            refused.to_string().contains("ODAL_EVIDENCE_CONTENT"),
            "{refused}"
        );
    }
    sqlx::query("INSERT INTO odal.evidence_file_erasure (sha256, basis) VALUES ($1, 'uncited')")
        .bind(&sha256)
        .execute(app.pool())
        .await
        .expect("odal_app may append an erasure record");
    assert!(
        sqlx::query("UPDATE odal.evidence_file_content SET content = '' WHERE sha256 = $1")
            .bind(&sha256)
            .execute(&admin)
            .await
            .is_err(),
        "bytes must not change, with or without a record"
    );
    let deleted = sqlx::query(delete_bytes)
        .bind(&sha256)
        .execute(app.pool())
        .await
        .expect("odal_app may delete recorded bytes");
    assert_eq!(deleted.rows_affected(), 1);
    assert!(
        sqlx::query("DELETE FROM odal.evidence_file_erasure WHERE sha256 = $1")
            .bind(&sha256)
            .execute(app.pool())
            .await
            .is_err(),
        "odal_app must not delete the erasure ledger"
    );
    assert!(
        sqlx::query("DELETE FROM odal.evidence_file_erasure WHERE sha256 = $1")
            .bind(&sha256)
            .execute(&admin)
            .await
            .is_err(),
        "even the migration owner cannot delete an erasure row"
    );
    assert!(
        sqlx::query("DELETE FROM odal.evidence_file WHERE sha256 = $1")
            .bind(&sha256)
            .execute(&admin)
            .await
            .is_err(),
        "the content split must not make evidence metadata deletable"
    );
}
