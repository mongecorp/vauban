//! The audit record over the real store: its unfiltered pages, newest first, read from an index
//! and within the list's budget at a month of 102,500 records.

use std::time::{Duration, Instant};

use sqlx::PgPool;
use vauban_identity::application::{AuditRecords, RecordFilter, RecordPlace};
use vauban_identity::infrastructure::audit::PostgresAuditRecords;

const AUDIT_WRITER: &str = "postgres://vauban_audit_writer:audit_pw@localhost:5432/vauban";
const MIGRATION: &str = "postgres://vauban_migration:migration_pw@localhost:5432/vauban";
const LIST_BUDGET: Duration = Duration::from_millis(300);
const BUSY_RECORDS: i64 = 100_000;
const OTHER_ACTORS: i64 = 2_500;
const PAGE: i64 = 50;

async fn connected(setting: &str, default: &str) -> PgPool {
    let url = std::env::var(setting).unwrap_or_else(|_| default.to_owned());
    PgPool::connect(&url)
        .await
        .expect("the migrated database `just up` starts")
}

/// One busy actor's [`BUSY_RECORDS`] records beside [`OTHER_ACTORS`] who acted once, all this
/// month; kept once, so every run after the first finds them.
async fn a_busy_month() {
    let writer = connected("VAUBAN_AUDIT_DATABASE_URL", AUDIT_WRITER).await;
    let kept: bool =
        sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM audit_record WHERE module = 'budget')")
            .fetch_one(&writer)
            .await
            .expect("the audit record is readable");
    if kept {
        return;
    }
    let migration = connected("VAUBAN_MIGRATION_DATABASE_URL", MIGRATION).await;
    for statement in [
        "INSERT INTO audit_record (id, recorded_at, module, actor, authority, action, repository,
                                   code, outcome)
         SELECT gen_random_uuid(), now() - n * interval '10 milliseconds', 'budget', actor, actor,
                'write', gen_random_uuid(), 'manifest_deleted', 'permitted'
         FROM generate_series(1, $1) AS n, (SELECT gen_random_uuid() AS actor) AS busy",
        "INSERT INTO audit_record (id, recorded_at, module, actor, authority, action, repository,
                                   code, outcome)
         SELECT gen_random_uuid(), now() - n * interval '1 second', 'budget', gen_random_uuid(),
                gen_random_uuid(), 'read', gen_random_uuid(), 'manifest_deleted', 'permitted'
         FROM generate_series(1, $2) AS n",
        "ANALYZE audit_record",
    ] {
        sqlx::query(statement)
            .bind(BUSY_RECORDS)
            .bind(OTHER_ACTORS)
            .execute(&migration)
            .await
            .expect("the busy month is kept");
    }
}

#[tokio::test]
async fn the_unfiltered_record_is_read_newest_first_from_an_index_without_sorting() {
    a_busy_month().await;
    let writer = connected("VAUBAN_AUDIT_DATABASE_URL", AUDIT_WRITER).await;

    let plan: serde_json::Value = sqlx::query_scalar(
        "EXPLAIN (FORMAT JSON) SELECT id FROM audit_record
          ORDER BY recorded_at DESC, id DESC LIMIT 51",
    )
    .fetch_one(&writer)
    .await
    .expect("the plan is explained");

    assert!(
        !plan.to_string().contains(r#""Node Type":"Sort""#),
        "{plan}"
    );
}

#[tokio::test]
async fn unfiltered_pages_of_the_record_are_read_within_the_list_budget() {
    a_busy_month().await;
    let records =
        PostgresAuditRecords::new(connected("VAUBAN_AUDIT_DATABASE_URL", AUDIT_WRITER).await);
    let mut took = Vec::new();
    let mut after: Option<RecordPlace> = None;
    for _ in 0..40 {
        let started = Instant::now();
        let page = records
            .page(&RecordFilter::default(), after, PAGE)
            .await
            .expect("the record is read");
        took.push(started.elapsed());
        after = page.last().map(|record| RecordPlace {
            recorded_at: record.recorded_at,
            id: record.id,
        });
    }
    took.sort();
    let p95 = took[took.len() * 95 / 100];
    assert!(p95 < LIST_BUDGET, "p95 {p95:?}");
}
