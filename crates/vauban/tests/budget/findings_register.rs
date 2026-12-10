//! The findings register over the real store: its pages, most widespread advisory first, read
//! from an index and within the list's budget at 20,000 advisories found in 1,000,000 findings.

use std::time::{Duration, Instant};

use sqlx::PgPool;
use vauban_intel::application::port::{FindingsRegister, RegisterCursor};
use vauban_intel::infrastructure::postgres::PostgresFindings;

const APP: &str = "postgres://vauban_app:app_pw@localhost:5432/vauban";
const MIGRATION: &str = "postgres://vauban_migration:migration_pw@localhost:5432/vauban";
const LIST_BUDGET: Duration = Duration::from_millis(300);
const ADVISORIES: i64 = 20_000;
const FINDINGS: i64 = 1_000_000;
const PAGE: usize = 50;

async fn connected(setting: &str, default: &str) -> PgPool {
    let url = std::env::var(setting).unwrap_or_else(|_| default.to_owned());
    PgPool::connect(&url)
        .await
        .expect("the migrated database `just up` starts")
}

/// [`FINDINGS`] findings of [`ADVISORIES`] advisories in a feed of their own, some advisories far
/// more widespread than others, summarised as matching keeps them; kept once.
async fn a_large_register() {
    let migration = connected("VAUBAN_MIGRATION_DATABASE_URL", MIGRATION).await;
    let kept: bool =
        sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM advisory_summary WHERE feed = 'budget')")
            .fetch_one(&migration)
            .await
            .expect("the summary is readable");
    if kept {
        return;
    }
    for statement in [
        "INSERT INTO finding (artefact_digest, component_purl, path, feed, advisory_id, severity,
                              fixed_version)
         SELECT 'sha256:budget-' || n, 'pkg:npm/budget@1.0.0', '/app/' || n, 'budget',
                'BUDGET-' || (n * n) % $1, 'HIGH', NULL
         FROM generate_series(1, $2) AS n
         ON CONFLICT DO NOTHING",
        "INSERT INTO advisory_summary (feed, advisory_id, affected)
         SELECT feed, advisory_id, count(DISTINCT artefact_digest) FROM finding
         WHERE feed = 'budget' GROUP BY feed, advisory_id",
        "ANALYZE finding, advisory_summary",
    ] {
        sqlx::query(statement)
            .bind(ADVISORIES)
            .bind(FINDINGS)
            .execute(&migration)
            .await
            .expect("the large register is kept");
    }
}

#[tokio::test]
async fn the_register_is_read_most_widespread_first_from_an_index_without_sorting() {
    a_large_register().await;
    let app = connected("DATABASE_URL", APP).await;

    let plan: serde_json::Value = sqlx::query_scalar(
        "EXPLAIN (FORMAT JSON) SELECT feed, advisory_id FROM advisory_summary
          ORDER BY affected DESC, feed, advisory_id LIMIT 51",
    )
    .fetch_one(&app)
    .await
    .expect("the plan is explained");

    assert!(
        !plan.to_string().contains(r#""Node Type":"Sort""#),
        "{plan}"
    );
}

#[tokio::test]
async fn pages_of_the_register_are_read_within_the_list_budget() {
    a_large_register().await;
    let findings = PostgresFindings::new(connected("DATABASE_URL", APP).await);
    let mut took = Vec::new();
    let mut after: Option<RegisterCursor> = None;
    for _ in 0..40 {
        let started = Instant::now();
        let page = findings
            .page(after.as_ref(), PAGE)
            .await
            .expect("the register is read");
        took.push(started.elapsed());
        after = page.last().map(RegisterCursor::from);
    }
    took.sort();
    let p95 = took[took.len() * 95 / 100];
    assert!(p95 < LIST_BUDGET, "p95 {p95:?}");
}
