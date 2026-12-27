//! `vauban maintain` forgets the hourly counts of pulls the overview no longer reads.

use std::process::Command;

use sqlx::{AssertSqlSafe, PgPool};
use uuid::Uuid;

use crate::shown_on_failure::shown_on_failure;

const LOCAL_DATABASE: &str = "postgres://vauban_app:app_pw@localhost:5432/vauban";

fn database_url() -> String {
    std::env::var("DATABASE_URL").unwrap_or_else(|_| LOCAL_DATABASE.to_owned())
}

async fn an_hour_written(pool: &PgPool, table: &str, replica: Uuid, age: &str) {
    sqlx::query(AssertSqlSafe(format!(
        "INSERT INTO {table} (replica, hour, pulls)
         VALUES ($1, date_trunc('hour', now() - $2::interval), 1)"
    )))
    .bind(replica)
    .bind(age)
    .execute(pool)
    .await
    .expect("an hour is written");
}

async fn hours_of(pool: &PgPool, table: &str, replica: Uuid) -> i64 {
    let count = format!("SELECT count(*) FROM {table} WHERE replica = $1");
    sqlx::query_scalar(AssertSqlSafe(count))
        .bind(replica)
        .fetch_one(pool)
        .await
        .expect("the hours are readable")
}

async fn maintain_forgets_what_is_older_than_a_week_in(table: &str) {
    let pool = PgPool::connect(&database_url())
        .await
        .expect("the migrated database");
    let replica = Uuid::now_v7();
    an_hour_written(&pool, table, replica, "8 days").await;
    an_hour_written(&pool, table, replica, "1 hour").await;

    let status = Command::new(env!("CARGO_BIN_EXE_vauban"))
        .arg("maintain")
        .env("DATABASE_URL", database_url())
        .stdout(shown_on_failure())
        .stderr(shown_on_failure())
        .status()
        .expect("vauban maintain runs");

    assert_eq!(
        (status.success(), hours_of(&pool, table, replica).await),
        (true, 1)
    );
}

#[tokio::test]
async fn maintain_forgets_unevaluated_pulls_older_than_a_week() {
    maintain_forgets_what_is_older_than_a_week_in("unevaluated_pull").await;
}

#[tokio::test]
async fn maintain_forgets_pulls_refused_as_unavailable_older_than_a_week() {
    maintain_forgets_what_is_older_than_a_week_in("unavailable_pull").await;
}
