//! `vauban maintain` forgets the read cache's hourly signals the settings no longer read.

use std::process::Command;

use sqlx::PgPool;
use uuid::Uuid;

use crate::shown_on_failure::shown_on_failure;

const LOCAL_DATABASE: &str = "postgres://vauban_app:app_pw@localhost:5432/vauban";

fn database_url() -> String {
    std::env::var("DATABASE_URL").unwrap_or_else(|_| LOCAL_DATABASE.to_owned())
}

async fn an_hour_written(pool: &PgPool, replica: Uuid, age: &str) {
    sqlx::query(
        "INSERT INTO read_cache_signal (replica, hour, hits, evictions, bypasses)
         VALUES ($1, date_trunc('hour', now() - $2::interval), 1, 0, 0)",
    )
    .bind(replica)
    .bind(age)
    .execute(pool)
    .await
    .expect("an hour is written");
}

async fn hours_of(pool: &PgPool, replica: Uuid) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM read_cache_signal WHERE replica = $1")
        .bind(replica)
        .fetch_one(pool)
        .await
        .expect("the hours are readable")
}

#[tokio::test]
async fn maintain_forgets_read_cache_signals_older_than_a_week() {
    let pool = PgPool::connect(&database_url())
        .await
        .expect("the migrated database");
    let replica = Uuid::now_v7();
    an_hour_written(&pool, replica, "8 days").await;
    an_hour_written(&pool, replica, "1 hour").await;

    let status = Command::new(env!("CARGO_BIN_EXE_vauban"))
        .arg("maintain")
        .env("DATABASE_URL", database_url())
        .stdout(shown_on_failure())
        .stderr(shown_on_failure())
        .status()
        .expect("vauban maintain runs");

    assert_eq!(
        (status.success(), hours_of(&pool, replica).await),
        (true, 1)
    );
}
