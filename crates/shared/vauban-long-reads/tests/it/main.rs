//! A read PostgreSQL stops is told by the code PostgreSQL gives it, however deep the error holds it.

use std::time::Duration;

use axum::http::StatusCode;
use sqlx::PgPool;
use sqlx::postgres::PgPoolOptions;
use vauban_long_reads::{stopped, stopping_reads_after};

const LOCAL_DATABASE: &str = "postgres://vauban_app:app_pw@localhost:5432/vauban";

#[derive(Debug, thiserror::Error)]
#[error("a store is unavailable: {0}")]
struct StoreUnavailable(#[source] Box<dyn std::error::Error + Send + Sync>);

#[derive(Debug, thiserror::Error)]
enum ReadingError {
    #[error(transparent)]
    Store(#[from] StoreUnavailable),
}

async fn pool(limit: Duration) -> PgPool {
    let url = std::env::var("DATABASE_URL").unwrap_or_else(|_| LOCAL_DATABASE.to_owned());
    stopping_reads_after(limit, PgPoolOptions::new())
        .connect(&url)
        .await
        .expect("the migrated database `just up` starts")
}

/// How `statement` fails on connections that stop a read after `limit`, as a use case says it.
async fn failed(limit: Duration, statement: &'static str) -> ReadingError {
    let error = sqlx::query(statement)
        .execute(&pool(limit).await)
        .await
        .expect_err("the statement fails");
    StoreUnavailable(Box::new(error)).into()
}

#[tokio::test]
async fn a_read_longer_than_the_limit_is_answered_as_stopped() {
    let error = failed(Duration::from_millis(50), "SELECT pg_sleep(5)").await;

    let answer = stopped(&error).expect("PostgreSQL stopped it");

    assert_eq!(answer.status(), StatusCode::SERVICE_UNAVAILABLE);
}

#[tokio::test]
async fn a_read_that_fails_for_another_reason_is_not_answered_as_stopped() {
    let error = failed(Duration::from_secs(30), "SELECT 1 / 0").await;

    assert!(stopped(&error).is_none());
}

#[tokio::test]
async fn a_connection_serves_the_next_read_once_it_stopped_one() {
    let pool = pool(Duration::from_millis(50)).await;
    let mut connection = pool.acquire().await.expect("a connection");
    let long = sqlx::query("SELECT pg_sleep(5)").execute(&mut *connection);
    long.await.expect_err("PostgreSQL stops it");

    let next: i32 = sqlx::query_scalar("SELECT 1")
        .fetch_one(&mut *connection)
        .await
        .expect("the next read is served");

    assert_eq!(next, 1);
}
