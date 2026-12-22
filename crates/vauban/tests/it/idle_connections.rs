//! A pooled connection is checked before use once it has sat idle, not while it is busy.

#[path = "../../src/database_pool.rs"]
mod database_pool;

use std::time::Duration;

use sqlx::PgPool;

const LOCAL_DATABASE: &str = "postgres://vauban_app:app_pw@localhost:5432/vauban";
const LONG_ENOUGH_TO_BE_CHECKED: Duration = Duration::from_millis(1_200);

fn database_url() -> String {
    std::env::var("DATABASE_URL").unwrap_or_else(|_| LOCAL_DATABASE.to_owned())
}

/// A pool whose one connection the database has just closed, as a failover does.
async fn a_pool_whose_connection_was_closed() -> PgPool {
    let pool = database_pool::database_pool()
        .max_connections(1)
        .connect(&database_url())
        .await
        .expect("the migrated database `just up` starts");
    let backend: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&pool)
        .await
        .expect("the connection answers");
    let another = PgPool::connect(&database_url())
        .await
        .expect("the migrated database `just up` starts");
    sqlx::query("SELECT pg_terminate_backend($1, 1000)")
        .bind(backend)
        .execute(&another)
        .await
        .expect("a role may close its own connections");
    pool
}

#[tokio::test]
async fn a_connection_closed_while_it_sat_idle_is_replaced_before_it_is_used() {
    let pool = a_pool_whose_connection_was_closed().await;
    tokio::time::sleep(LONG_ENOUGH_TO_BE_CHECKED).await;

    let answered = sqlx::query("SELECT 1").execute(&pool).await;

    assert!(answered.is_ok(), "{answered:?}");
}

#[tokio::test]
async fn a_connection_used_a_moment_ago_is_used_again_unchecked() {
    let pool = a_pool_whose_connection_was_closed().await;

    let answered = sqlx::query("SELECT 1").execute(&pool).await;

    assert!(answered.is_err(), "the closed connection was checked first");
}
