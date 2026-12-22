//! One `vauban migrate` at a time, and what one interrupted left behind.

use std::time::Duration;

use sqlx::PgConnection;

/// Whoever migrates holds this advisory lock for as long as the connection it took it on.
const MIGRATING: i64 = 0x7661_7562_616e_0001;
const NEXT_LOOK: Duration = Duration::from_millis(500);

/// Waits for every other run to end. It asks again and again rather than in one query left open: an
/// index built concurrently waits for the queries open before it, and would never end.
pub async fn wait_for_the_others(connection: &mut PgConnection) -> Result<(), sqlx::Error> {
    if is_alone(connection).await? {
        return Ok(());
    }
    println!("vauban migrate: waiting for another run to end");
    while !is_alone(connection).await? {
        tokio::time::sleep(NEXT_LOOK).await;
    }
    Ok(())
}

async fn is_alone(connection: &mut PgConnection) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar("SELECT pg_try_advisory_lock($1)")
        .bind(MIGRATING)
        .fetch_one(connection)
        .await
}

/// The commands that clear the indexes whose build was interrupted, which nothing can use; not the
/// copies PostgreSQL makes to rebuild one.
pub async fn clearing_unfinished_indexes(
    connection: &mut PgConnection,
) -> Result<Vec<String>, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT format('DROP INDEX CONCURRENTLY %I.%I', current_schema(), pg_class.relname)
         FROM pg_index
         JOIN pg_class ON pg_class.oid = pg_index.indexrelid
         WHERE NOT pg_index.indisvalid
           AND pg_class.relnamespace = current_schema()::regnamespace
           AND pg_class.relname !~ '_cc(new|old)[0-9]*$'
         ORDER BY pg_class.relname",
    )
    .fetch_all(connection)
    .await
}
