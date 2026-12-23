//! What a pull waits on is found by its digest without reading the outbox, whatever plan PostgreSQL
//! kept. On a database of its own: the plan follows the statistics others would leave.

use sqlx::PgConnection;
use vauban_outbox::{Settlement, settlement};

use crate::own_database::OwnDatabase;

/// How many of the outbox's events this transaction has read.
async fn events_read(transaction: &mut PgConnection) -> i64 {
    sqlx::query_scalar(
        "SELECT seq_tup_read + idx_tup_fetch FROM pg_stat_xact_user_tables
         WHERE relname = 'outbox'",
    )
    .fetch_one(transaction)
    .await
    .expect("the transaction's reads are counted")
}

#[tokio::test]
async fn an_event_is_found_by_its_digest_behind_a_backlog_whatever_the_plan() {
    let database = OwnDatabase::migrated().await;
    let pool = database.pool().await;
    let mut transaction = pool.begin().await.expect("a transaction");
    for statement in [
        "SET LOCAL plan_cache_mode = force_generic_plan",
        "INSERT INTO outbox (id, topic, payload)
         SELECT gen_random_uuid(), 'test.backlog', jsonb_build_object('digest', 'sha256:' || n)
         FROM generate_series(1, 5000) AS n",
    ] {
        sqlx::query(statement)
            .execute(&mut *transaction)
            .await
            .expect("a backlog waits");
    }
    let before = events_read(&mut transaction).await;

    let settled = settlement(&mut *transaction, "test.backlog", "one", "sha256:4999")
        .await
        .expect("the outbox is readable");

    let read = events_read(&mut transaction).await - before;
    assert!(
        settled == Settlement::Awaited && read < 10,
        "{settled:?}, after reading {read} events"
    );
}
