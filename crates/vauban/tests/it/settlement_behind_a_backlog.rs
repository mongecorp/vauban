//! What pulls wait on is found by digest without reading the outbox, whatever plan PostgreSQL kept.
//! On a database of its own: the plan follows the statistics others would leave.

use sqlx::{PgConnection, Postgres, Transaction};
use vauban_outbox::{Settlement, unsettled_among};

use crate::own_database::OwnDatabase;

/// A transaction that sees 5,000 events waiting, and plans as a statement used often does.
async fn behind_a_backlog(database: &OwnDatabase) -> Transaction<'static, Postgres> {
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
    transaction
}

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

/// How many of `digests` are awaited, and how many events were read to tell.
async fn awaited_among(transaction: &mut PgConnection, digests: &[String]) -> (usize, i64) {
    let before = events_read(transaction).await;
    let owed = unsettled_among(&mut *transaction, "test.backlog", "one", digests)
        .await
        .expect("the outbox is readable");
    let awaited = owed.values().filter(|owed| **owed == Settlement::Awaited);
    (awaited.count(), events_read(transaction).await - before)
}

#[tokio::test]
async fn an_event_is_found_by_its_digest_behind_a_backlog_whatever_the_plan() {
    let database = OwnDatabase::migrated().await;
    let mut transaction = behind_a_backlog(&database).await;

    let found = awaited_among(&mut transaction, &["sha256:4999".to_owned()]).await;

    assert_eq!(found, (1, 1));
}

#[tokio::test]
async fn a_page_of_digests_reads_only_the_events_that_name_them() {
    let database = OwnDatabase::migrated().await;
    let mut transaction = behind_a_backlog(&database).await;
    let page: Vec<String> = (4901..=5000).map(|n| format!("sha256:{n}")).collect();

    assert_eq!(awaited_among(&mut transaction, &page).await, (100, 100));
}
