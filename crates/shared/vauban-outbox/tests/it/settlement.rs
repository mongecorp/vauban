use serde_json::{Value, json};
use sqlx::PgPool;

use std::time::Duration;

use vauban_outbox::{Failure, Handler, Handling, Worker, is_owed};

const LOCAL_DATABASE: &str = "postgres://vauban_app:app_pw@localhost:5432/vauban";
const LEASE: Duration = Duration::from_secs(60);

async fn pool() -> PgPool {
    let url = std::env::var("DATABASE_URL").unwrap_or_else(|_| LOCAL_DATABASE.to_owned());
    PgPool::connect(&url)
        .await
        .expect("the migrated database `just up` starts")
}

struct Done;

impl Handler for Done {
    fn handle<'a>(&'a self, _: &'a Value) -> Handling<'a> {
        Box::pin(async { Ok(()) })
    }
}

struct Failing;

impl Handler for Failing {
    fn handle<'a>(&'a self, _: &'a Value) -> Handling<'a> {
        Box::pin(async { Err(Failure::new("not now")) })
    }
}

struct GivingUp;

impl Handler for GivingUp {
    fn handle<'a>(&'a self, _: &'a Value) -> Handling<'a> {
        Box::pin(async { Err(Failure::permanent("never")) })
    }
}

/// An event naming `sha256:1`, on a topic no other spec uses.
async fn an_event(pool: &PgPool) -> String {
    let topic = format!("test.{}", uuid::Uuid::now_v7().simple());
    let mut transaction = pool.begin().await.expect("a transaction");
    vauban_outbox::enqueue(&mut transaction, &topic, &json!({ "digest": "sha256:1" }))
        .await
        .expect("the event is enqueued");
    transaction.commit().await.expect("the event is kept");
    topic
}

async fn owes(pool: &PgPool, topic: &str, subscriber: &str, digest: &str) -> bool {
    is_owed(pool, topic, subscriber, digest)
        .await
        .expect("the outbox is readable")
}

#[tokio::test]
async fn an_event_no_delivery_was_opened_for_yet_is_owed() {
    let pool = pool().await;
    let topic = an_event(&pool).await;

    assert!(owes(&pool, &topic, "one", "sha256:1").await);
}

#[tokio::test]
async fn an_event_about_another_digest_is_not_owed() {
    let pool = pool().await;
    let topic = an_event(&pool).await;

    assert!(!owes(&pool, &topic, "one", "sha256:2").await);
}

#[tokio::test]
async fn an_event_one_subscriber_settled_is_owed_by_the_other_alone() {
    let pool = pool().await;
    let topic = an_event(&pool).await;
    let worker = Worker::new(pool.clone(), LEASE)
        .subscribe(&topic, "one", Done)
        .subscribe(&topic, "two", Failing);
    for _ in 0..2 {
        worker
            .deliver_next()
            .await
            .expect("the outbox is reachable");
    }

    assert_eq!(
        (
            owes(&pool, &topic, "one", "sha256:1").await,
            owes(&pool, &topic, "two", "sha256:1").await
        ),
        (false, true)
    );
}

#[tokio::test]
async fn an_event_every_subscriber_settled_is_owed_by_none() {
    let pool = pool().await;
    let topic = an_event(&pool).await;
    Worker::new(pool.clone(), LEASE)
        .subscribe(&topic, "one", Done)
        .deliver_next()
        .await
        .expect("the outbox is reachable");

    assert!(!owes(&pool, &topic, "one", "sha256:1").await);
}

#[tokio::test]
async fn an_event_parked_is_still_owed() {
    let pool = pool().await;
    let topic = an_event(&pool).await;
    Worker::new(pool.clone(), LEASE)
        .subscribe(&topic, "one", GivingUp)
        .deliver_next()
        .await
        .expect("the outbox is reachable");

    assert!(owes(&pool, &topic, "one", "sha256:1").await);
}

/// How many of the outbox's events this transaction has read.
async fn events_read(transaction: &mut sqlx::PgConnection) -> i64 {
    sqlx::query_scalar("SELECT seq_tup_read + idx_tup_fetch FROM pg_stat_xact_user_tables WHERE relname = 'outbox'")
        .fetch_one(transaction)
        .await
        .expect("the transaction's reads are counted")
}

#[tokio::test]
async fn an_event_is_found_by_its_digest_behind_a_backlog_whatever_the_plan() {
    let pool = pool().await;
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

    let owed = is_owed(&mut *transaction, "test.backlog", "one", "sha256:4999")
        .await
        .expect("the outbox is readable");

    let read = events_read(&mut transaction).await - before;
    assert!(
        owed && read < 10,
        "owed: {owed}, after reading {read} events"
    );
}
