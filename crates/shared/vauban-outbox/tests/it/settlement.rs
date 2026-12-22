use serde_json::{Value, json};
use sqlx::PgPool;

use std::collections::HashMap;
use std::time::Duration;

use vauban_outbox::{Failure, Handler, Handling, Settlement, Worker, settlement, unsettled_among};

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
    another_event(pool, &topic).await;
    topic
}

async fn settled(pool: &PgPool, topic: &str, subscriber: &str, digest: &str) -> Settlement {
    settlement(pool, topic, subscriber, digest)
        .await
        .expect("the outbox is readable")
}

#[tokio::test]
async fn an_event_no_delivery_was_opened_for_yet_is_awaited() {
    let pool = pool().await;
    let topic = an_event(&pool).await;

    assert_eq!(
        settled(&pool, &topic, "one", "sha256:1").await,
        Settlement::Awaited
    );
}

#[tokio::test]
async fn of_a_page_of_digests_only_those_owed_an_event_are_answered() {
    let pool = pool().await;
    let topic = an_event(&pool).await;
    let page = ["sha256:1".to_owned(), "sha256:2".to_owned()];

    let unsettled = unsettled_among(&pool, &topic, "one", &page).await;

    let awaited = HashMap::from([("sha256:1".to_owned(), Settlement::Awaited)]);
    assert_eq!(unsettled.expect("the outbox is readable"), awaited);
}

#[tokio::test]
async fn an_event_about_another_digest_owes_nothing() {
    let pool = pool().await;
    let topic = an_event(&pool).await;

    assert_eq!(
        settled(&pool, &topic, "one", "sha256:2").await,
        Settlement::Settled
    );
}

#[tokio::test]
async fn an_event_one_subscriber_settled_is_awaited_from_the_other_alone() {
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
            settled(&pool, &topic, "one", "sha256:1").await,
            settled(&pool, &topic, "two", "sha256:1").await
        ),
        (Settlement::Settled, Settlement::Awaited)
    );
}

#[tokio::test]
async fn an_event_every_subscriber_settled_is_settled() {
    let pool = pool().await;
    let topic = an_event(&pool).await;
    Worker::new(pool.clone(), LEASE)
        .subscribe(&topic, "one", Done)
        .deliver_next()
        .await
        .expect("the outbox is reachable");

    assert_eq!(
        settled(&pool, &topic, "one", "sha256:1").await,
        Settlement::Settled
    );
}

/// Enqueues another event naming `sha256:1` on `topic`.
async fn another_event(pool: &PgPool, topic: &str) {
    let mut transaction = pool.begin().await.expect("a transaction");
    vauban_outbox::enqueue(&mut transaction, topic, &json!({ "digest": "sha256:1" }))
        .await
        .expect("the event is enqueued");
    transaction.commit().await.expect("the event is kept");
}

async fn parked(pool: &PgPool, topic: &str) {
    Worker::new(pool.clone(), LEASE)
        .subscribe(topic, "one", GivingUp)
        .deliver_next()
        .await
        .expect("the outbox is reachable");
}

#[tokio::test]
async fn an_event_parked_is_given_up() {
    let pool = pool().await;
    let topic = an_event(&pool).await;
    parked(&pool, &topic).await;

    assert_eq!(
        settled(&pool, &topic, "one", "sha256:1").await,
        Settlement::GivenUp
    );
}

#[tokio::test]
async fn a_parked_event_beside_one_still_waiting_is_awaited() {
    let pool = pool().await;
    let topic = an_event(&pool).await;
    parked(&pool, &topic).await;
    another_event(&pool, &topic).await;

    assert_eq!(
        settled(&pool, &topic, "one", "sha256:1").await,
        Settlement::Awaited
    );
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

    let settled = settlement(&mut *transaction, "test.backlog", "one", "sha256:4999")
        .await
        .expect("the outbox is readable");

    let read = events_read(&mut transaction).await - before;
    assert!(
        settled == Settlement::Awaited && read < 10,
        "{settled:?}, after reading {read} events"
    );
}

/// Parks the event itself, as one is that no subscriber took in time.
async fn park_the_event(pool: &PgPool, topic: &str) {
    sqlx::query("UPDATE outbox SET parked_at = now() WHERE topic = $1")
        .bind(topic)
        .execute(pool)
        .await
        .expect("the event is kept");
}

#[tokio::test]
async fn an_event_parked_before_any_delivery_was_opened_is_given_up() {
    let pool = pool().await;
    let topic = an_event(&pool).await;
    park_the_event(&pool, &topic).await;

    assert_eq!(
        settled(&pool, &topic, "one", "sha256:1").await,
        Settlement::GivenUp
    );
}

#[tokio::test]
async fn a_delivery_released_from_an_event_that_was_parked_is_awaited() {
    let pool = pool().await;
    let topic = an_event(&pool).await;
    parked(&pool, &topic).await;
    park_the_event(&pool, &topic).await;
    sqlx::query("UPDATE outbox_delivery SET parked_at = NULL, attempts = 0 WHERE topic = $1")
        .bind(&topic)
        .execute(&pool)
        .await
        .expect("the delivery is released");

    assert_eq!(
        settled(&pool, &topic, "one", "sha256:1").await,
        Settlement::Awaited
    );
}
