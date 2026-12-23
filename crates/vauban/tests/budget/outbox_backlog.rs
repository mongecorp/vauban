//! A delivery costs `work` as much with a long backlog waiting behind it as with none, whatever
//! PostgreSQL last knew of the outbox when the backlog arrived.

use std::time::{Duration, Instant};

use serde_json::Value;
use sqlx::PgPool;
use vauban_outbox::{Handler, Handling, OutboxError, Settlement, Worker, backlog, settlement};

use crate::own_database::OwnDatabase;

const TOPIC: &str = "budget.backlog";
const WAITING: i32 = 20_000;
const DELIVERED: u32 = 200;
const PER_DELIVERY: Duration = Duration::from_millis(15);
/// Opening a delivery of each event waiting, once, before the first is delivered.
const OPENING: Duration = Duration::from_secs(5);
/// Counting what waits, as `work` does every ten seconds for its metrics.
const READING: Duration = Duration::from_secs(1);
/// Finding whether one digest is still waited on, as each pull held back asks.
const ONE_ANSWER: Duration = Duration::from_millis(15);
/// What `work` delivers one by one in a quiet time, enough for PostgreSQL to keep its plans.
const DELIVERED_ALONE: i32 = 10;

struct Taking;

impl Handler for Taking {
    fn handle<'a>(&'a self, _: &'a Value) -> Handling<'a> {
        Box::pin(async { Ok(()) })
    }
}

/// An outbox whose statistics stay as the spec leaves them.
async fn an_outbox() -> OwnDatabase {
    let database = OwnDatabase::migrated().await;
    database
        .as_superuser(
            "ALTER TABLE vauban.outbox SET (autovacuum_enabled = off);
             ALTER TABLE vauban.outbox_delivery SET (autovacuum_enabled = off);",
        )
        .await;
    database
}

fn worker(pool: &PgPool) -> Worker {
    Worker::new(pool.clone(), Duration::from_secs(60)).subscribe(TOPIC, "composition", Taking)
}

async fn enqueued(pool: &PgPool, events: i32) {
    sqlx::query(
        "INSERT INTO outbox (id, topic, payload)
         SELECT gen_random_uuid(), $1, '{}' FROM generate_series(1, $2)",
    )
    .bind(TOPIC)
    .bind(events)
    .execute(pool)
    .await
    .expect("the backlog is enqueued");
}

/// Leaves the statistics of an outbox that held a backlog and holds nothing any more.
async fn analysed_once_emptied(database: &OwnDatabase, pool: &PgPool) {
    enqueued(pool, WAITING).await;
    let opened = worker(pool).deliver_next().await;
    opened.expect("the backlog is opened");
    database
        .as_superuser(
            "DELETE FROM vauban.outbox; ANALYZE vauban.outbox; ANALYZE vauban.outbox_delivery;",
        )
        .await;
}

async fn delivers_within_the_budget(worker: &Worker) {
    let started = Instant::now();
    worker.deliver_next().await.expect("the backlog is opened");
    let opening = started.elapsed();
    println!("{WAITING} events opened in {opening:?}");
    assert!(opening < OPENING, "{opening:?}");

    let allowed = PER_DELIVERY * DELIVERED;
    let started = Instant::now();
    let delivering = async {
        for _ in 0..DELIVERED {
            worker.deliver_next().await.expect("an event is delivered");
        }
    };
    let delivered = tokio::time::timeout(allowed, delivering).await;
    let per_delivery = started.elapsed() / DELIVERED;
    println!("a delivery with {WAITING} events waiting: {per_delivery:?}");
    assert!(
        delivered.is_ok(),
        "{DELIVERED} deliveries took over {allowed:?}"
    );
}

#[tokio::test]
async fn a_delivery_costs_no_more_with_twenty_thousand_events_waiting() {
    let database = an_outbox().await;
    let pool = database.pool().await;
    enqueued(&pool, WAITING).await;

    delivers_within_the_budget(&worker(&pool)).await;
}

#[tokio::test]
async fn a_delivery_costs_no_more_when_the_outbox_was_analysed_just_after_it_was_emptied() {
    let database = an_outbox().await;
    let pool = database.pool().await;
    analysed_once_emptied(&database, &pool).await;
    enqueued(&pool, WAITING).await;

    delivers_within_the_budget(&worker(&pool)).await;
}

#[tokio::test]
async fn a_delivery_costs_no_more_when_the_backlog_arrives_after_a_quiet_time() {
    let database = an_outbox().await;
    let pool = database.pool().await;
    let worker = worker(&pool);
    for _ in 0..DELIVERED_ALONE {
        enqueued(&pool, 1).await;
        while worker.deliver_next().await.expect("delivered").is_some() {}
    }
    enqueued(&pool, WAITING).await;

    delivers_within_the_budget(&worker).await;
}

/// The outbox of a backlog opened on statistics taken once it was emptied, and one digest in it.
async fn a_backlog_opened(database: &OwnDatabase, pool: &PgPool) -> String {
    analysed_once_emptied(database, pool).await;
    enqueued(pool, WAITING).await;
    let digest = "sha256:waited-on";
    sqlx::query("INSERT INTO outbox (id, topic, payload) VALUES (gen_random_uuid(), $1, $2)")
        .bind(TOPIC)
        .bind(serde_json::json!({ "digest": digest }))
        .execute(pool)
        .await
        .expect("an event is enqueued");
    let opened = worker(pool).deliver_next().await;
    opened.expect("the backlog is opened");
    digest.to_owned()
}

async fn within<T>(budget: Duration, asked: impl Future<Output = Result<T, OutboxError>>) -> T {
    let started = Instant::now();
    let answered = tokio::time::timeout(budget, asked).await;
    println!("answered in {:?}", started.elapsed());
    answered
        .expect("answered within the budget")
        .expect("the outbox is readable")
}

#[tokio::test]
async fn the_backlog_is_read_as_fast_when_the_outbox_was_analysed_just_after_it_was_emptied() {
    let database = an_outbox().await;
    let pool = database.pool().await;
    a_backlog_opened(&database, &pool).await;

    within(READING, backlog(&pool, "composition", &[TOPIC.to_owned()])).await;
}

#[tokio::test]
async fn the_backlog_is_read_as_fast_when_it_arrives_after_a_quiet_time() {
    let database = an_outbox().await;
    let pool = database.pool().await;
    let topics = [TOPIC.to_owned()];
    enqueued(&pool, DELIVERED_ALONE).await;
    let opened = worker(&pool).deliver_next().await;
    opened.expect("the events are opened");
    database
        .as_superuser("ANALYZE vauban.outbox; ANALYZE vauban.outbox_delivery;")
        .await;
    for _ in 0..DELIVERED_ALONE {
        within(READING, backlog(&pool, "composition", &topics)).await;
    }
    enqueued(&pool, WAITING).await;
    let opened = worker(&pool).deliver_next().await;
    opened.expect("the backlog is opened");

    within(READING, backlog(&pool, "composition", &topics)).await;
}

#[tokio::test]
async fn what_a_pull_waits_on_is_found_as_fast_in_a_long_backlog() {
    let database = an_outbox().await;
    let pool = database.pool().await;
    let digest = a_backlog_opened(&database, &pool).await;

    let asked = settlement(&pool, TOPIC, "composition", &digest);
    assert_eq!(within(ONE_ANSWER, asked).await, Settlement::Awaited);
}

#[tokio::test]
async fn events_nobody_takes_are_parked_as_fast_when_the_outbox_was_analysed_once_emptied() {
    let database = an_outbox().await;
    let pool = database.pool().await;
    analysed_once_emptied(&database, &pool).await;
    enqueued(&pool, WAITING).await;
    worker(&pool)
        .deliver_next()
        .await
        .expect("the backlog is opened");
    sqlx::query("UPDATE outbox SET enqueued_at = now() - interval '30 days', available_at = now() - interval '30 days'")
        .execute(&pool)
        .await
        .expect("the outbox is writable");
    let of_another_topic = Worker::new(pool.clone(), Duration::from_secs(60)).subscribe(
        "budget.other",
        "composition",
        Taking,
    );

    let delivered = within(OPENING, of_another_topic.deliver_next()).await;

    assert!(delivered.is_none());
}
