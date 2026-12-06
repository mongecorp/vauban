use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::{Value, json};
use sqlx::PgPool;
use vauban_outbox::{Delivered, Failure, Handler, Handling, PARKED_AFTER, Worker};

const LOCAL_DATABASE: &str = "postgres://vauban_app:app_pw@localhost:5432/vauban";
const LEASE: Duration = Duration::from_secs(60);
const SHORT_LEASE: Duration = Duration::from_millis(200);

async fn pool() -> PgPool {
    let url = std::env::var("DATABASE_URL").unwrap_or_else(|_| LOCAL_DATABASE.to_owned());
    PgPool::connect(&url)
        .await
        .expect("the migrated database `just up` starts")
}

fn unique_topic() -> String {
    format!("test.{}", uuid::Uuid::now_v7().simple())
}

async fn enqueue(pool: &PgPool, topic: &str, payload: Value) {
    let mut transaction = pool.begin().await.expect("a transaction opens");
    vauban_outbox::enqueue(&mut transaction, topic, &payload)
        .await
        .expect("the event is enqueued");
    transaction.commit().await.expect("the transaction commits");
}

async fn waiting(pool: &PgPool, topic: &str) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM outbox WHERE topic = $1")
        .bind(topic)
        .fetch_one(pool)
        .await
        .expect("the outbox is readable")
}

async fn make_due(pool: &PgPool, topic: &str) {
    sqlx::query("UPDATE outbox SET available_at = now() WHERE topic = $1")
        .bind(topic)
        .execute(pool)
        .await
        .expect("the outbox is writable");
}

async fn set_attempts(pool: &PgPool, topic: &str, attempts: i32) {
    sqlx::query("UPDATE outbox SET attempts = $2 WHERE topic = $1")
        .bind(topic)
        .bind(attempts)
        .execute(pool)
        .await
        .expect("the outbox is writable");
}

#[derive(Clone, Default)]
struct Recording(Arc<Mutex<Vec<Value>>>);

impl Recording {
    fn received(&self) -> Vec<Value> {
        self.0.lock().expect("no test thread panicked").clone()
    }
}

impl Handler for Recording {
    fn handle<'a>(&'a self, payload: &'a Value) -> Handling<'a> {
        Box::pin(async move {
            self.0
                .lock()
                .expect("no test thread panicked")
                .push(payload.clone());
            Ok(())
        })
    }
}

struct Failing;

impl Handler for Failing {
    fn handle<'a>(&'a self, _: &'a Value) -> Handling<'a> {
        Box::pin(async { Err(Failure::new("the extraction failed")) })
    }
}

struct Stalling;

impl Handler for Stalling {
    fn handle<'a>(&'a self, _: &'a Value) -> Handling<'a> {
        Box::pin(std::future::pending())
    }
}

#[tokio::test]
async fn delivers_an_event_to_the_handler_of_its_topic() {
    let pool = pool().await;
    let topic = unique_topic();
    let recording = Recording::default();
    let worker = Worker::new(pool.clone(), LEASE).handle(&topic, recording.clone());
    enqueue(&pool, &topic, json!({ "digest": "sha256:1" })).await;

    assert_eq!(
        worker.deliver_next().await.unwrap(),
        Some(Delivered::Handled)
    );
    assert_eq!(recording.received(), vec![json!({ "digest": "sha256:1" })]);
}

#[tokio::test]
async fn a_handled_event_leaves_the_outbox() {
    let pool = pool().await;
    let topic = unique_topic();
    let worker = Worker::new(pool.clone(), LEASE).handle(&topic, Recording::default());
    enqueue(&pool, &topic, json!({})).await;

    worker.deliver_next().await.unwrap();

    assert_eq!(waiting(&pool, &topic).await, 0);
}

#[tokio::test]
async fn leaves_an_event_no_handler_takes_for_its_consumer() {
    let pool = pool().await;
    let worker = Worker::new(pool.clone(), LEASE).handle(&unique_topic(), Recording::default());
    let unhandled = unique_topic();
    enqueue(&pool, &unhandled, json!({})).await;

    assert_eq!(worker.deliver_next().await.unwrap(), None);
    assert_eq!(waiting(&pool, &unhandled).await, 1);
}

#[tokio::test]
async fn a_failed_delivery_waits_before_it_is_retried() {
    let pool = pool().await;
    let topic = unique_topic();
    let worker = Worker::new(pool.clone(), LEASE).handle(&topic, Failing);
    enqueue(&pool, &topic, json!({})).await;

    assert_eq!(
        worker.deliver_next().await.unwrap(),
        Some(Delivered::Retried)
    );
    assert_eq!(worker.deliver_next().await.unwrap(), None);
}

#[tokio::test]
async fn a_failed_delivery_is_retried_once_due() {
    let pool = pool().await;
    let topic = unique_topic();
    let failing = Worker::new(pool.clone(), LEASE).handle(&topic, Failing);
    let recording = Recording::default();
    let recovered = Worker::new(pool.clone(), LEASE).handle(&topic, recording.clone());
    enqueue(&pool, &topic, json!({ "digest": "sha256:2" })).await;
    failing.deliver_next().await.unwrap();
    make_due(&pool, &topic).await;

    assert_eq!(
        recovered.deliver_next().await.unwrap(),
        Some(Delivered::Handled)
    );
    assert_eq!(recording.received(), vec![json!({ "digest": "sha256:2" })]);
}

#[tokio::test]
async fn parks_an_event_that_keeps_failing() {
    let pool = pool().await;
    let topic = unique_topic();
    let worker = Worker::new(pool.clone(), LEASE).handle(&topic, Failing);
    enqueue(&pool, &topic, json!({})).await;
    set_attempts(&pool, &topic, PARKED_AFTER - 1).await;

    assert_eq!(
        worker.deliver_next().await.unwrap(),
        Some(Delivered::Parked)
    );
}

#[tokio::test]
async fn never_delivers_a_parked_event_again() {
    let pool = pool().await;
    let topic = unique_topic();
    let worker = Worker::new(pool.clone(), LEASE).handle(&topic, Failing);
    enqueue(&pool, &topic, json!({})).await;
    set_attempts(&pool, &topic, PARKED_AFTER - 1).await;
    worker.deliver_next().await.unwrap();
    make_due(&pool, &topic).await;

    assert_eq!(worker.deliver_next().await.unwrap(), None);
    assert_eq!(waiting(&pool, &topic).await, 1);
}

#[tokio::test]
async fn two_workers_never_hold_the_same_event() {
    let pool = pool().await;
    let topic = unique_topic();
    let holding = Worker::new(pool.clone(), LEASE).handle(&topic, Stalling);
    let other = Worker::new(pool.clone(), LEASE).handle(&topic, Recording::default());
    enqueue(&pool, &topic, json!({})).await;
    let held = tokio::spawn(async move { holding.deliver_next().await });
    tokio::time::sleep(Duration::from_millis(100)).await;

    assert_eq!(other.deliver_next().await.unwrap(), None);
    held.abort();
}

#[tokio::test]
async fn abandons_a_delivery_that_outlasts_its_lease() {
    let pool = pool().await;
    let topic = unique_topic();
    let worker = Worker::new(pool.clone(), SHORT_LEASE).handle(&topic, Stalling);
    enqueue(&pool, &topic, json!({})).await;

    assert_eq!(
        worker.deliver_next().await.unwrap(),
        Some(Delivered::Retried)
    );
}

#[tokio::test]
async fn delivers_again_the_event_of_a_worker_that_died_once_its_lease_ends() {
    let pool = pool().await;
    let topic = unique_topic();
    let dying = Worker::new(pool.clone(), SHORT_LEASE).handle(&topic, Stalling);
    let recording = Recording::default();
    let survivor = Worker::new(pool.clone(), LEASE).handle(&topic, recording.clone());
    enqueue(&pool, &topic, json!({ "digest": "sha256:3" })).await;
    let died = tokio::spawn(async move { dying.deliver_next().await });
    tokio::time::sleep(Duration::from_millis(50)).await;
    died.abort();
    tokio::time::sleep(SHORT_LEASE).await;

    assert_eq!(
        survivor.deliver_next().await.unwrap(),
        Some(Delivered::Handled)
    );
    assert_eq!(recording.received(), vec![json!({ "digest": "sha256:3" })]);
}

#[tokio::test]
#[should_panic(expected = "already has a handler")]
async fn a_topic_takes_one_handler_and_a_second_registration_fails_at_startup() {
    let topic = unique_topic();
    let _ = Worker::new(pool().await, LEASE)
        .handle(&topic, Recording::default())
        .handle(&topic, Recording::default());
}
