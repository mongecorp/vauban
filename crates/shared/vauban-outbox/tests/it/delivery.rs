use std::str::FromStr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::{Value, json};
use sqlx::PgPool;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use tokio::sync::Notify;
use vauban_outbox::{Delivered, Failure, Handler, Handling, PARKED_AFTER, Worker};

const LOCAL_DATABASE: &str = "postgres://vauban_app:app_pw@localhost:5432/vauban";
const LEASE: Duration = Duration::from_secs(60);
const SHORT_LEASE: Duration = Duration::from_millis(200);
const SUBSCRIBER: &str = "composition";
const ANOTHER_SUBSCRIBER: &str = "intel";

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
    sqlx::query(
        "WITH due AS (UPDATE outbox SET available_at = now() WHERE topic = $1 RETURNING id)
         UPDATE outbox_delivery SET available_at = now() WHERE event_id IN (SELECT id FROM due)",
    )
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

/// Fails in a way no retry can mend.
struct FailingForGood;

impl Handler for FailingForGood {
    fn handle<'a>(&'a self, _: &'a Value) -> Handling<'a> {
        Box::pin(async { Err(Failure::permanent("what the event names is gone")) })
    }
}

/// Waits for what another worker does, however slow the machine.
async fn until(what: &str, is_so: impl AsyncFn() -> bool) {
    let waiting = async {
        while !is_so().await {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    };
    reached(what, waiting).await;
}

async fn reached(what: &str, event: impl Future<Output = ()>) {
    tokio::time::timeout(Duration::from_secs(30), event)
        .await
        .unwrap_or_else(|_| panic!("waited in vain until {what}"));
}

async fn is_due(pool: &PgPool, topic: &str) -> bool {
    sqlx::query_scalar("SELECT available_at <= now() FROM outbox_delivery WHERE topic = $1")
        .bind(topic)
        .fetch_one(pool)
        .await
        .expect("the outbox is readable")
}

/// Whether some session waits for a lock that `session` holds.
async fn is_waited_for(pool: &PgPool, session: i32) -> bool {
    sqlx::query_scalar(
        "SELECT count(*) > 0 FROM pg_stat_activity WHERE $1 = ANY(pg_blocking_pids(pid))",
    )
    .bind(session)
    .fetch_one(pool)
    .await
    .expect("the sessions are readable")
}

struct Stalling;

impl Handler for Stalling {
    fn handle<'a>(&'a self, _: &'a Value) -> Handling<'a> {
        Box::pin(std::future::pending())
    }
}

/// Stalls like `Stalling`, once it has said that it holds the delivery.
#[derive(Clone, Default)]
struct Holding(Arc<Notify>);

impl Handler for Holding {
    fn handle<'a>(&'a self, _: &'a Value) -> Handling<'a> {
        Box::pin(async move {
            self.0.notify_one();
            std::future::pending().await
        })
    }
}

#[tokio::test]
async fn delivers_an_event_to_the_handler_of_its_topic() {
    let pool = pool().await;
    let topic = unique_topic();
    let recording = Recording::default();
    let worker = Worker::new(pool.clone(), LEASE).subscribe(&topic, SUBSCRIBER, recording.clone());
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
    let worker =
        Worker::new(pool.clone(), LEASE).subscribe(&topic, SUBSCRIBER, Recording::default());
    enqueue(&pool, &topic, json!({})).await;

    worker.deliver_next().await.unwrap();

    assert_eq!(waiting(&pool, &topic).await, 0);
}

#[tokio::test]
async fn leaves_an_event_no_handler_takes_for_its_consumer() {
    let pool = pool().await;
    let worker = Worker::new(pool.clone(), LEASE).subscribe(
        &unique_topic(),
        SUBSCRIBER,
        Recording::default(),
    );
    let unhandled = unique_topic();
    enqueue(&pool, &unhandled, json!({})).await;

    assert_eq!(worker.deliver_next().await.unwrap(), None);
    assert_eq!(waiting(&pool, &unhandled).await, 1);
}

#[tokio::test]
async fn a_failed_delivery_waits_before_it_is_retried() {
    let pool = pool().await;
    let topic = unique_topic();
    let worker = Worker::new(pool.clone(), LEASE).subscribe(&topic, SUBSCRIBER, Failing);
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
    let failing = Worker::new(pool.clone(), LEASE).subscribe(&topic, SUBSCRIBER, Failing);
    let recording = Recording::default();
    let recovered =
        Worker::new(pool.clone(), LEASE).subscribe(&topic, SUBSCRIBER, recording.clone());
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
    let worker = Worker::new(pool.clone(), LEASE).subscribe(&topic, SUBSCRIBER, Failing);
    enqueue(&pool, &topic, json!({})).await;
    set_attempts(&pool, &topic, PARKED_AFTER - 1).await;

    assert_eq!(
        worker.deliver_next().await.unwrap(),
        Some(Delivered::Parked)
    );
}

#[tokio::test]
async fn parks_unhandled_an_event_whose_every_attempt_took_its_worker_down() {
    let pool = pool().await;
    let topic = unique_topic();
    let recording = Recording::default();
    let worker = Worker::new(pool.clone(), LEASE).subscribe(&topic, SUBSCRIBER, recording.clone());
    enqueue(&pool, &topic, json!({})).await;
    set_attempts(&pool, &topic, PARKED_AFTER).await;

    assert_eq!(
        worker.deliver_next().await.unwrap(),
        Some(Delivered::Parked)
    );
    assert!(recording.received().is_empty());
}

#[tokio::test]
async fn parks_at_once_an_event_no_retry_can_deliver() {
    let pool = pool().await;
    let topic = unique_topic();
    let worker = Worker::new(pool.clone(), LEASE).subscribe(&topic, SUBSCRIBER, FailingForGood);
    enqueue(&pool, &topic, json!({})).await;

    assert_eq!(
        worker.deliver_next().await.unwrap(),
        Some(Delivered::Parked)
    );
}

#[tokio::test]
async fn never_delivers_a_parked_event_again() {
    let pool = pool().await;
    let topic = unique_topic();
    let worker = Worker::new(pool.clone(), LEASE).subscribe(&topic, SUBSCRIBER, Failing);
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
    let holds = Holding::default();
    let holding = Worker::new(pool.clone(), LEASE).subscribe(&topic, SUBSCRIBER, holds.clone());
    let other =
        Worker::new(pool.clone(), LEASE).subscribe(&topic, SUBSCRIBER, Recording::default());
    enqueue(&pool, &topic, json!({})).await;
    let held = tokio::spawn(async move { holding.deliver_next().await });
    holds.0.notified().await;

    assert_eq!(other.deliver_next().await.unwrap(), None);
    held.abort();
}

#[tokio::test]
async fn abandons_a_delivery_that_outlasts_its_lease() {
    let pool = pool().await;
    let topic = unique_topic();
    let worker = Worker::new(pool.clone(), SHORT_LEASE).subscribe(&topic, SUBSCRIBER, Stalling);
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
    let holding = Holding::default();
    let dying = Worker::new(pool.clone(), Duration::from_secs(1)).subscribe(
        &topic,
        SUBSCRIBER,
        holding.clone(),
    );
    let recording = Recording::default();
    let survivor =
        Worker::new(pool.clone(), LEASE).subscribe(&topic, SUBSCRIBER, recording.clone());
    enqueue(&pool, &topic, json!({ "digest": "sha256:3" })).await;
    let died = tokio::spawn(async move { dying.deliver_next().await });
    reached("the dying worker holds the event", holding.0.notified()).await;
    died.abort();
    until("the lease ends", async || is_due(&pool, &topic).await).await;

    assert_eq!(
        survivor.deliver_next().await.unwrap(),
        Some(Delivered::Handled)
    );
    assert_eq!(recording.received(), vec![json!({ "digest": "sha256:3" })]);
}

#[tokio::test]
#[should_panic(expected = "already handles")]
async fn a_subscriber_takes_one_handler_per_topic_and_a_second_registration_fails_at_startup() {
    let topic = unique_topic();
    let _ = Worker::new(pool().await, LEASE)
        .subscribe(&topic, SUBSCRIBER, Recording::default())
        .subscribe(&topic, SUBSCRIBER, Recording::default());
}

#[tokio::test]
async fn each_subscriber_of_a_topic_receives_the_event_once() {
    let pool = pool().await;
    let topic = unique_topic();
    let (first, second) = (Recording::default(), Recording::default());
    let worker = Worker::new(pool.clone(), LEASE)
        .subscribe(&topic, SUBSCRIBER, first.clone())
        .subscribe(&topic, ANOTHER_SUBSCRIBER, second.clone());
    enqueue(&pool, &topic, json!({ "digest": "sha256:4" })).await;

    let delivered = [
        worker.deliver_next().await.unwrap(),
        worker.deliver_next().await.unwrap(),
        worker.deliver_next().await.unwrap(),
    ];

    assert_eq!(
        delivered,
        [Some(Delivered::Handled), Some(Delivered::Handled), None]
    );
    assert_eq!(
        (first.received(), second.received()),
        (
            vec![json!({ "digest": "sha256:4" })],
            vec![json!({ "digest": "sha256:4" })]
        )
    );
}

#[tokio::test]
async fn a_parked_subscriber_does_not_hold_back_another() {
    let pool = pool().await;
    let topic = unique_topic();
    let recording = Recording::default();
    let worker = Worker::new(pool.clone(), LEASE)
        .subscribe(&topic, SUBSCRIBER, Failing)
        .subscribe(&topic, ANOTHER_SUBSCRIBER, recording.clone());
    enqueue(&pool, &topic, json!({ "digest": "sha256:5" })).await;
    set_attempts(&pool, &topic, PARKED_AFTER - 1).await;

    worker.deliver_next().await.unwrap();
    worker.deliver_next().await.unwrap();

    assert_eq!(recording.received(), vec![json!({ "digest": "sha256:5" })]);
}

#[tokio::test]
async fn the_event_stays_until_every_subscriber_has_it() {
    let pool = pool().await;
    let topic = unique_topic();
    let worker = Worker::new(pool.clone(), LEASE)
        .subscribe(&topic, SUBSCRIBER, Failing)
        .subscribe(&topic, ANOTHER_SUBSCRIBER, Recording::default());
    enqueue(&pool, &topic, json!({})).await;

    worker.deliver_next().await.unwrap();
    worker.deliver_next().await.unwrap();

    assert_eq!(waiting(&pool, &topic).await, 1);
}

#[tokio::test]
async fn the_event_leaves_once_every_subscriber_has_it() {
    let pool = pool().await;
    let topic = unique_topic();
    let worker = Worker::new(pool.clone(), LEASE)
        .subscribe(&topic, SUBSCRIBER, Recording::default())
        .subscribe(&topic, ANOTHER_SUBSCRIBER, Recording::default());
    enqueue(&pool, &topic, json!({})).await;

    worker.deliver_next().await.unwrap();
    worker.deliver_next().await.unwrap();

    assert_eq!(waiting(&pool, &topic).await, 0);
}

#[tokio::test]
async fn an_event_another_worker_removes_while_this_one_opens_its_delivery_stops_nothing() {
    let pool = pool().await;
    let topic = unique_topic();
    let worker =
        Worker::new(pool.clone(), LEASE).subscribe(&topic, SUBSCRIBER, Recording::default());
    enqueue(&pool, &topic, json!({})).await;
    let mut other_worker = pool.begin().await.expect("a transaction opens");
    let other_session: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *other_worker)
        .await
        .expect("the session is readable");
    sqlx::query(
        "INSERT INTO outbox_delivery (event_id, subscriber, topic)
         SELECT id, $2, topic FROM outbox WHERE topic = $1",
    )
    .bind(&topic)
    .bind(SUBSCRIBER)
    .execute(&mut *other_worker)
    .await
    .expect("the other worker opens the delivery");
    let opening = tokio::spawn(async move { worker.deliver_next().await.map(|_| ()) });
    until("the opening waits for the other worker", async || {
        is_waited_for(&pool, other_session).await
    })
    .await;
    sqlx::query("DELETE FROM outbox WHERE topic = $1")
        .bind(&topic)
        .execute(&mut *other_worker)
        .await
        .expect("the other worker removes the delivered event");
    other_worker
        .commit()
        .await
        .expect("the other worker commits");

    assert!(matches!(opening.await, Ok(Ok(()))));
}

#[tokio::test]
async fn lists_each_subscriber_with_the_topics_it_subscribes_to() {
    let worker = Worker::new(pool().await, LEASE)
        .subscribe("artefact.ingested", SUBSCRIBER, Recording::default())
        .subscribe(
            "components.extracted",
            ANOTHER_SUBSCRIBER,
            Recording::default(),
        )
        .subscribe("composition.recorded", SUBSCRIBER, Recording::default());

    assert_eq!(
        worker.subscribers(),
        [
            (
                SUBSCRIBER,
                vec![
                    "artefact.ingested".to_owned(),
                    "composition.recorded".to_owned()
                ]
            ),
            (ANOTHER_SUBSCRIBER, vec!["components.extracted".to_owned()]),
        ]
    );
}

async fn is_claimed(pool: &PgPool, topic: &str) -> bool {
    sqlx::query_scalar("SELECT count(*) > 0 FROM outbox_delivery WHERE topic = $1 AND attempts > 0")
        .bind(topic)
        .fetch_one(pool)
        .await
        .expect("the outbox is readable")
}

#[tokio::test]
async fn a_delivery_stopped_mid_handler_is_released_to_another_worker_at_once() {
    let pool = pool().await;
    let topic = unique_topic();
    enqueue(&pool, &topic, json!({})).await;
    let stalled = Worker::new(pool.clone(), LEASE).subscribe(&topic, SUBSCRIBER, Stalling);
    let (stop, stopping) = tokio::sync::oneshot::channel::<()>();
    let running = tokio::spawn(async move {
        stalled
            .run_until(async {
                let _ = stopping.await;
            })
            .await;
    });
    while !is_claimed(&pool, &topic).await {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    stop.send(()).expect("the worker is running");
    running.await.expect("the worker stops");

    let recording = Recording::default();
    let other = Worker::new(pool.clone(), LEASE).subscribe(&topic, SUBSCRIBER, recording.clone());
    assert_eq!(
        other.deliver_next().await.unwrap(),
        Some(Delivered::Handled)
    );
}

#[tokio::test]
async fn a_released_delivery_does_not_count_the_attempt_it_never_finished() {
    let pool = pool().await;
    let topic = unique_topic();
    enqueue(&pool, &topic, json!({})).await;
    let stalled = Worker::new(pool.clone(), LEASE).subscribe(&topic, SUBSCRIBER, Stalling);
    let (stop, stopping) = tokio::sync::oneshot::channel::<()>();
    let running = tokio::spawn(async move {
        stalled
            .run_until(async {
                let _ = stopping.await;
            })
            .await;
    });
    while !is_claimed(&pool, &topic).await {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    stop.send(()).expect("the worker is running");
    running.await.expect("the worker stops");

    let attempts: i32 = sqlx::query_scalar("SELECT attempts FROM outbox_delivery WHERE topic = $1")
        .bind(&topic)
        .fetch_one(&pool)
        .await
        .expect("the outbox is readable");
    assert_eq!(attempts, 0);
}

/// Holds the worker on its second connection, the claim's, until the test has locked the deliveries.
#[derive(Default)]
struct ClaimGate {
    acquired: AtomicUsize,
    claiming: Notify,
    locked: Notify,
}

impl ClaimGate {
    async fn pass(&self) {
        if self.acquired.fetch_add(1, Ordering::SeqCst) + 1 == 2 {
            self.claiming.notify_one();
            self.locked.notified().await;
        }
    }
}

/// A one-connection pool whose sessions carry `name`, held at its claim by `gate`.
async fn gated_pool(name: &str, gate: Arc<ClaimGate>) -> PgPool {
    let url = std::env::var("DATABASE_URL").unwrap_or_else(|_| LOCAL_DATABASE.to_owned());
    let options = PgConnectOptions::from_str(&url)
        .expect("a database URL")
        .application_name(name);
    PgPoolOptions::new()
        .max_connections(1)
        .before_acquire(move |_, _| {
            let gate = gate.clone();
            Box::pin(async move {
                gate.pass().await;
                Ok(true)
            })
        })
        .connect_with(options)
        .await
        .expect("the migrated database `just up` starts")
}

async fn waits_on_a_lock(pool: &PgPool, name: &str) -> bool {
    sqlx::query_scalar(
        "SELECT count(*) > 0 FROM pg_stat_activity
         WHERE application_name = $1 AND wait_event_type = 'Lock'",
    )
    .bind(name)
    .fetch_one(pool)
    .await
    .expect("the activity is readable")
}

#[tokio::test]
async fn a_worker_stopped_mid_claim_finishes_the_claim_and_releases_it_uncounted() {
    let pool = pool().await;
    let topic = unique_topic();
    enqueue(&pool, &topic, json!({})).await;
    let gate = Arc::new(ClaimGate::default());
    let worker = Worker::new(gated_pool(&topic, gate.clone()).await, LEASE).subscribe(
        &topic,
        SUBSCRIBER,
        Recording::default(),
    );
    let (stop, stopping) = tokio::sync::oneshot::channel::<()>();
    let stop_seen = Arc::new(Notify::new());
    let seen = stop_seen.clone();
    let running = tokio::spawn(async move {
        worker
            .run_until(async move {
                let _ = stopping.await;
                seen.notify_one();
            })
            .await;
    });
    gate.claiming.notified().await;
    let mut lock = pool.begin().await.expect("a transaction opens");
    sqlx::query("LOCK TABLE outbox_delivery IN SHARE MODE")
        .execute(&mut *lock)
        .await
        .expect("the deliveries lock");
    gate.locked.notify_one();
    while !waits_on_a_lock(&pool, &topic).await {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    stop.send(()).expect("the worker is running");
    stop_seen.notified().await;
    assert!(!running.is_finished(), "the worker abandoned its claim");
    lock.commit().await.expect("the lock is released");
    running.await.expect("the worker stops");

    let (attempts, is_due): (i32, bool) = sqlx::query_as(
        "SELECT attempts, available_at <= now() FROM outbox_delivery WHERE topic = $1",
    )
    .bind(&topic)
    .fetch_one(&pool)
    .await
    .expect("the outbox is readable");
    assert_eq!((attempts, is_due), (0, true));
}

#[tokio::test]
async fn stopping_interrupts_the_back_off_from_an_unreachable_outbox() {
    let unreachable = sqlx::postgres::PgPoolOptions::new()
        .acquire_timeout(Duration::from_millis(200))
        .connect_lazy("postgres://vauban_app:app_pw@127.0.0.1:1/vauban")
        .expect("a lazy pool");
    let worker = Arc::new(Worker::new(unreachable, LEASE).subscribe(
        &unique_topic(),
        SUBSCRIBER,
        Recording::default(),
    ));
    let (stop, stopping) = tokio::sync::oneshot::channel::<()>();
    let running = tokio::spawn({
        let worker = worker.clone();
        async move {
            worker
                .run_until(async {
                    let _ = stopping.await;
                })
                .await;
        }
    });
    until("the worker backs off", async || {
        worker.samples()[0].value >= 1.0
    })
    .await;

    stop.send(()).expect("the worker is running");

    tokio::time::timeout(Duration::from_millis(300), running)
        .await
        .expect("stopping cuts the back-off short")
        .expect("the worker stops");
}

/// The events of `topic` enqueued `ago`, and due since then.
async fn enqueued_ago(pool: &PgPool, topic: &str, ago: Duration) {
    sqlx::query(
        "UPDATE outbox SET enqueued_at = now() - make_interval(secs => $2),
                           available_at = now() - make_interval(secs => $2)
         WHERE topic = $1",
    )
    .bind(topic)
    .bind(ago.as_secs_f64())
    .execute(pool)
    .await
    .expect("the outbox is writable");
}

async fn is_parked(pool: &PgPool, topic: &str) -> bool {
    sqlx::query_scalar("SELECT parked_at IS NOT NULL FROM outbox WHERE topic = $1")
        .bind(topic)
        .fetch_one(pool)
        .await
        .expect("the event is still kept")
}

async fn delivery_is_parked(pool: &PgPool, topic: &str, subscriber: &str) -> bool {
    sqlx::query_scalar(
        "SELECT d.parked_at IS NOT NULL FROM outbox_delivery d JOIN outbox o ON o.id = d.event_id
         WHERE o.topic = $1 AND d.subscriber = $2",
    )
    .bind(topic)
    .bind(subscriber)
    .fetch_one(pool)
    .await
    .expect("the subscriber has a delivery of the event")
}

const LONGER_THAN_THE_GRACE: Duration = Duration::from_secs(2 * 60 * 60);
const WITHIN_THE_GRACE: Duration = Duration::from_secs(59 * 60);

#[tokio::test]
async fn parks_an_event_nobody_subscribes_to_once_its_grace_has_passed() {
    let pool = pool().await;
    let worker = Worker::new(pool.clone(), LEASE).subscribe(
        &unique_topic(),
        SUBSCRIBER,
        Recording::default(),
    );
    let unsubscribed = unique_topic();
    enqueue(&pool, &unsubscribed, json!({})).await;
    enqueued_ago(&pool, &unsubscribed, LONGER_THAN_THE_GRACE).await;

    worker.deliver_next().await.unwrap();

    assert!(is_parked(&pool, &unsubscribed).await);
}

#[tokio::test]
async fn leaves_an_event_nobody_subscribes_to_pending_within_its_grace() {
    let pool = pool().await;
    let worker = Worker::new(pool.clone(), LEASE).subscribe(
        &unique_topic(),
        SUBSCRIBER,
        Recording::default(),
    );
    let unsubscribed = unique_topic();
    enqueue(&pool, &unsubscribed, json!({})).await;
    enqueued_ago(&pool, &unsubscribed, WITHIN_THE_GRACE).await;

    worker.deliver_next().await.unwrap();

    assert!(!is_parked(&pool, &unsubscribed).await);
}

#[tokio::test]
async fn never_parks_an_event_once_a_subscriber_has_its_delivery_however_long_it_then_waits() {
    let pool = pool().await;
    let topic = unique_topic();
    let subscribed = Worker::new(pool.clone(), LEASE).subscribe(&topic, SUBSCRIBER, Failing);
    let another = Worker::new(pool.clone(), LEASE).subscribe(
        &unique_topic(),
        SUBSCRIBER,
        Recording::default(),
    );
    enqueue(&pool, &topic, json!({})).await;
    subscribed.deliver_next().await.unwrap();
    enqueued_ago(&pool, &topic, LONGER_THAN_THE_GRACE).await;

    another.deliver_next().await.unwrap();

    assert!(!is_parked(&pool, &topic).await);
}

#[tokio::test]
async fn a_subscriber_added_after_an_event_was_parked_finds_it_parked_rather_than_lost() {
    let pool = pool().await;
    let topic = unique_topic();
    let before = Worker::new(pool.clone(), LEASE).subscribe(
        &unique_topic(),
        SUBSCRIBER,
        Recording::default(),
    );
    enqueue(&pool, &topic, json!({})).await;
    enqueued_ago(&pool, &topic, LONGER_THAN_THE_GRACE).await;
    before.deliver_next().await.unwrap();
    let after =
        Worker::new(pool.clone(), LEASE).subscribe(&topic, SUBSCRIBER, Recording::default());

    assert_eq!(after.deliver_next().await.unwrap(), None);
    assert!(delivery_is_parked(&pool, &topic, SUBSCRIBER).await);
    assert_eq!(waiting(&pool, &topic).await, 1);
}

#[tokio::test]
async fn an_event_on_a_topic_only_the_next_release_subscribes_to_is_delivered_once_it_runs() {
    let pool = pool().await;
    let new_topic = unique_topic();
    let previous_release = Worker::new(pool.clone(), LEASE).subscribe(
        &unique_topic(),
        SUBSCRIBER,
        Recording::default(),
    );
    let recording = Recording::default();
    let next_release =
        Worker::new(pool.clone(), LEASE).subscribe(&new_topic, SUBSCRIBER, recording.clone());
    enqueue(&pool, &new_topic, json!({ "digest": "sha256:new" })).await;

    previous_release.deliver_next().await.unwrap();

    assert_eq!(
        next_release.deliver_next().await.unwrap(),
        Some(Delivered::Handled)
    );
    assert_eq!(
        recording.received(),
        vec![json!({ "digest": "sha256:new" })]
    );
}

async fn enqueue_at(pool: &PgPool, topic: &str, due: time::OffsetDateTime) {
    let mut transaction = pool.begin().await.expect("a transaction opens");
    vauban_outbox::enqueue_at(&mut transaction, topic, &json!({}), due)
        .await
        .expect("the event is enqueued");
    transaction.commit().await.expect("the transaction commits");
}

#[tokio::test]
async fn an_event_enqueued_for_later_is_not_delivered_before_then() {
    let pool = pool().await;
    let topic = unique_topic();
    let recording = Recording::default();
    let worker = Worker::new(pool.clone(), LEASE).subscribe(&topic, SUBSCRIBER, recording.clone());
    enqueue_at(
        &pool,
        &topic,
        time::OffsetDateTime::now_utc() + time::Duration::hours(1),
    )
    .await;

    assert_eq!(worker.deliver_next().await.unwrap(), None);
}

#[tokio::test]
async fn an_event_enqueued_for_later_is_delivered_once_due() {
    let pool = pool().await;
    let topic = unique_topic();
    let recording = Recording::default();
    let worker = Worker::new(pool.clone(), LEASE).subscribe(&topic, SUBSCRIBER, recording.clone());
    enqueue_at(
        &pool,
        &topic,
        time::OffsetDateTime::now_utc() + time::Duration::hours(1),
    )
    .await;
    make_due(&pool, &topic).await;

    worker.deliver_next().await.unwrap();

    assert_eq!(recording.received(), [json!({})]);
}

/// The events of `topic`, enqueued for later, as if enqueued longer ago than the grace.
async fn enqueued_long_before_due(pool: &PgPool, topic: &str) {
    sqlx::query(
        "UPDATE outbox SET enqueued_at = now() - make_interval(secs => $2) WHERE topic = $1",
    )
    .bind(topic)
    .bind(LONGER_THAN_THE_GRACE.as_secs_f64())
    .execute(pool)
    .await
    .expect("the outbox is writable");
}

#[tokio::test]
async fn leaves_an_event_nobody_subscribes_to_pending_until_its_grace_has_passed_since_it_fell_due()
{
    let pool = pool().await;
    let worker = Worker::new(pool.clone(), LEASE).subscribe(
        &unique_topic(),
        SUBSCRIBER,
        Recording::default(),
    );
    let unsubscribed = unique_topic();
    enqueue_at(
        &pool,
        &unsubscribed,
        time::OffsetDateTime::now_utc() + time::Duration::days(30),
    )
    .await;
    enqueued_long_before_due(&pool, &unsubscribed).await;

    worker.deliver_next().await.unwrap();

    assert!(!is_parked(&pool, &unsubscribed).await);
}

#[tokio::test]
async fn delivers_the_event_due_first_whatever_its_topic_or_subscriber() {
    let pool = pool().await;
    let (earlier, later) = (unique_topic(), unique_topic());
    let (first, second) = (Recording::default(), Recording::default());
    let worker = Worker::new(pool.clone(), LEASE)
        .subscribe(&later, ANOTHER_SUBSCRIBER, second.clone())
        .subscribe(&earlier, SUBSCRIBER, first.clone());
    let now = time::OffsetDateTime::now_utc();
    enqueue_at(&pool, &later, now - time::Duration::minutes(1)).await;
    enqueue_at(&pool, &earlier, now - time::Duration::minutes(2)).await;

    worker.deliver_next().await.unwrap();

    assert_eq!((first.received().len(), second.received().len()), (1, 0));
}

/// Takes long enough over each event for a backlog of them to outlast [`PROMPTLY`].
struct Taking;

impl Handler for Taking {
    fn handle<'a>(&'a self, _: &'a Value) -> Handling<'a> {
        Box::pin(async {
            tokio::time::sleep(Duration::from_millis(200)).await;
            Ok(())
        })
    }
}

const PROMPTLY: Duration = Duration::from_secs(4);

#[tokio::test]
async fn an_event_due_before_the_rest_of_a_backlog_is_delivered_while_it_drains() {
    let pool = pool().await;
    let (backlog, pushed) = (unique_topic(), unique_topic());
    let recording = Recording::default();
    let worker = Worker::new(pool.clone(), LEASE)
        .subscribe(&backlog, SUBSCRIBER, Taking)
        .subscribe(&pushed, SUBSCRIBER, recording.clone());
    for _ in 0..50 {
        enqueue(&pool, &backlog, json!({})).await;
    }

    let draining = worker.run_until(tokio::time::sleep(PROMPTLY));
    let pushing = async {
        tokio::time::sleep(Duration::from_millis(500)).await;
        let sooner = time::OffsetDateTime::now_utc() - time::Duration::minutes(1);
        enqueue_at(&pool, &pushed, sooner).await;
    };
    tokio::join!(draining, pushing);

    assert_eq!(recording.received().len(), 1);
    assert!(waiting(&pool, &backlog).await > 0);
}

#[tokio::test]
async fn how_a_delivery_is_planned_stays_out_of_the_connection_it_was_made_on() {
    let pool = PgPoolOptions::new()
        .max_connections(1)
        .connect_with(pool().await.connect_options().as_ref().clone())
        .await
        .expect("the migrated database `just up` starts");
    let topic = format!("test.{}", uuid::Uuid::now_v7().simple());
    let worker = Worker::new(pool.clone(), LEASE).subscribe(&topic, SUBSCRIBER, Failing);

    worker
        .deliver_next()
        .await
        .expect("the outbox is reachable");

    let settings: Vec<String> = sqlx::query_scalar(
        "SELECT current_setting(name)
         FROM unnest(ARRAY['plan_cache_mode', 'enable_nestloop', 'enable_sort']) AS name",
    )
    .fetch_all(&pool)
    .await
    .expect("the settings are readable");
    assert_eq!(settings, ["auto", "on", "on"]);
}
