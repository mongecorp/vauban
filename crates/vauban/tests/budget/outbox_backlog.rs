//! A delivery costs `work` as much with a long backlog waiting behind it as with none.

use std::time::{Duration, Instant};

use serde_json::Value;
use sqlx::PgPool;
use vauban_outbox::{Handler, Handling, Worker};

const LOCAL_DATABASE: &str = "postgres://vauban_app:app_pw@localhost:5432/vauban";
const TOPIC: &str = "budget.backlog";
const WAITING: i32 = 20_000;
const DELIVERED: u32 = 200;
const PER_DELIVERY: Duration = Duration::from_millis(15);

struct Taking;

impl Handler for Taking {
    fn handle<'a>(&'a self, _: &'a Value) -> Handling<'a> {
        Box::pin(async { Ok(()) })
    }
}

async fn forget_the_backlog(pool: &PgPool) {
    sqlx::query("DELETE FROM outbox WHERE topic = $1")
        .bind(TOPIC)
        .execute(pool)
        .await
        .expect("the outbox is writable");
}

async fn a_backlog(pool: &PgPool) {
    forget_the_backlog(pool).await;
    sqlx::query(
        "INSERT INTO outbox (id, topic, payload)
         SELECT gen_random_uuid(), $1, '{}' FROM generate_series(1, $2)",
    )
    .bind(TOPIC)
    .bind(WAITING)
    .execute(pool)
    .await
    .expect("the backlog is enqueued");
}

#[tokio::test]
async fn a_delivery_costs_no_more_with_twenty_thousand_events_waiting() {
    let url = std::env::var("DATABASE_URL").unwrap_or_else(|_| LOCAL_DATABASE.to_owned());
    let pool = PgPool::connect(&url)
        .await
        .expect("the database `just up` starts");
    a_backlog(&pool).await;
    let worker =
        Worker::new(pool.clone(), Duration::from_secs(60)).subscribe(TOPIC, "composition", Taking);
    worker.deliver_next().await.expect("the backlog is opened");

    let started = Instant::now();
    for _ in 0..DELIVERED {
        worker.deliver_next().await.expect("an event is delivered");
    }
    let per_delivery = started.elapsed() / DELIVERED;

    forget_the_backlog(&pool).await;
    println!("a delivery with {WAITING} events waiting: {per_delivery:?}");
    assert!(per_delivery < PER_DELIVERY, "{per_delivery:?}");
}
