use std::time::Duration;

use sqlx::{PgConnection, PgPool};
use uuid::Uuid;
use vauban_outbox::{Backlog, backlog};

const LOCAL_DATABASE: &str = "postgres://vauban_app:app_pw@localhost:5432/vauban";
const A_DAY: Duration = Duration::from_secs(24 * 60 * 60);
const TOPIC: &str = "test.backlog";
const SUBSCRIBER: &str = "composition";
const ANOTHER_SUBSCRIBER: &str = "intel";

async fn pool() -> PgPool {
    let url = std::env::var("DATABASE_URL").unwrap_or_else(|_| LOCAL_DATABASE.to_owned());
    PgPool::connect(&url)
        .await
        .expect("the migrated database `just up` starts")
}

/// An event enqueued `enqueued_ago`, due as soon as it was enqueued.
async fn insert(
    connection: &mut PgConnection,
    enqueued_ago: &str,
    parked_ago: Option<&str>,
) -> Uuid {
    let id = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO outbox (id, topic, payload, enqueued_at, available_at, parked_at)
         VALUES ($1, $2, '{}', now() - $3::interval, now() - $3::interval, now() - $4::interval)",
    )
    .bind(id)
    .bind(TOPIC)
    .bind(enqueued_ago)
    .bind(parked_ago)
    .execute(connection)
    .await
    .expect("the outbox is writable");
    id
}

/// An event enqueued `enqueued_ago` for later, due `due_in` from now (negative: already due).
async fn insert_for_later(connection: &mut PgConnection, enqueued_ago: &str, due_in: &str) {
    sqlx::query(
        "INSERT INTO outbox (id, topic, payload, enqueued_at, available_at)
         VALUES ($1, $2, '{}', now() - $3::interval, now() + $4::interval)",
    )
    .bind(Uuid::now_v7())
    .bind(TOPIC)
    .bind(enqueued_ago)
    .bind(due_in)
    .execute(connection)
    .await
    .expect("the outbox is writable");
}

async fn deliver(connection: &mut PgConnection, event: Uuid, subscriber: &str, state: &str) {
    sqlx::query(
        "INSERT INTO outbox_delivery (event_id, subscriber, topic, parked_at, delivered_at)
         VALUES ($1, $2, $3,
                 CASE WHEN $4 = 'parked' THEN now() END,
                 CASE WHEN $4 = 'delivered' THEN now() END)",
    )
    .bind(event)
    .bind(subscriber)
    .bind(TOPIC)
    .bind(state)
    .execute(connection)
    .await
    .expect("the outbox is writable");
}

async fn read(connection: &mut PgConnection, subscriber: &'static str) -> Backlog {
    backlog(connection, subscriber, &[TOPIC.to_owned()])
        .await
        .expect("the outbox is readable")
}

#[tokio::test]
async fn the_depth_counts_an_event_waiting_for_delivery() {
    let mut transaction = pool().await.begin().await.unwrap();
    let before = read(&mut transaction, SUBSCRIBER).await;
    insert(&mut transaction, "0 seconds", None).await;

    assert_eq!(
        read(&mut transaction, SUBSCRIBER).await.depth,
        before.depth + 1
    );
}

#[tokio::test]
async fn the_oldest_age_is_that_of_the_event_waiting_longest() {
    let mut transaction = pool().await.begin().await.unwrap();
    insert(&mut transaction, "2 days", None).await;

    assert!(read(&mut transaction, SUBSCRIBER).await.oldest_age >= 2 * A_DAY);
}

#[tokio::test]
async fn an_event_parked_by_a_previous_release_counts_as_parked_rather_than_waiting() {
    let mut transaction = pool().await.begin().await.unwrap();
    let before = read(&mut transaction, SUBSCRIBER).await;
    insert(&mut transaction, "3 days", Some("1 day")).await;

    assert_eq!(
        read(&mut transaction, SUBSCRIBER).await,
        Backlog {
            parked: before.parked + 1,
            ..before
        }
    );
}

#[tokio::test]
async fn a_delivery_parked_for_one_subscriber_counts_as_parked_for_that_subscriber_only() {
    let mut transaction = pool().await.begin().await.unwrap();
    let (before, before_another) = (
        read(&mut transaction, SUBSCRIBER).await,
        read(&mut transaction, ANOTHER_SUBSCRIBER).await,
    );
    let event = insert(&mut transaction, "0 seconds", None).await;
    deliver(&mut transaction, event, SUBSCRIBER, "parked").await;

    assert_eq!(
        (
            read(&mut transaction, SUBSCRIBER).await.parked,
            read(&mut transaction, ANOTHER_SUBSCRIBER).await.depth
        ),
        (before.parked + 1, before_another.depth + 1)
    );
}

#[tokio::test]
async fn an_event_a_subscriber_already_has_waits_no_longer_for_it() {
    let mut transaction = pool().await.begin().await.unwrap();
    let before = read(&mut transaction, SUBSCRIBER).await;
    let event = insert(&mut transaction, "0 seconds", None).await;
    deliver(&mut transaction, event, SUBSCRIBER, "delivered").await;

    assert_eq!(read(&mut transaction, SUBSCRIBER).await.depth, before.depth);
}

#[tokio::test]
async fn an_event_whose_delivery_is_still_pending_keeps_waiting() {
    let mut transaction = pool().await.begin().await.unwrap();
    let before = read(&mut transaction, SUBSCRIBER).await;
    let event = insert(&mut transaction, "0 seconds", None).await;
    deliver(&mut transaction, event, SUBSCRIBER, "pending").await;

    assert_eq!(
        read(&mut transaction, SUBSCRIBER).await.depth,
        before.depth + 1
    );
}

#[tokio::test]
async fn a_pending_delivery_of_an_event_a_previous_release_parked_counts_as_parked() {
    let mut transaction = pool().await.begin().await.unwrap();
    let before = read(&mut transaction, SUBSCRIBER).await;
    let event = insert(&mut transaction, "3 days", Some("1 day")).await;
    deliver(&mut transaction, event, SUBSCRIBER, "pending").await;

    assert_eq!(
        read(&mut transaction, SUBSCRIBER).await,
        Backlog {
            parked: before.parked + 1,
            ..before
        }
    );
}

#[tokio::test]
async fn an_event_enqueued_for_later_does_not_wait_before_it_is_due() {
    let mut transaction = pool().await.begin().await.unwrap();
    let before = read(&mut transaction, SUBSCRIBER).await;
    insert_for_later(&mut transaction, "30 days", "1 day").await;

    assert_eq!(read(&mut transaction, SUBSCRIBER).await, before);
}

#[tokio::test]
async fn an_event_enqueued_for_later_has_waited_only_since_it_fell_due() {
    let mut transaction = pool().await.begin().await.unwrap();
    insert_for_later(&mut transaction, "30 days", "-1 hour").await;

    assert!(read(&mut transaction, SUBSCRIBER).await.oldest_age < A_DAY);
}
