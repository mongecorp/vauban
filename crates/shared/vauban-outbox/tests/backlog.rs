use std::time::Duration;

use sqlx::{PgConnection, PgPool};
use vauban_outbox::{Backlog, backlog};

const LOCAL_DATABASE: &str = "postgres://vauban_app:app_pw@localhost:5432/vauban";
const A_DAY: Duration = Duration::from_secs(24 * 60 * 60);

async fn pool() -> PgPool {
    let url = std::env::var("DATABASE_URL").unwrap_or_else(|_| LOCAL_DATABASE.to_owned());
    PgPool::connect(&url)
        .await
        .expect("the migrated database `just up` starts")
}

async fn insert(connection: &mut PgConnection, enqueued_ago: &str, parked_ago: Option<&str>) {
    sqlx::query(
        "INSERT INTO outbox (id, topic, payload, enqueued_at, parked_at)
         VALUES ($1, 'test.backlog', '{}', now() - $2::interval, now() - $3::interval)",
    )
    .bind(uuid::Uuid::now_v7())
    .bind(enqueued_ago)
    .bind(parked_ago)
    .execute(connection)
    .await
    .expect("the outbox is writable");
}

async fn read(connection: &mut PgConnection) -> Backlog {
    backlog(connection).await.expect("the outbox is readable")
}

#[tokio::test]
async fn the_depth_counts_an_event_waiting_for_delivery() {
    let mut transaction = pool().await.begin().await.unwrap();
    let before = read(&mut transaction).await;
    insert(&mut transaction, "0 seconds", None).await;

    assert_eq!(read(&mut transaction).await.depth, before.depth + 1);
}

#[tokio::test]
async fn the_oldest_age_is_that_of_the_event_waiting_longest() {
    let mut transaction = pool().await.begin().await.unwrap();
    insert(&mut transaction, "2 days", None).await;

    assert!(read(&mut transaction).await.oldest_age >= 2 * A_DAY);
}

#[tokio::test]
async fn a_parked_event_counts_as_parked_rather_than_waiting() {
    let mut transaction = pool().await.begin().await.unwrap();
    let before = read(&mut transaction).await;
    insert(&mut transaction, "3 days", Some("1 day")).await;

    assert_eq!(
        read(&mut transaction).await,
        Backlog {
            parked: before.parked + 1,
            ..before
        }
    );
}
