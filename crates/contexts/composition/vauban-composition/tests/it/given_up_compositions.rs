//! Whether composing an artefact was given up on, told from what the outbox still owes it.

use sqlx::PgPool;
use uuid::Uuid;
use vauban_composition::application::port::{CompositionRecords, GivenUpCompositions};
use vauban_composition::contract::{CompositionQuality, CompositionsGivenUp};
use vauban_composition::domain::{Composition, IMAGE_MANIFESTS};
use vauban_composition::infrastructure::{COMPOSITION, PostgresCompositionRecords};
use vauban_registry::contract::ARTEFACT_INGESTED;
use vauban_storage::contract::Digest;

const LOCAL_DATABASE: &str = "postgres://vauban_app:app_pw@localhost:5432/vauban";

async fn pool() -> PgPool {
    let url = std::env::var("DATABASE_URL").unwrap_or_else(|_| LOCAL_DATABASE.to_owned());
    PgPool::connect(&url)
        .await
        .expect("the migrated database `just up` starts")
}

fn unique_digest() -> Digest {
    format!("sha256:{:0>64}", Uuid::now_v7().simple().to_string())
        .parse()
        .expect("a well-formed digest")
}

/// That `digest` was ingested, its delivery to composition parked or not: due only later, so no
/// `work` running beside this takes it.
async fn ingested(pool: &PgPool, digest: &Digest, is_parked: bool) {
    let event = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO outbox (id, topic, payload, available_at)
         VALUES ($1, $2, jsonb_build_object('digest', $3::text), now() + interval '1 hour')",
    )
    .bind(event)
    .bind(ARTEFACT_INGESTED)
    .bind(digest.to_string())
    .execute(pool)
    .await
    .expect("the event is kept");
    sqlx::query(
        "INSERT INTO outbox_delivery (event_id, subscriber, topic, available_at, parked_at)
         VALUES ($1, $2, $3, now() + interval '1 hour', CASE WHEN $4 THEN now() END)
         ON CONFLICT (event_id, subscriber) DO UPDATE SET parked_at = EXCLUDED.parked_at",
    )
    .bind(event)
    .bind(COMPOSITION)
    .bind(ARTEFACT_INGESTED)
    .bind(is_parked)
    .execute(pool)
    .await
    .expect("the delivery is kept");
}

async fn is_given_up(pool: &PgPool, digest: &Digest) -> bool {
    PostgresCompositionRecords::new(pool.clone())
        .is_given_up(digest)
        .await
        .expect("the outbox is readable")
}

#[tokio::test]
async fn an_artefact_still_to_be_composed_is_not_given_up() {
    let (pool, digest) = (pool().await, unique_digest());
    ingested(&pool, &digest, false).await;
    assert!(!is_given_up(&pool, &digest).await);
}

#[tokio::test]
async fn an_artefact_whose_delivery_is_parked_is_given_up() {
    let (pool, digest) = (pool().await, unique_digest());
    ingested(&pool, &digest, true).await;
    assert!(is_given_up(&pool, &digest).await);
}

#[tokio::test]
async fn an_artefact_nothing_is_left_to_compose_is_given_up() {
    assert!(is_given_up(&pool().await, &unique_digest()).await);
}

#[tokio::test]
async fn an_artefact_composed_meanwhile_is_not_given_up() {
    let (pool, digest) = (pool().await, unique_digest());
    let composition = Composition {
        quality: CompositionQuality::Complete,
        occurrences: vec![],
    };
    PostgresCompositionRecords::new(pool.clone())
        .record("team/app", IMAGE_MANIFESTS[0], &digest, &composition, None)
        .await
        .expect("the composition is recorded");
    assert!(!is_given_up(&pool, &digest).await);
}

async fn are_given_up(pool: &PgPool, digests: &[&Digest]) -> Vec<bool> {
    let digests: Vec<String> = digests.iter().map(ToString::to_string).collect();
    PostgresCompositionRecords::new(pool.clone())
        .are_given_up(&digests)
        .await
        .expect("the outbox is readable")
}

#[tokio::test]
async fn composing_is_given_up_for_a_page_once_parked_but_neither_while_owed_nor_where_never_owed()
{
    let pool = pool().await;
    let (given_up, owed, never_owed) = (unique_digest(), unique_digest(), unique_digest());
    ingested(&pool, &given_up, true).await;
    ingested(&pool, &owed, false).await;

    let are_given_up = are_given_up(&pool, &[&given_up, &owed, &never_owed]).await;

    assert_eq!(are_given_up, [true, false, false]);
}
