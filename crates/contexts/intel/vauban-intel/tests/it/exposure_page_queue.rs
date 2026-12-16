//! The next page of refreshing, asked for through the outbox.

use sqlx::PgPool;
use vauban_intel::application::port::ExposurePageQueue;
use vauban_intel::contract::{
    EXPOSURE_REBUILD_REQUESTED, ExposureRebuildRequested, REPOSITORY_EXPOSURE_PAGE, RebuiltUpTo,
    RepositoryExposurePage,
};
use vauban_intel::infrastructure::postgres::PostgresExposurePages;

const LOCAL_DATABASE: &str = "postgres://vauban_app:app_pw@localhost:5432/vauban";

async fn pool() -> PgPool {
    let url = std::env::var("DATABASE_URL").unwrap_or_else(|_| LOCAL_DATABASE.to_owned());
    PgPool::connect(&url)
        .await
        .expect("the migrated database `just up` starts")
}

/// The payloads the outbox holds under `topic` whose `field` reads `value`.
async fn queued(pool: &PgPool, topic: &str, field: &str, value: &str) -> Vec<serde_json::Value> {
    sqlx::query_scalar("SELECT payload FROM outbox WHERE topic = $1 AND payload #>> $2 = $3")
        .bind(topic)
        .bind(field.split('.').collect::<Vec<_>>())
        .bind(value)
        .fetch_all(pool)
        .await
        .expect("the outbox is readable")
}

#[tokio::test]
async fn asks_for_the_next_page_of_a_repository() {
    let pool = pool().await;
    let repository = format!("team/{}", uuid::Uuid::now_v7().simple());
    let next = RepositoryExposurePage {
        repository: repository.clone(),
        after: Some("sha256:aaaa".to_owned()),
    };

    PostgresExposurePages::new(pool.clone())
        .continue_repository(&next)
        .await
        .unwrap();

    assert_eq!(
        queued(&pool, REPOSITORY_EXPOSURE_PAGE, "repository", &repository).await,
        [serde_json::json!({ "repository": repository, "after": "sha256:aaaa" })]
    );
}

#[tokio::test]
async fn asks_for_the_next_page_of_a_rebuild() {
    let pool = pool().await;
    let repository = format!("team/{}", uuid::Uuid::now_v7().simple());
    let next = ExposureRebuildRequested {
        after: Some(RebuiltUpTo {
            repository: repository.clone(),
            digest: "sha256:aaaa".to_owned(),
        }),
    };

    PostgresExposurePages::new(pool.clone())
        .continue_rebuild(&next)
        .await
        .unwrap();

    assert_eq!(
        queued(
            &pool,
            EXPOSURE_REBUILD_REQUESTED,
            "after.repository",
            &repository
        )
        .await,
        [serde_json::json!({ "after": { "repository": repository, "digest": "sha256:aaaa" } })]
    );
}
