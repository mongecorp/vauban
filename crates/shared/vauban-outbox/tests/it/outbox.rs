use sqlx::PgPool;

const LOCAL_DATABASE: &str = "postgres://vauban_app:app_pw@localhost:5432/vauban";

async fn pool() -> PgPool {
    let url = std::env::var("DATABASE_URL").unwrap_or_else(|_| LOCAL_DATABASE.to_owned());
    PgPool::connect(&url)
        .await
        .expect("the migrated database `just up` starts")
}

fn unique_topic() -> String {
    format!("test.{}", uuid::Uuid::now_v7().simple())
}

async fn enqueued(pool: &PgPool, topic: &str) -> Vec<serde_json::Value> {
    sqlx::query_scalar("SELECT payload FROM outbox WHERE topic = $1")
        .bind(topic)
        .fetch_all(pool)
        .await
        .expect("the outbox is readable")
}

#[tokio::test]
async fn an_event_enqueued_in_a_committed_transaction_is_kept() {
    let pool = pool().await;
    let topic = unique_topic();
    let mut transaction = pool.begin().await.unwrap();
    vauban_outbox::enqueue(
        &mut transaction,
        &topic,
        &serde_json::json!({ "digest": "sha256:1" }),
    )
    .await
    .unwrap();
    transaction.commit().await.unwrap();
    assert_eq!(
        enqueued(&pool, &topic).await,
        vec![serde_json::json!({ "digest": "sha256:1" })]
    );
}

#[tokio::test]
async fn an_event_enqueued_in_a_rolled_back_transaction_is_never_kept() {
    let pool = pool().await;
    let topic = unique_topic();
    let mut transaction = pool.begin().await.unwrap();
    vauban_outbox::enqueue(&mut transaction, &topic, &serde_json::json!({}))
        .await
        .unwrap();
    transaction.rollback().await.unwrap();
    assert!(enqueued(&pool, &topic).await.is_empty());
}
