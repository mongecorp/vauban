//! `maintain` rewrites the keys a trust kept before a declaration kept the public key alone.

use sqlx::PgPool;
use uuid::Uuid;

use crate::own_database::OwnDatabase;

const KEY: &str = "-----BEGIN PUBLIC KEY-----\nMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEJ0zV17pJY5lcrJjyWiPoGSBezCXX\n9NKV7UKHQjmSIIZk5UiVQtfrNu7xwUzjchFJsdPIttTevj4Rl8mmtquRLg==\n-----END PUBLIC KEY-----\n";

async fn kept_before(pool: &PgPool, keys: &[&str]) -> Uuid {
    let repository = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO trust_policy (repository, version, signers, keys) VALUES ($1, 1, '[]', $2)",
    )
    .bind(repository)
    .bind(keys)
    .execute(pool)
    .await
    .expect("a trust is kept");
    repository
}

async fn keys_of(pool: &PgPool, repository: Uuid) -> Vec<String> {
    sqlx::query_scalar("SELECT keys FROM trust_policy WHERE repository = $1 AND version = 1")
        .bind(repository)
        .fetch_one(pool)
        .await
        .expect("the trust is readable")
}

#[tokio::test]
async fn maintain_keeps_the_public_key_alone_of_each_key_a_trust_kept_before() {
    let database = OwnDatabase::migrated().await;
    let pool = database.pool().await;
    let surrounded = format!("the release key\n{KEY}");
    let repository = kept_before(&pool, &[&surrounded, "kept before it was checked"]).await;

    let maintained = database
        .vauban("maintain")
        .output()
        .expect("vauban maintain runs");

    assert!(maintained.status.success(), "{maintained:?}");
    assert_eq!(
        keys_of(&pool, repository).await,
        vec![KEY.to_owned(), String::new()]
    );
}
