//! A repository written by a newer release is still read by this one: during a rollout, the pods
//! of the release before read rows the new one's migration and declaration wrote.

use sqlx::PgPool;
use sqlx::postgres::PgPoolOptions;
use uuid::Uuid;
use vauban_registry::application::port::Repositories;
use vauban_registry::infrastructure::postgres::PostgresRepositories;

const MIGRATION: &str = "postgres://vauban_migration:migration_pw@localhost:5432/vauban";

/// One connection, inside a transaction rolled back when the test ends, so the column it adds
/// never outlives it.
async fn a_rolled_back_connection() -> PgPool {
    let url =
        std::env::var("VAUBAN_MIGRATION_DATABASE_URL").unwrap_or_else(|_| MIGRATION.to_owned());
    let pool = PgPoolOptions::new()
        .max_connections(1)
        .connect(&url)
        .await
        .expect("the migrated database `just up` starts");
    sqlx::query("BEGIN")
        .execute(&pool)
        .await
        .expect("a transaction opens");
    pool
}

#[tokio::test]
async fn reads_a_repository_whose_row_carries_a_rule_this_release_does_not_know() {
    let pool = a_rolled_back_connection().await;
    let name = format!("newer/{}", Uuid::now_v7().simple());
    for statement in [
        "ALTER TABLE repository ADD COLUMN a_later_rule text NOT NULL DEFAULT 'unheard-of'",
        "INSERT INTO repository (id, name, kind, ecosystem, is_immutable, a_later_rule)
         VALUES (gen_random_uuid(), $1, 'local', 'oci', true, 'stricter')",
    ] {
        sqlx::query(statement)
            .bind(&name)
            .execute(&pool)
            .await
            .expect("the newer release's schema and row are written");
    }

    let read = PostgresRepositories::new(pool.clone())
        .find(&name.parse().expect("a repository name"))
        .await;

    sqlx::query("ROLLBACK")
        .execute(&pool)
        .await
        .expect("the transaction rolls back");
    let read = read
        .expect("the repository is readable")
        .expect("the repository is kept");
    assert!(read.rules().is_immutable);
}
