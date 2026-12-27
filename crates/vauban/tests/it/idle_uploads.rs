//! `vauban maintain` cancels the uploads left idle past a day.

use std::process::Command;

use sqlx::PgPool;
use uuid::Uuid;

use crate::shown_on_failure::shown_on_failure;

const LOCAL_DATABASE: &str = "postgres://vauban_app:app_pw@localhost:5432/vauban";

fn database_url() -> String {
    std::env::var("DATABASE_URL").unwrap_or_else(|_| LOCAL_DATABASE.to_owned())
}

async fn an_upload_last_touched(pool: &PgPool, age: &str) -> Uuid {
    let (repository_id, upload_id) = (Uuid::now_v7(), Uuid::now_v7());
    sqlx::query(
        "INSERT INTO repository (id, name, kind, ecosystem, is_immutable)
         VALUES ($1, $2, 'local', 'oci', false)",
    )
    .bind(repository_id)
    .bind(format!("uploads/{}", repository_id.simple()))
    .execute(pool)
    .await
    .expect("the repository is kept");
    sqlx::query(
        "INSERT INTO upload_session (upload_id, repository_id, principal_id, touched_at)
         VALUES ($1, $2, $3, now() - $4::interval)",
    )
    .bind(upload_id)
    .bind(repository_id)
    .bind(Uuid::now_v7())
    .bind(age)
    .execute(pool)
    .await
    .expect("the upload session is recorded");
    upload_id
}

async fn is_recorded(pool: &PgPool, upload: Uuid) -> bool {
    sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM upload_session WHERE upload_id = $1)")
        .bind(upload)
        .fetch_one(pool)
        .await
        .expect("the upload sessions are readable")
}

#[tokio::test]
async fn maintain_cancels_an_upload_left_idle_past_a_day() {
    let pool = PgPool::connect(&database_url())
        .await
        .expect("the migrated database");
    let idle = an_upload_last_touched(&pool, "25 hours").await;
    let active = an_upload_last_touched(&pool, "1 hour").await;

    let status = Command::new(env!("CARGO_BIN_EXE_vauban"))
        .arg("maintain")
        .env("DATABASE_URL", database_url())
        .stdout(shown_on_failure())
        .stderr(shown_on_failure())
        .status()
        .expect("vauban maintain runs");

    assert_eq!(
        (
            status.success(),
            is_recorded(&pool, idle).await,
            is_recorded(&pool, active).await
        ),
        (true, false, true)
    );
}
