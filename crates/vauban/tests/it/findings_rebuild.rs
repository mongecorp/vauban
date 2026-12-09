//! `vauban maintain` answers a requested rebuild of the findings.

use std::process::Command;

use sqlx::PgPool;
use uuid::Uuid;

const APP: &str = "postgres://vauban_app:app_pw@localhost:5432/vauban";
const MIGRATION: &str = "postgres://vauban_migration:migration_pw@localhost:5432/vauban";

fn setting(variable: &str, default: &str) -> String {
    std::env::var(variable).unwrap_or_else(|_| default.to_owned())
}

async fn connect(url: &str) -> PgPool {
    PgPool::connect(url)
        .await
        .expect("the migrated database `just up` starts")
}

#[tokio::test]
async fn maintain_rebuilds_the_findings_when_asked() {
    let (app_url, migration_url) = (
        setting("DATABASE_URL", APP),
        setting("VAUBAN_MIGRATION_DATABASE_URL", MIGRATION),
    );
    let (app, migration) = (connect(&app_url).await, connect(&migration_url).await);
    let artefact = format!("sha256:{:0>64}", Uuid::now_v7().simple().to_string());
    sqlx::query(
        "INSERT INTO finding (artefact_digest, component_purl, path, feed, advisory_id)
         VALUES ($1, 'pkg:npm/gone@1.0.0', '/app/package.json', 'nowhere', 'GHSA-GONE')",
    )
    .bind(&artefact)
    .execute(&app)
    .await
    .expect("a finding nothing recorded would give");
    let request: i64 =
        sqlx::query_scalar("INSERT INTO findings_rebuild DEFAULT VALUES RETURNING id")
            .fetch_one(&migration)
            .await
            .expect("a rebuild is requested");

    Command::new(env!("CARGO_BIN_EXE_vauban"))
        .arg("maintain")
        .env("DATABASE_URL", &app_url)
        .env("VAUBAN_MIGRATION_DATABASE_URL", &migration_url)
        .status()
        .expect("vauban maintain runs");

    let answered: bool =
        sqlx::query_scalar("SELECT rebuilt_at IS NOT NULL FROM findings_rebuild WHERE id = $1")
            .bind(request)
            .fetch_one(&migration)
            .await
            .expect("the request is readable");
    let left: i64 = sqlx::query_scalar("SELECT count(*) FROM finding WHERE artefact_digest = $1")
        .bind(&artefact)
        .fetch_one(&app)
        .await
        .expect("findings are readable");
    assert_eq!((answered, left), (true, 0));
}
