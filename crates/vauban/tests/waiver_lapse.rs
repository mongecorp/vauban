use std::process::Command;

use sqlx::PgPool;
use uuid::Uuid;

const LOCAL_DATABASE: &str = "postgres://vauban_app:app_pw@localhost:5432/vauban";
const AUDIT_WRITER: &str = "postgres://vauban_audit_writer:audit_pw@localhost:5432/vauban";

fn database_url() -> String {
    std::env::var("DATABASE_URL").unwrap_or_else(|_| LOCAL_DATABASE.to_owned())
}

async fn pool(url: String) -> PgPool {
    PgPool::connect(&url).await.expect("the migrated database")
}

/// A waiver granted in the past and expired an hour ago, as maintain finds one on its next run.
async fn an_expired_waiver(pool: &PgPool) -> Uuid {
    let id = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO waiver (id, advisory, scope, artefact, authority, justification, granted_by,
                             granted_at, expires_at)
         VALUES ($1, 'CVE-2026-1234', 'artefact', 'sha256:lapse', $2, 'Not reachable', $2,
                 now() - interval '8 days', now() - interval '1 hour')",
    )
    .bind(id)
    .bind(Uuid::now_v7())
    .execute(pool)
    .await
    .expect("a waiver is insertable");
    id
}

#[tokio::test]
async fn maintain_lapses_an_expired_waiver_and_audits_it_as_expired() {
    let app = pool(database_url()).await;
    let waiver = an_expired_waiver(&app).await;

    let status = Command::new(env!("CARGO_BIN_EXE_vauban"))
        .arg("maintain")
        .env("DATABASE_URL", database_url())
        .status()
        .expect("vauban maintain runs");

    let lapsed: bool = sqlx::query_scalar("SELECT lapsed_at IS NOT NULL FROM waiver WHERE id = $1")
        .bind(waiver)
        .fetch_one(&app)
        .await
        .expect("the waiver is readable");
    let audit_url =
        std::env::var("VAUBAN_AUDIT_DATABASE_URL").unwrap_or_else(|_| AUDIT_WRITER.to_owned());
    let audited: Vec<String> =
        sqlx::query_scalar("SELECT code FROM audit_record WHERE waiver = $1")
            .bind(waiver)
            .fetch_all(&pool(audit_url).await)
            .await
            .expect("the audit trail is readable");
    assert_eq!(
        (status.success(), lapsed, audited),
        (true, true, vec!["waiver_expired".to_owned()])
    );
}
