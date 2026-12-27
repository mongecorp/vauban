use std::process::Command;

use sqlx::PgPool;
use uuid::Uuid;

use crate::shown_on_failure::shown_on_failure;

const LOCAL_DATABASE: &str = "postgres://vauban_app:app_pw@localhost:5432/vauban";
const AUDIT_WRITER: &str = "postgres://vauban_audit_writer:audit_pw@localhost:5432/vauban";

fn database_url() -> String {
    std::env::var("DATABASE_URL").unwrap_or_else(|_| LOCAL_DATABASE.to_owned())
}

async fn pool(url: String) -> PgPool {
    PgPool::connect(&url).await.expect("the migrated database")
}

/// A waiver granted eight days ago that expires `expiry` from now (negative: already expired).
async fn a_waiver_expiring(pool: &PgPool, expiry: &str) -> Uuid {
    let id = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO waiver (id, advisory, scope, artefact, authority, justification, granted_by,
                             granted_at, expires_at)
         VALUES ($1, 'CVE-2026-1234', 'artefact', 'sha256:lapse', $2, 'Not reachable', $2,
                 now() - interval '8 days', now() + $3::interval)",
    )
    .bind(id)
    .bind(Uuid::now_v7())
    .bind(expiry)
    .execute(pool)
    .await
    .expect("a waiver is insertable");
    id
}

#[tokio::test]
async fn maintain_lapses_an_expired_waiver_and_audits_it_as_expired() {
    let app = pool(database_url()).await;
    let waiver = a_waiver_expiring(&app, "-1 hour").await;

    let status = Command::new(env!("CARGO_BIN_EXE_vauban"))
        .arg("maintain")
        .env("DATABASE_URL", database_url())
        .stdout(shown_on_failure())
        .stderr(shown_on_failure())
        .status()
        .expect("vauban maintain runs");

    let lapsed: bool = sqlx::query_scalar("SELECT lapsed_at IS NOT NULL FROM waiver WHERE id = $1")
        .bind(waiver)
        .fetch_one(&app)
        .await
        .expect("the waiver is readable");
    let audit_url =
        std::env::var("VAUBAN_AUDIT_DATABASE_URL").unwrap_or_else(|_| AUDIT_WRITER.to_owned());
    let audited: Vec<(String, String)> =
        sqlx::query_as("SELECT code, outcome FROM audit_record WHERE waiver = $1")
            .bind(waiver)
            .fetch_all(&pool(audit_url).await)
            .await
            .expect("the audit trail is readable");
    assert_eq!(
        (status.success(), lapsed, audited),
        (
            true,
            true,
            vec![("waiver_expired".to_owned(), "permitted".to_owned())]
        )
    );
}

#[tokio::test]
async fn maintain_names_a_waiver_that_expires_within_seven_days() {
    let app = pool(database_url()).await;
    let waiver = a_waiver_expiring(&app, "3 days").await;

    let output = Command::new(env!("CARGO_BIN_EXE_vauban"))
        .arg("maintain")
        .env("DATABASE_URL", database_url())
        .output()
        .expect("vauban maintain runs");

    assert!(
        String::from_utf8_lossy(&output.stdout)
            .contains(&format!("waiver {waiver} on CVE-2026-1234 expires"))
    );
}

#[tokio::test]
async fn maintain_publishes_that_the_waiver_set_changed_when_a_waiver_lapses() {
    let app = pool(database_url()).await;
    let before: i64 = sqlx::query_scalar("SELECT coalesce(max(version), 0) FROM waiver_set")
        .fetch_one(&app)
        .await
        .expect("the waiver set is readable");
    a_waiver_expiring(&app, "-1 hour").await;

    let status = Command::new(env!("CARGO_BIN_EXE_vauban"))
        .arg("maintain")
        .env("DATABASE_URL", database_url())
        .stdout(shown_on_failure())
        .stderr(shown_on_failure())
        .status()
        .expect("vauban maintain runs");

    let unpublished: Vec<i64> = sqlx::query_scalar(
        "SELECT version FROM waiver_set s WHERE version > $1
           AND NOT EXISTS (SELECT 1 FROM outbox WHERE topic = 'verdict_inputs.changed'
                             AND payload->>'input' = 'waiver_set'
                             AND (payload->>'version')::bigint = s.version)",
    )
    .bind(before)
    .fetch_all(&app)
    .await
    .expect("the outbox is readable");
    let lapsed: i64 = sqlx::query_scalar("SELECT count(*) FROM waiver_set WHERE version > $1")
        .bind(before)
        .fetch_one(&app)
        .await
        .expect("the waiver set is readable");
    assert_eq!(
        (status.success(), lapsed > 0, unpublished),
        (true, true, vec![])
    );
}
