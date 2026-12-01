//! What the registry refuses or removes reaches the audit record, as the identity context keeps it.

use sqlx::PgPool;
use vauban_ecosystem::contract::Ecosystem;
use vauban_identity::infrastructure::audit::PostgresAudit;
use vauban_identity::infrastructure::open_authorisation::OpenAuthorisation;
use vauban_registry::application::port::AuditTrail;
use vauban_registry::domain::Repository;
use vauban_registry::infrastructure::audit_trail::AuditedTrail;
use vauban_storage::contract::Digest;

const AUDIT_WRITER: &str = "postgres://vauban_audit_writer:audit_pw@localhost:5432/vauban";

async fn audit_writer() -> PgPool {
    let url =
        std::env::var("VAUBAN_AUDIT_DATABASE_URL").unwrap_or_else(|_| AUDIT_WRITER.to_owned());
    PgPool::connect(&url)
        .await
        .expect("the migrated database `just up` starts")
}

fn released() -> Repository {
    let name = format!("released/{}", uuid::Uuid::now_v7().simple());
    Repository::local(name.parse().unwrap(), Ecosystem::Oci)
}

fn digest() -> Digest {
    format!("sha256:{}", "cd".repeat(32)).parse().unwrap()
}

/// The (actor, action, code, artefact, outcome) recorded against a repository.
async fn recorded_for(
    pool: &PgPool,
    repository: &Repository,
) -> Vec<(uuid::Uuid, String, String, Option<String>, String)> {
    sqlx::query_as(
        "SELECT actor, action, code, artefact, outcome FROM audit_record WHERE repository = $1",
    )
    .bind(repository.id().as_uuid())
    .fetch_all(pool)
    .await
    .expect("the audit writer reads the record")
}

#[tokio::test]
async fn a_refused_tag_move_is_audited_with_its_digest() {
    let pool = audit_writer().await;
    let trail = AuditedTrail::new(OpenAuthorisation, PostgresAudit::new(pool.clone()));
    let repository = released();
    trail.tag_move_refused(&repository, &digest()).await;
    assert_eq!(
        recorded_for(&pool, &repository).await,
        [(
            uuid::Uuid::nil(),
            "write".to_owned(),
            "tag_move_refused".to_owned(),
            Some(digest().to_string()),
            "permitted".to_owned(),
        )]
    );
}

#[tokio::test]
async fn a_deleted_manifest_is_audited_with_its_digest() {
    let pool = audit_writer().await;
    let trail = AuditedTrail::new(OpenAuthorisation, PostgresAudit::new(pool.clone()));
    let repository = released();
    trail.manifest_deleted(&repository, &digest()).await;
    let recorded = recorded_for(&pool, &repository).await;
    assert_eq!(recorded[0].2, "manifest_deleted");
    assert_eq!(recorded[0].3, Some(digest().to_string()));
}

#[tokio::test]
async fn an_expired_manifest_is_audited_as_vauban_itself() {
    let pool = audit_writer().await;
    let trail = AuditedTrail::new(OpenAuthorisation, PostgresAudit::new(pool.clone()));
    let repository = released();
    trail.manifest_expired(&repository, &digest()).await;
    let recorded = recorded_for(&pool, &repository).await;
    assert_eq!(recorded[0].0, uuid::Uuid::max());
    assert_eq!(recorded[0].2, "manifest_expired");
    assert_eq!(recorded[0].3, Some(digest().to_string()));
}
