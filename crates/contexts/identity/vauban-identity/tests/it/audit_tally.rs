//! Counting the audit record by event, for the figures an install administrator is shown.

use sqlx::PgPool;
use time::OffsetDateTime;
use vauban_identity::infrastructure::audit::{PostgresAudit, PostgresAuditRecords};
use vauban_identity_contract::{
    Action, Audit, AuditCode, AuditEvent, AuditTally, Decision, PrincipalId, Resource,
};

const AUDIT_WRITER: &str = "postgres://vauban_audit_writer:audit_pw@localhost:5432/vauban";

async fn audit_writer() -> PgPool {
    let url =
        std::env::var("VAUBAN_AUDIT_DATABASE_URL").unwrap_or_else(|_| AUDIT_WRITER.to_owned());
    PgPool::connect(&url)
        .await
        .expect("the migrated database `just up` starts")
}

async fn record(audit: &PostgresAudit, code: AuditCode) {
    let decision = Decision::permitted(
        PrincipalId::from_uuid(uuid::Uuid::now_v7()),
        Action::Write,
        Resource::repository(uuid::Uuid::now_v7()),
    );
    let event = AuditEvent {
        code,
        artefact: None,
        principal: None,
        waiver: None,
        token: None,
        package: None,
        tag: None,
        version: None,
    };
    audit.record(&decision, event).await.unwrap();
}

#[tokio::test]
async fn counts_the_records_of_one_event_since_a_moment() {
    let pool = audit_writer().await;
    let audit = PostgresAudit::new(pool.clone());
    let since = OffsetDateTime::now_utc();
    record(&audit, AuditCode::ManifestExpired).await;
    record(&audit, AuditCode::ManifestDeleted).await;
    record(&audit, AuditCode::ManifestExpired).await;
    let count = PostgresAuditRecords::new(pool)
        .count(AuditCode::ManifestExpired, since)
        .await
        .unwrap();
    assert_eq!(count, 2);
}

#[tokio::test]
async fn leaves_out_what_was_recorded_before_the_moment() {
    let pool = audit_writer().await;
    record(&PostgresAudit::new(pool.clone()), AuditCode::WaiverExpired).await;
    let since = OffsetDateTime::now_utc();
    let count = PostgresAuditRecords::new(pool)
        .count(AuditCode::WaiverExpired, since)
        .await
        .unwrap();
    assert_eq!(count, 0);
}
