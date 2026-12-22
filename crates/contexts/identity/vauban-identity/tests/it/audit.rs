//! The audit record: append-only, references and codes only.

use sqlx::PgPool;
use vauban_identity::infrastructure::audit::{AuditPartitions, PostgresAudit};
use vauban_identity_contract::{
    Action, Audit, AuditCode, AuditEvent, Decision, DecisionReference, PrincipalId, Resource,
};
use vauban_storage::contract::Digest;

const AUDIT_WRITER: &str = "postgres://vauban_audit_writer:audit_pw@localhost:5432/vauban";
const APP: &str = "postgres://vauban_app:app_pw@localhost:5432/vauban";
const MIGRATION: &str = "postgres://vauban_migration:migration_pw@localhost:5432/vauban";
const INSUFFICIENT_PRIVILEGE: &str = "42501";

async fn connect(variable: &str, local: &str) -> PgPool {
    let url = std::env::var(variable).unwrap_or_else(|_| local.to_owned());
    PgPool::connect(&url)
        .await
        .expect("the migrated database `just up` starts")
}

async fn audit_writer() -> PgPool {
    connect("VAUBAN_AUDIT_DATABASE_URL", AUDIT_WRITER).await
}

fn principal() -> PrincipalId {
    PrincipalId::from_uuid(uuid::Uuid::now_v7())
}

fn repository() -> Resource {
    Resource::repository(uuid::Uuid::now_v7())
}

fn digest() -> Digest {
    format!("sha256:{}", "ab".repeat(32)).parse().unwrap()
}

fn deleted(artefact: Digest) -> AuditEvent {
    AuditEvent {
        code: AuditCode::ManifestDeleted,
        artefact: Some(artefact),
        principal: None,
        waiver: None,
        token: None,
        package: None,
        tag: None,
        version: None,
    }
}

#[derive(Debug, PartialEq, sqlx::FromRow)]
struct Recorded {
    module: String,
    actor: uuid::Uuid,
    authority: uuid::Uuid,
    delegation: Vec<uuid::Uuid>,
    action: String,
    code: String,
    artefact: Option<String>,
    outcome: String,
    decision_reference: Option<String>,
}

async fn recorded_for(pool: &PgPool, repository: Resource) -> Vec<Recorded> {
    sqlx::query_as(
        "SELECT module, actor, authority, delegation, action, code, artefact, outcome, decision_reference
         FROM audit_record WHERE repository = $1",
    )
    .bind(repository.repository_id())
    .fetch_all(pool)
    .await
    .expect("the audit writer reads the record")
}

#[tokio::test]
async fn records_who_did_what_to_which_repository_and_how_it_ended() {
    let pool = audit_writer().await;
    let (actor, repository) = (principal(), repository());
    let decision = Decision::permitted(actor, Action::Write, repository);
    PostgresAudit::new(pool.clone())
        .record(&decision, deleted(digest()))
        .await
        .unwrap();
    assert_eq!(
        recorded_for(&pool, repository).await,
        [Recorded {
            module: "vauban".to_owned(),
            actor: actor.as_uuid(),
            authority: actor.as_uuid(),
            delegation: Vec::new(),
            action: "write".to_owned(),
            code: "manifest_deleted".to_owned(),
            artefact: Some(digest().to_string()),
            outcome: "permitted".to_owned(),
            decision_reference: None,
        }]
    );
}

#[tokio::test]
async fn records_a_denied_action_alike() {
    let pool = audit_writer().await;
    let repository = repository();
    let decision = Decision::denied(principal(), Action::Write, repository);
    PostgresAudit::new(pool.clone())
        .record(&decision, deleted(digest()))
        .await
        .unwrap();
    let recorded = recorded_for(&pool, repository).await;
    assert_eq!(recorded[0].outcome, "denied");
}

#[tokio::test]
async fn carries_the_reference_of_a_decision_the_core_made() {
    let pool = audit_writer().await;
    let repository = repository();
    let decision = Decision::permitted(principal(), Action::Write, repository)
        .referenced(DecisionReference::new("core-decision-1".to_owned()));
    PostgresAudit::new(pool.clone())
        .record(&decision, deleted(digest()))
        .await
        .unwrap();
    let recorded = recorded_for(&pool, repository).await;
    assert_eq!(
        recorded[0].decision_reference.as_deref(),
        Some("core-decision-1")
    );
}

#[tokio::test]
async fn records_the_token_an_action_was_taken_through() {
    let pool = audit_writer().await;
    let repository = repository();
    let token = uuid::Uuid::now_v7();
    let decision = Decision::permitted(principal(), Action::Write, repository);
    PostgresAudit::new(pool.clone())
        .record(
            &decision,
            AuditEvent {
                token: Some(token),
                package: None,
                tag: None,
                version: None,
                ..deleted(digest())
            },
        )
        .await
        .unwrap();
    let recorded: Vec<Option<uuid::Uuid>> =
        sqlx::query_scalar("SELECT token FROM audit_record WHERE repository = $1")
            .bind(repository.repository_id())
            .fetch_all(&pool)
            .await
            .expect("the audit writer reads the record");
    assert_eq!(recorded, [Some(token)]);
}

async fn refused_as(pool: &PgPool, statement: &'static str) -> bool {
    match sqlx::query(statement).execute(pool).await {
        Err(sqlx::Error::Database(error)) => {
            error.code().as_deref() == Some(INSUFFICIENT_PRIVILEGE)
        }
        _ => false,
    }
}

#[tokio::test]
async fn no_application_role_can_update_or_delete_a_record() {
    let writer = audit_writer().await;
    let app = connect("DATABASE_URL", APP).await;
    for pool in [&writer, &app] {
        assert!(refused_as(pool, "UPDATE audit_record SET code = 'rewritten'").await);
        assert!(refused_as(pool, "DELETE FROM audit_record").await);
    }
}

async fn partitions(pool: &PgPool) -> Vec<String> {
    sqlx::query_scalar(
        "SELECT child.relname::text FROM pg_inherits
         JOIN pg_class child ON child.oid = pg_inherits.inhrelid
         JOIN pg_class parent ON parent.oid = pg_inherits.inhparent
         WHERE parent.relname = 'audit_record'",
    )
    .fetch_all(pool)
    .await
    .expect("the catalogue is readable")
}

fn month_name(months_from_now: i32) -> String {
    let today = time::OffsetDateTime::now_utc().date();
    let index = today.year() * 12 + i32::from(u8::from(today.month())) - 1 + months_from_now;
    format!("audit_record_{:04}_{:02}", index / 12, index % 12 + 1)
}

#[tokio::test]
async fn prepares_a_partition_for_this_month_and_each_month_ahead() {
    let migration = connect("VAUBAN_MIGRATION_DATABASE_URL", MIGRATION).await;
    AuditPartitions::new(migration.clone())
        .prepare(3)
        .await
        .unwrap();
    let prepared = partitions(&migration).await;
    for month in 0..=3 {
        assert!(
            prepared.contains(&month_name(month)),
            "{}",
            month_name(month)
        );
    }
}

#[tokio::test]
async fn drops_only_the_partitions_wholly_older_than_the_retention() {
    let migration = connect("VAUBAN_MIGRATION_DATABASE_URL", MIGRATION).await;
    sqlx::query(
        "CREATE TABLE IF NOT EXISTS audit_record_2001_01 PARTITION OF audit_record
         FOR VALUES FROM ('2001-01-01') TO ('2001-02-01')",
    )
    .execute(&migration)
    .await
    .unwrap();
    let partitions_ahead = AuditPartitions::new(migration.clone());
    partitions_ahead.prepare(0).await.unwrap();
    partitions_ahead.drop_older_than(12).await.unwrap();
    let kept = partitions(&migration).await;
    assert!(!kept.contains(&"audit_record_2001_01".to_owned()));
    assert!(kept.contains(&month_name(0)));
}

#[tokio::test]
async fn a_waiver_event_records_the_waiver_it_is_about() {
    let pool = audit_writer().await;
    let resource = repository();
    let waiver = uuid::Uuid::now_v7();
    let decision = Decision::permitted(principal(), Action::Waive, resource);
    PostgresAudit::new(pool.clone())
        .record(
            &decision,
            AuditEvent {
                code: AuditCode::WaiverGranted,
                artefact: None,
                principal: None,
                waiver: Some(waiver),
                token: None,
                package: None,
                tag: None,
                version: None,
            },
        )
        .await
        .unwrap();
    let recorded: (String, Option<uuid::Uuid>) =
        sqlx::query_as("SELECT code, waiver FROM audit_record WHERE repository = $1")
            .bind(resource.repository_id())
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(recorded, ("waiver_granted".to_owned(), Some(waiver)));
}
