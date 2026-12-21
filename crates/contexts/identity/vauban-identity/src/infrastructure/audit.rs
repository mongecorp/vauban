//! The local audit record in PostgreSQL, written and read as the role that can only insert and read.

use sqlx::PgPool;
use vauban_identity_contract::{Audit, AuditCode, AuditError, AuditEvent, AuditTally, Decision};

use crate::application::{AuditRecords, IdentityStoreError, KeptRecord, RecordFilter, RecordPlace};

/// What every record names as its writer, as the core's record does.
const MODULE: &str = "vauban";

#[derive(Clone)]
pub struct PostgresAudit {
    pool: PgPool,
}

impl PostgresAudit {
    /// Over a pool connected as `vauban_audit_writer`.
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

impl Audit for PostgresAudit {
    async fn record(&self, decision: &Decision, event: AuditEvent) -> Result<(), AuditError> {
        let actor = decision.actor().as_uuid();
        sqlx::query!(
            "INSERT INTO audit_record
               (id, module, actor, authority, action, repository, code, artefact, outcome, decision_reference, principal, waiver, token, package, tag, version)
             VALUES ($1, $2, $3, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15)",
            uuid::Uuid::now_v7(),
            MODULE,
            actor,
            decision.action().code(),
            decision.resource().repository_id(),
            event.code.code(),
            event.artefact.map(|digest| digest.to_string()),
            decision.outcome().code(),
            decision.reference().map(|reference| reference.as_str().to_owned()),
            event.principal.map(|principal| principal.as_uuid()),
            event.waiver,
            event.token,
            event.package,
            event.tag,
            event.version,
        )
        .execute(&self.pool)
        .await
        .map_err(|error| AuditError::Unavailable(Box::new(error)))?;
        Ok(())
    }
}

/// The audit record's monthly partitions, kept by `vauban maintain` as the migration role;
/// its calls are checked at run time, since the compile-time checker connects as the app role.
pub struct AuditPartitions {
    pool: PgPool,
}

impl AuditPartitions {
    /// Over a pool connected as `vauban_migration`, the one role holding DDL.
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    /// Makes sure this month's partition and the next `months_ahead` exist.
    pub async fn prepare(&self, months_ahead: i32) -> Result<(), sqlx::Error> {
        sqlx::query("SELECT audit_prepare_partitions($1)")
            .bind(months_ahead)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    /// Drops every partition that ended more than `months` before this month began; answers how many.
    pub async fn drop_older_than(&self, months: i32) -> Result<i32, sqlx::Error> {
        sqlx::query_scalar("SELECT audit_drop_partitions_older_than($1)")
            .bind(months)
            .fetch_one(&self.pool)
            .await
    }
}

/// The audit record read back, as the audit writer that may read what it wrote; its
/// query is checked at run time, since the compile-time checker connects as the app role.
#[derive(Clone)]
pub struct PostgresAuditRecords {
    pool: PgPool,
}

impl PostgresAuditRecords {
    /// Over a pool connected as `vauban_audit_writer`.
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

#[derive(sqlx::FromRow)]
struct RecordRow {
    id: uuid::Uuid,
    recorded_at: time::OffsetDateTime,
    actor: uuid::Uuid,
    authority: uuid::Uuid,
    delegation: Vec<uuid::Uuid>,
    token: Option<uuid::Uuid>,
    action: String,
    code: String,
    outcome: String,
    repository: Option<uuid::Uuid>,
    artefact: Option<String>,
    principal: Option<uuid::Uuid>,
    waiver: Option<uuid::Uuid>,
    decision_reference: Option<String>,
    package: Option<String>,
    tag: Option<String>,
    version: Option<String>,
}

impl From<RecordRow> for KeptRecord {
    fn from(row: RecordRow) -> Self {
        Self {
            id: row.id,
            recorded_at: row.recorded_at,
            actor: row.actor,
            authority: row.authority,
            delegation: row.delegation,
            token: row.token,
            action: row.action,
            code: row.code,
            outcome: row.outcome,
            repository: row.repository,
            artefact: row.artefact,
            principal: row.principal,
            waiver: row.waiver,
            decision_reference: row.decision_reference,
            package: row.package,
            tag: row.tag,
            version: row.version,
        }
    }
}

const PAGE: &str =
    "SELECT id, recorded_at, actor, authority, delegation, token, action, code, outcome,
        repository, artefact, principal, waiver, decision_reference, package, tag, version
    FROM audit_record
    WHERE ($1::uuid IS NULL OR actor = $1)
      AND ($2::text IS NULL OR action = $2)
      AND ($3::text IS NULL OR outcome = $3)
      AND ($4::boolean IS FALSE
           OR repository = $5 OR artefact = $6 OR principal = $7 OR waiver = $8)
      AND ($9::timestamptz IS NULL OR recorded_at >= $9)
      AND ($10::timestamptz IS NULL OR recorded_at < $10)
      AND ($11::timestamptz IS NULL OR (recorded_at, id) < ($11, $12::uuid))
    ORDER BY recorded_at DESC, id DESC
    LIMIT $13";

impl AuditRecords for PostgresAuditRecords {
    async fn page(
        &self,
        filter: &RecordFilter,
        after: Option<RecordPlace>,
        limit: i64,
    ) -> Result<Vec<KeptRecord>, IdentityStoreError> {
        let target = filter.target.clone().unwrap_or_default();
        let rows: Vec<RecordRow> = sqlx::query_as(PAGE)
            .bind(filter.actor)
            .bind(&filter.action)
            .bind(&filter.outcome)
            .bind(filter.target.is_some())
            .bind(target.repository)
            .bind(target.artefact)
            .bind(target.principal)
            .bind(target.waiver)
            .bind(filter.from)
            .bind(filter.to)
            .bind(after.map(|place| place.recorded_at))
            .bind(after.map(|place| place.id))
            .bind(limit)
            .fetch_all(&self.pool)
            .await
            .map_err(|error| IdentityStoreError(error.to_string()))?;
        Ok(rows.into_iter().map(KeptRecord::from).collect())
    }
}

const COUNT: &str = "SELECT count(*) FROM audit_record WHERE code = $1 AND recorded_at >= $2";

impl AuditTally for PostgresAuditRecords {
    async fn count(&self, code: AuditCode, since: time::OffsetDateTime) -> Result<u64, AuditError> {
        let count: i64 = sqlx::query_scalar(COUNT)
            .bind(code.code())
            .bind(since)
            .fetch_one(&self.pool)
            .await
            .map_err(|error| AuditError::Unavailable(Box::new(error)))?;
        Ok(u64::try_from(count).expect("a count is never negative"))
    }
}
