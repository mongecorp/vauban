//! The local audit record in PostgreSQL, written as the role that can only insert and read.

use sqlx::PgPool;
use vauban_identity_contract::{Audit, AuditError, AuditEvent, Decision};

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
               (id, module, actor, authority, action, repository, code, artefact, outcome, decision_reference, principal, waiver, token)
             VALUES ($1, $2, $3, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)",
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
