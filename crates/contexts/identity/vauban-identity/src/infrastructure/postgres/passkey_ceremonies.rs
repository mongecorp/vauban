use std::time::Duration;

use sqlx::PgPool;
use vauban_identity_contract::PrincipalId;

use super::store_error;
use crate::application::{
    HeldPasskeyCeremony, IdentityStoreError, PasskeyCeremonies, PasskeyCeremonyKind,
};
use crate::domain::SessionHash;

#[derive(Clone)]
pub struct PostgresPasskeyCeremonies {
    pool: PgPool,
}

impl PostgresPasskeyCeremonies {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

fn kind_text(kind: PasskeyCeremonyKind) -> &'static str {
    match kind {
        PasskeyCeremonyKind::Registration => "registration",
        PasskeyCeremonyKind::Authentication => "authentication",
    }
}

impl PasskeyCeremonies for PostgresPasskeyCeremonies {
    async fn begin(
        &self,
        session: &SessionHash,
        principal: PrincipalId,
        kind: PasskeyCeremonyKind,
        state: &serde_json::Value,
    ) -> Result<(), IdentityStoreError> {
        sqlx::query!(
            "INSERT INTO passkey_ceremony (session_hash, kind, principal_id, state)
             VALUES ($1, $2, $3, $4)
             ON CONFLICT (session_hash, kind)
             DO UPDATE SET principal_id = $3, state = $4, created_at = now()",
            &session.0[..],
            kind_text(kind),
            principal.as_uuid(),
            state
        )
        .execute(&self.pool)
        .await
        .map_err(store_error)?;
        Ok(())
    }

    async fn take(
        &self,
        session: &SessionHash,
        principal: PrincipalId,
        kind: PasskeyCeremonyKind,
    ) -> Result<Option<HeldPasskeyCeremony>, IdentityStoreError> {
        let taken = sqlx::query!(
            r#"DELETE FROM passkey_ceremony
               WHERE session_hash = $1 AND kind = $2 AND principal_id = $3
               RETURNING state,
                         (EXTRACT(EPOCH FROM now() - created_at) * 1000000)::bigint AS "age_micros!""#,
            &session.0[..],
            kind_text(kind),
            principal.as_uuid()
        )
        .fetch_optional(&self.pool)
        .await
        .map_err(store_error)?;
        Ok(taken.map(|row| HeldPasskeyCeremony {
            state: row.state,
            age: Duration::from_micros(row.age_micros.max(0).unsigned_abs()),
        }))
    }

    async fn close_older_than(&self, age: Duration) -> Result<u64, IdentityStoreError> {
        let closed = sqlx::query!(
            "DELETE FROM passkey_ceremony
             WHERE created_at < now() - make_interval(secs => $1::bigint / 1000000.0)",
            i64::try_from(age.as_micros()).unwrap_or(i64::MAX)
        )
        .execute(&self.pool)
        .await
        .map_err(store_error)?;
        Ok(closed.rows_affected())
    }
}
