use std::time::Duration;

use sqlx::PgPool;
use vauban_identity_contract::PrincipalId;

use super::store_error;
use crate::application::{
    HeldPendingSession, IdentityStoreError, PendingSessions, SignedInPrincipal,
};
use crate::domain::SessionHash;

#[derive(Clone)]
pub struct PostgresPendingSessions {
    pool: PgPool,
}

impl PostgresPendingSessions {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

impl PendingSessions for PostgresPendingSessions {
    async fn open(
        &self,
        session: &SessionHash,
        principal: PrincipalId,
    ) -> Result<(), IdentityStoreError> {
        sqlx::query!(
            "INSERT INTO pending_session (identifier_hash, principal_id)
             SELECT $1, id FROM principal WHERE id = $2 AND state = 'active' FOR SHARE",
            &session.0[..],
            principal.as_uuid()
        )
        .execute(&self.pool)
        .await
        .map_err(store_error)?;
        Ok(())
    }

    async fn find(
        &self,
        session: &SessionHash,
    ) -> Result<Option<HeldPendingSession>, IdentityStoreError> {
        let held = sqlx::query!(
            r#"SELECT principal.id, principal.name,
                      (EXTRACT(EPOCH FROM now() - pending_session.created_at) * 1000000)::bigint AS "age_micros!"
               FROM pending_session JOIN principal ON principal.id = pending_session.principal_id
               WHERE pending_session.identifier_hash = $1 AND principal.state = 'active'"#,
            &session.0[..]
        )
        .fetch_optional(&self.pool)
        .await
        .map_err(store_error)?;
        let Some(row) = held else {
            return Ok(None);
        };
        let name = row.name.parse().map_err(|_| {
            IdentityStoreError(format!("a stored principal name is invalid: {}", row.id))
        })?;
        Ok(Some(HeldPendingSession {
            principal: SignedInPrincipal {
                id: PrincipalId::from_uuid(row.id),
                name,
            },
            age: Duration::from_micros(row.age_micros.max(0).unsigned_abs()),
        }))
    }

    async fn close(&self, session: &SessionHash) -> Result<(), IdentityStoreError> {
        sqlx::query!(
            "DELETE FROM pending_session WHERE identifier_hash = $1",
            &session.0[..]
        )
        .execute(&self.pool)
        .await
        .map_err(store_error)?;
        Ok(())
    }

    async fn close_older_than(&self, age: Duration) -> Result<u64, IdentityStoreError> {
        let closed = sqlx::query!(
            "DELETE FROM pending_session
             WHERE created_at < now() - make_interval(secs => $1::bigint / 1000000.0)",
            i64::try_from(age.as_micros()).unwrap_or(i64::MAX)
        )
        .execute(&self.pool)
        .await
        .map_err(store_error)?;
        Ok(closed.rows_affected())
    }
}
