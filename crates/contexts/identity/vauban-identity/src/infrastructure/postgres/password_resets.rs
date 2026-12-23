use std::time::{Duration, SystemTime};

use sqlx::{PgExecutor, PgPool};
use vauban_identity_contract::PrincipalId;

use super::store_error;
use crate::application::{IdentityStoreError, OpenReset, PasswordResets, PendingReset};
use crate::domain::{PasswordHash, PrincipalName, ResetHash};

#[derive(Clone)]
pub struct PostgresPasswordResets {
    pool: PgPool,
}

impl PostgresPasswordResets {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

fn at(seconds: f64) -> SystemTime {
    SystemTime::UNIX_EPOCH + Duration::from_secs_f64(seconds.max(0.0))
}

fn name(stored: &str) -> Result<PrincipalName, IdentityStoreError> {
    stored
        .parse()
        .map_err(|_| IdentityStoreError(format!("a stored name is invalid: {stored}")))
}

/// Keeps a reset link for the active person of that name who signs in with a password here; none
/// for anyone else.
pub(super) async fn keep_link(
    executor: impl PgExecutor<'_>,
    name: &PrincipalName,
    issued_by: PrincipalId,
    secret: &ResetHash,
    lifetime: Duration,
) -> Result<Option<(PrincipalId, SystemTime)>, IdentityStoreError> {
    let issued = sqlx::query!(
        r#"INSERT INTO password_reset (principal_id, secret_hash, issued_by, expires_at)
         SELECT principal.id, $2, $3, now() + make_interval(secs => $4::bigint)
         FROM principal
         JOIN password_credential ON password_credential.principal_id = principal.id
         WHERE principal.name = $1 AND principal.state = 'active'
           AND principal.kind = 'person'
           AND NOT EXISTS (SELECT 1 FROM provider_identity
                           WHERE provider_identity.principal_id = principal.id)
         FOR SHARE OF principal
         ON CONFLICT (principal_id) DO UPDATE
         SET secret_hash = EXCLUDED.secret_hash, issued_by = EXCLUDED.issued_by,
             expires_at = EXCLUDED.expires_at
         RETURNING principal_id,
                   EXTRACT(EPOCH FROM expires_at)::float8 AS "expires!""#,
        name.to_string(),
        &secret.0[..],
        issued_by.as_uuid(),
        i64::try_from(lifetime.as_secs()).unwrap_or(i64::MAX)
    )
    .fetch_optional(executor)
    .await
    .map_err(store_error)?;
    Ok(issued.map(|row| (PrincipalId::from_uuid(row.principal_id), at(row.expires))))
}

impl PasswordResets for PostgresPasswordResets {
    async fn issue(
        &self,
        name: &PrincipalName,
        issued_by: PrincipalId,
        secret: &ResetHash,
        lifetime: Duration,
    ) -> Result<Option<(PrincipalId, SystemTime)>, IdentityStoreError> {
        keep_link(&self.pool, name, issued_by, secret, lifetime).await
    }

    async fn pending(&self) -> Result<Vec<PendingReset>, IdentityStoreError> {
        let rows = sqlx::query!(
            r#"SELECT principal.name,
                      EXTRACT(EPOCH FROM password_reset.expires_at)::float8 AS "expires!"
               FROM password_reset JOIN principal ON principal.id = password_reset.principal_id
               WHERE password_reset.expires_at > now()
               ORDER BY principal.name"#
        )
        .fetch_all(&self.pool)
        .await
        .map_err(store_error)?;
        rows.iter()
            .map(|row| {
                Ok(PendingReset {
                    name: name(&row.name)?,
                    expires_at: at(row.expires),
                })
            })
            .collect()
    }

    async fn withdraw(
        &self,
        name: &PrincipalName,
    ) -> Result<Option<PrincipalId>, IdentityStoreError> {
        let withdrawn = sqlx::query_scalar!(
            "DELETE FROM password_reset USING principal
             WHERE principal.id = password_reset.principal_id AND principal.name = $1
             RETURNING password_reset.principal_id",
            name.to_string()
        )
        .fetch_optional(&self.pool)
        .await
        .map_err(store_error)?;
        Ok(withdrawn.map(PrincipalId::from_uuid))
    }

    async fn open(&self, secret: &ResetHash) -> Result<Option<OpenReset>, IdentityStoreError> {
        let row = sqlx::query!(
            r#"SELECT principal.id, principal.name, password_reset.issued_by,
                      EXTRACT(EPOCH FROM password_reset.expires_at)::float8 AS "expires!"
               FROM password_reset JOIN principal ON principal.id = password_reset.principal_id
               WHERE password_reset.secret_hash = $1 AND password_reset.expires_at > now()"#,
            &secret.0[..]
        )
        .fetch_optional(&self.pool)
        .await
        .map_err(store_error)?;
        row.map(|row| {
            Ok(OpenReset {
                principal: PrincipalId::from_uuid(row.id),
                name: name(&row.name)?,
                issued_by: PrincipalId::from_uuid(row.issued_by),
                expires_at: at(row.expires),
            })
        })
        .transpose()
    }

    async fn reset(
        &self,
        secret: &ResetHash,
        password: &PasswordHash,
    ) -> Result<bool, IdentityStoreError> {
        let reset = sqlx::query_scalar!(
            r#"WITH consumed AS (
                   DELETE FROM password_reset WHERE secret_hash = $1 AND expires_at > now()
                   RETURNING principal_id
               ),
               set AS (
                   UPDATE password_credential SET hash = $2
                   WHERE principal_id IN (SELECT principal_id FROM consumed)
                   RETURNING principal_id
               ),
               signed_out AS (
                   DELETE FROM session WHERE principal_id IN (SELECT principal_id FROM set)
               ),
               pending_signed_out AS (
                   DELETE FROM pending_session
                   WHERE principal_id IN (SELECT principal_id FROM set)
               )
               SELECT count(*) AS "set!" FROM set"#,
            &secret.0[..],
            password.as_str()
        )
        .fetch_one(&self.pool)
        .await
        .map_err(store_error)?;
        Ok(reset == 1)
    }

    async fn forget_expired(&self) -> Result<u64, IdentityStoreError> {
        let forgotten = sqlx::query!("DELETE FROM password_reset WHERE expires_at <= now()")
            .execute(&self.pool)
            .await
            .map_err(store_error)?;
        Ok(forgotten.rows_affected())
    }
}
