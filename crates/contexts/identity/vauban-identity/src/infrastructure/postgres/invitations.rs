use std::time::{Duration, SystemTime};

use sqlx::PgPool;
use vauban_identity_contract::PrincipalId;

use super::awaited_grants::arrived;
use super::store_error;
use crate::application::{
    Arrival, IdentityStoreError, Invitations, OpenInvitation, PendingInvitation,
};
use crate::domain::{InvitationHash, PasswordHash, PrincipalName};

#[derive(Clone)]
pub struct PostgresInvitations {
    pool: PgPool,
}

impl PostgresInvitations {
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

impl Invitations for PostgresInvitations {
    async fn issue(
        &self,
        name: &PrincipalName,
        invited_by: PrincipalId,
        secret: &InvitationHash,
        lifetime: Duration,
    ) -> Result<Option<PrincipalId>, IdentityStoreError> {
        let issued = sqlx::query_scalar!(
            "WITH created AS (
                 INSERT INTO principal (id, name, state) VALUES ($1, $2, 'pre_activated')
                 ON CONFLICT (name) DO NOTHING
                 RETURNING id
             )
             INSERT INTO invitation (principal_id, secret_hash, invited_by, expires_at)
             SELECT id, $3, $4, now() + make_interval(secs => $5::bigint) FROM created
             RETURNING principal_id",
            uuid::Uuid::now_v7(),
            name.to_string(),
            &secret.0[..],
            invited_by.as_uuid(),
            i64::try_from(lifetime.as_secs()).unwrap_or(i64::MAX)
        )
        .fetch_optional(&self.pool)
        .await
        .map_err(store_error)?;
        Ok(issued.map(PrincipalId::from_uuid))
    }

    async fn pending(&self) -> Result<Vec<PendingInvitation>, IdentityStoreError> {
        let rows = sqlx::query!(
            r#"SELECT principal.name, EXTRACT(EPOCH FROM invitation.expires_at)::float8 AS "expires!"
               FROM invitation JOIN principal ON principal.id = invitation.principal_id
               WHERE invitation.expires_at > now()
               ORDER BY principal.name"#
        )
        .fetch_all(&self.pool)
        .await
        .map_err(store_error)?;
        rows.iter()
            .map(|row| {
                Ok(PendingInvitation {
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
            "DELETE FROM principal
             WHERE name = $1 AND state = 'pre_activated'
               AND id IN (SELECT principal_id FROM invitation)
             RETURNING id",
            name.to_string()
        )
        .fetch_optional(&self.pool)
        .await
        .map_err(store_error)?;
        Ok(withdrawn.map(PrincipalId::from_uuid))
    }

    async fn open(
        &self,
        secret: &InvitationHash,
    ) -> Result<Option<OpenInvitation>, IdentityStoreError> {
        let row = sqlx::query!(
            "SELECT principal.id, principal.name, invitation.invited_by
             FROM invitation JOIN principal ON principal.id = invitation.principal_id
             WHERE invitation.secret_hash = $1 AND invitation.expires_at > now()",
            &secret.0[..]
        )
        .fetch_optional(&self.pool)
        .await
        .map_err(store_error)?;
        row.map(|row| {
            Ok(OpenInvitation {
                principal: PrincipalId::from_uuid(row.id),
                name: name(&row.name)?,
                invited_by: PrincipalId::from_uuid(row.invited_by),
            })
        })
        .transpose()
    }

    async fn accept(
        &self,
        secret: &InvitationHash,
        password: &PasswordHash,
    ) -> Result<Option<Arrival>, IdentityStoreError> {
        let mut transaction = self.pool.begin().await.map_err(store_error)?;
        let accepted = sqlx::query_scalar!(
            "WITH consumed AS (
                 DELETE FROM invitation WHERE secret_hash = $1 AND expires_at > now()
                 RETURNING principal_id
             ),
             activated AS (
                 UPDATE principal SET state = 'active'
                 WHERE id IN (SELECT principal_id FROM consumed)
                 RETURNING id
             )
             INSERT INTO password_credential (principal_id, hash)
             SELECT id, $2 FROM activated
             RETURNING principal_id",
            &secret.0[..],
            password.as_str()
        )
        .fetch_optional(&mut *transaction)
        .await
        .map_err(store_error)?;
        match accepted {
            Some(principal) => Ok(Some(arrived(transaction, principal).await?)),
            None => Ok(None),
        }
    }

    async fn forget_expired(&self) -> Result<u64, IdentityStoreError> {
        let forgotten = sqlx::query!(
            "DELETE FROM principal
             WHERE id IN (SELECT principal_id FROM invitation WHERE expires_at <= now())"
        )
        .execute(&self.pool)
        .await
        .map_err(store_error)?;
        Ok(forgotten.rows_affected())
    }
}
