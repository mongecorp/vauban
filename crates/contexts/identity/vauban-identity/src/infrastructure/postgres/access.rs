use sqlx::{PgConnection, PgPool};
use vauban_identity_contract::PrincipalId;

use super::password_resets::keep_link;
use super::store_error;
use crate::application::{
    AccessError, HeldAccess, IdentityStoreError, PersonAccess, RestoredAccess,
};
use crate::domain::{PasswordHash, PrincipalName, RESET_LINK_LIFETIME, ResetHash, SessionLifetime};

#[derive(Clone)]
pub struct PostgresPersonAccess {
    pool: PgPool,
}

impl PostgresPersonAccess {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

/// A person as their access is about to change, held until the transaction ends.
struct HeldPerson {
    id: uuid::Uuid,
    has_ended: bool,
}

/// Holds the person of that name and whoever acts on them, always in the same order, so that of
/// two administrators ending each other the second finds its own access ended.
async fn held(
    transaction: &mut PgConnection,
    name: &PrincipalName,
    by: PrincipalId,
) -> Result<HeldPerson, AccessError> {
    let name = name.to_string();
    let held = sqlx::query!(
        r#"SELECT id, name, state, kind = 'person' AS "is_person!" FROM principal
           WHERE id = $1 OR name = $2
           ORDER BY id
           FOR NO KEY UPDATE"#,
        by.as_uuid(),
        name
    )
    .fetch_all(transaction)
    .await
    .map_err(store_error)?;
    if !held
        .iter()
        .any(|row| row.id == by.as_uuid() && row.state == "active")
    {
        return Err(AccessError::NotAdministrator);
    }
    held.into_iter()
        .find(|row| row.name == name && row.is_person && row.state != "pre_activated")
        .map(|row| HeldPerson {
            id: row.id,
            has_ended: row.state == "ended",
        })
        .ok_or(AccessError::NoSuchPerson)
}

impl PersonAccess for PostgresPersonAccess {
    async fn end(&self, name: &PrincipalName, by: PrincipalId) -> Result<PrincipalId, AccessError> {
        let mut transaction = self.pool.begin().await.map_err(store_error)?;
        let person = held(&mut transaction, name, by).await?;
        if person.has_ended {
            return Err(AccessError::AlreadyEnded);
        }
        sqlx::query!(
            "UPDATE principal SET state = 'ended' WHERE id = $1",
            person.id
        )
        .execute(&mut *transaction)
        .await
        .map_err(store_error)?;
        sqlx::query!(
            "UPDATE token SET revoked_at = now() WHERE owner_id = $1 AND revoked_at IS NULL",
            person.id
        )
        .execute(&mut *transaction)
        .await
        .map_err(store_error)?;
        sqlx::query!("DELETE FROM session WHERE principal_id = $1", person.id)
            .execute(&mut *transaction)
            .await
            .map_err(store_error)?;
        sqlx::query!(
            "DELETE FROM pending_session WHERE principal_id = $1",
            person.id
        )
        .execute(&mut *transaction)
        .await
        .map_err(store_error)?;
        sqlx::query!(
            "DELETE FROM password_reset WHERE principal_id = $1",
            person.id
        )
        .execute(&mut *transaction)
        .await
        .map_err(store_error)?;
        transaction.commit().await.map_err(store_error)?;
        Ok(PrincipalId::from_uuid(person.id))
    }

    async fn restore(
        &self,
        name: &PrincipalName,
        by: PrincipalId,
        password: &PasswordHash,
        reset: &ResetHash,
    ) -> Result<RestoredAccess, AccessError> {
        let mut transaction = self.pool.begin().await.map_err(store_error)?;
        let person = held(&mut transaction, name, by).await?;
        if !person.has_ended {
            return Err(AccessError::NotEnded);
        }
        sqlx::query!(
            "UPDATE principal SET state = 'active' WHERE id = $1",
            person.id
        )
        .execute(&mut *transaction)
        .await
        .map_err(store_error)?;
        sqlx::query!(
            "UPDATE password_credential SET hash = $2 WHERE principal_id = $1",
            person.id,
            password.as_str()
        )
        .execute(&mut *transaction)
        .await
        .map_err(store_error)?;
        let link = keep_link(&mut *transaction, name, by, reset, RESET_LINK_LIFETIME).await?;
        transaction.commit().await.map_err(store_error)?;
        Ok(RestoredAccess {
            principal: PrincipalId::from_uuid(person.id),
            reset_expires_at: link.map(|(_, expires_at)| expires_at),
        })
    }

    async fn held_by(
        &self,
        name: &PrincipalName,
        lifetime: SessionLifetime,
    ) -> Result<Option<HeldAccess>, IdentityStoreError> {
        let held = sqlx::query!(
            r#"SELECT id,
                      (SELECT count(*) FROM session
                       WHERE session.principal_id = principal.id
                         AND created_at > now() - make_interval(secs => $2::bigint)
                         AND last_seen_at > now() - make_interval(secs => $3::bigint)) AS "sessions!",
                      (SELECT count(*) FROM token
                       WHERE token.owner_id = principal.id
                         AND revoked_at IS NULL AND expires_at > now()) AS "tokens!",
                      EXISTS (SELECT 1 FROM password_credential
                              WHERE password_credential.principal_id = principal.id)
                        AND NOT EXISTS (SELECT 1 FROM provider_identity
                                        WHERE provider_identity.principal_id = principal.id)
                        AS "signs_in_with_a_password!"
               FROM principal
               WHERE name = $1 AND kind = 'person' AND state <> 'pre_activated'"#,
            name.to_string(),
            i64::try_from(lifetime.absolute.as_secs()).unwrap_or(i64::MAX),
            i64::try_from(lifetime.idle.as_secs()).unwrap_or(i64::MAX)
        )
        .fetch_optional(&self.pool)
        .await
        .map_err(store_error)?;
        Ok(held.map(|row| HeldAccess {
            principal: PrincipalId::from_uuid(row.id),
            sessions: row.sessions.unsigned_abs(),
            tokens: row.tokens.unsigned_abs(),
            signs_in_with_a_password: row.signs_in_with_a_password,
        }))
    }

    async fn has_ended(&self, name: &PrincipalName) -> Result<bool, IdentityStoreError> {
        sqlx::query_scalar!(
            r#"SELECT EXISTS (
                   SELECT 1 FROM principal WHERE name = $1 AND state = 'ended'
               ) AS "has_ended!""#,
            name.to_string()
        )
        .fetch_one(&self.pool)
        .await
        .map_err(store_error)
    }
}
