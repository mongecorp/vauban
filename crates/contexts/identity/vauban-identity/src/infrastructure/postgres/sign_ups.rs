use std::time::{Duration, SystemTime};

use sqlx::PgPool;
use vauban_identity_contract::PrincipalId;

use super::awaited_grants::arrived;
use super::store_error;
use crate::application::{
    Arrival, AwaitedGrant, Filing, IdentityStoreError, PendingRequest, SignUpSwitch, SignUps,
};
use crate::domain::{PasswordHash, PrincipalName};
use crate::infrastructure::action_codes::action_from_code;

#[derive(Clone)]
pub struct PostgresSignUps {
    pool: PgPool,
}

impl PostgresSignUps {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

fn at(seconds: f64) -> SystemTime {
    SystemTime::UNIX_EPOCH + Duration::from_secs_f64(seconds.max(0.0))
}

impl SignUpSwitch for PostgresSignUps {
    async fn opened_by(&self) -> Result<Option<PrincipalId>, IdentityStoreError> {
        let opener = sqlx::query_scalar!("SELECT opened_by FROM sign_up WHERE id = 1")
            .fetch_optional(&self.pool)
            .await
            .map_err(store_error)?;
        Ok(opener.map(PrincipalId::from_uuid))
    }
}

impl SignUps for PostgresSignUps {
    async fn open(&self, by: PrincipalId) -> Result<(), IdentityStoreError> {
        sqlx::query!(
            "INSERT INTO sign_up (id, opened_by) VALUES (1, $1)
             ON CONFLICT (id) DO UPDATE SET opened_by = EXCLUDED.opened_by",
            by.as_uuid()
        )
        .execute(&self.pool)
        .await
        .map_err(store_error)?;
        Ok(())
    }

    async fn close(&self) -> Result<(), IdentityStoreError> {
        sqlx::query!("DELETE FROM sign_up")
            .execute(&self.pool)
            .await
            .map_err(store_error)?;
        Ok(())
    }

    async fn file(
        &self,
        name: &PrincipalName,
        password: &PasswordHash,
        ceiling: u32,
    ) -> Result<Filing, IdentityStoreError> {
        let mut transaction = self.pool.begin().await.map_err(store_error)?;
        let pending = sqlx::query_scalar!(r#"SELECT count(*) AS "pending!" FROM sign_up_request"#)
            .fetch_one(&mut *transaction)
            .await
            .map_err(store_error)?;
        if pending >= i64::from(ceiling) {
            return Ok(Filing::Full);
        }
        let filed = sqlx::query_scalar!(
            "WITH created AS (
                 INSERT INTO principal (id, name, state) VALUES ($1, $2, 'pre_activated')
                 ON CONFLICT (name) DO NOTHING
                 RETURNING id
             ),
             credential AS (
                 INSERT INTO password_credential (principal_id, hash)
                 SELECT id, $3 FROM created
             )
             INSERT INTO sign_up_request (principal_id) SELECT id FROM created
             RETURNING principal_id",
            uuid::Uuid::now_v7(),
            name.to_string(),
            password.as_str()
        )
        .fetch_optional(&mut *transaction)
        .await
        .map_err(store_error)?;
        transaction.commit().await.map_err(store_error)?;
        Ok(filed.map_or(Filing::NameTaken, |id| {
            Filing::Filed(PrincipalId::from_uuid(id))
        }))
    }

    async fn pending(&self) -> Result<Vec<PendingRequest>, IdentityStoreError> {
        let rows = sqlx::query!(
            r#"SELECT principal.name, EXTRACT(EPOCH FROM sign_up_request.requested_at)::float8 AS "requested!"
               FROM sign_up_request JOIN principal ON principal.id = sign_up_request.principal_id
               ORDER BY sign_up_request.requested_at"#
        )
        .fetch_all(&self.pool)
        .await
        .map_err(store_error)?;
        let awaited = sqlx::query!(
            "SELECT awaited_grant.principal_name, awaited_grant.repository, awaited_grant.action
             FROM awaited_grant
             JOIN principal ON principal.name = awaited_grant.principal_name
             JOIN sign_up_request ON sign_up_request.principal_id = principal.id
             ORDER BY awaited_grant.repository,
                      array_position(ARRAY['read', 'write', 'promote', 'administer', 'waive', 'set_policy'],
                                     awaited_grant.action)"
        )
        .fetch_all(&self.pool)
        .await
        .map_err(store_error)?;
        rows.iter()
            .map(|row| {
                Ok(PendingRequest {
                    name: row.name.parse().map_err(|_| {
                        IdentityStoreError(format!("a stored name is invalid: {}", row.name))
                    })?,
                    requested_at: at(row.requested),
                    awaited: awaited
                        .iter()
                        .filter(|grant| grant.principal_name == row.name)
                        .map(|grant| {
                            Ok(AwaitedGrant {
                                repository: grant.repository,
                                action: action_from_code(&grant.action)?,
                            })
                        })
                        .collect::<Result<_, IdentityStoreError>>()?,
                })
            })
            .collect()
    }

    async fn approve(&self, name: &PrincipalName) -> Result<Option<Arrival>, IdentityStoreError> {
        let mut transaction = self.pool.begin().await.map_err(store_error)?;
        let approved = sqlx::query_scalar!(
            "WITH reviewed AS (
                 DELETE FROM sign_up_request
                 WHERE principal_id = (SELECT id FROM principal WHERE name = $1)
                 RETURNING principal_id
             )
             UPDATE principal SET state = 'active'
             WHERE id IN (SELECT principal_id FROM reviewed)
             RETURNING id",
            name.to_string()
        )
        .fetch_optional(&mut *transaction)
        .await
        .map_err(store_error)?;
        match approved {
            Some(principal) => Ok(Some(arrived(transaction, principal).await?)),
            None => Ok(None),
        }
    }

    async fn decline(
        &self,
        name: &PrincipalName,
    ) -> Result<Option<PrincipalId>, IdentityStoreError> {
        let declined = sqlx::query_scalar!(
            "DELETE FROM principal
             WHERE name = $1 AND state = 'pre_activated'
               AND id IN (SELECT principal_id FROM sign_up_request)
             RETURNING id",
            name.to_string()
        )
        .fetch_optional(&self.pool)
        .await
        .map_err(store_error)?;
        Ok(declined.map(PrincipalId::from_uuid))
    }

    async fn forget_older_than(&self, age: Duration) -> Result<u64, IdentityStoreError> {
        let forgotten = sqlx::query!(
            "DELETE FROM principal WHERE id IN (
                 SELECT principal_id FROM sign_up_request
                 WHERE requested_at <= now() - make_interval(secs => $1::bigint)
             )",
            i64::try_from(age.as_secs()).unwrap_or(i64::MAX)
        )
        .execute(&self.pool)
        .await
        .map_err(store_error)?;
        Ok(forgotten.rows_affected())
    }
}
