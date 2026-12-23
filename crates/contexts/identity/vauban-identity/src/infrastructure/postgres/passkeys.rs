use std::time::{Duration, SystemTime};

use sqlx::PgPool;
use vauban_identity_contract::PrincipalId;

use super::enrolment::{foreseen, keep_first_codes};
use super::{name_from_column, store_error};
use crate::application::{Enrolment, EnrolmentOutcome, HeldPasskey, IdentityStoreError, Passkeys};
use crate::domain::{FactorName, Passkey};

#[derive(Clone)]
pub struct PostgresPasskeys {
    pool: PgPool,
}

impl PostgresPasskeys {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

fn stored(passkey: &Passkey) -> Result<serde_json::Value, IdentityStoreError> {
    serde_json::to_value(passkey)
        .map_err(|error| IdentityStoreError(format!("a passkey cannot be stored: {error}")))
}

impl Passkeys for PostgresPasskeys {
    async fn enrolled(
        &self,
        principal: PrincipalId,
    ) -> Result<Vec<HeldPasskey>, IdentityStoreError> {
        let rows = sqlx::query!(
            r#"SELECT id, name, credential, EXTRACT(EPOCH FROM enrolled_at)::float8 AS "enrolled_at!"
               FROM passkey WHERE principal_id = $1 ORDER BY enrolled_at"#,
            principal.as_uuid()
        )
        .fetch_all(&self.pool)
        .await
        .map_err(store_error)?;
        rows.into_iter()
            .map(|row| {
                let passkey = serde_json::from_value(row.credential).map_err(|error| {
                    IdentityStoreError(format!("a stored passkey is invalid: {}: {error}", row.id))
                })?;
                Ok(HeldPasskey {
                    id: row.id,
                    name: name_from_column(row.name)?,
                    passkey,
                    enrolled_at: SystemTime::UNIX_EPOCH
                        + Duration::from_secs_f64(row.enrolled_at.max(0.0)),
                })
            })
            .collect()
    }

    async fn add(
        &self,
        enrolment: &Enrolment<'_>,
        passkey: &Passkey,
    ) -> Result<EnrolmentOutcome, IdentityStoreError> {
        let mut transaction = self.pool.begin().await.map_err(store_error)?;
        let outcome = foreseen(&mut transaction, enrolment).await?;
        if outcome == EnrolmentOutcome::AnotherHeld {
            return Ok(outcome);
        }
        let added = sqlx::query!(
            "INSERT INTO passkey (id, principal_id, credential_id, credential, counter)
             VALUES ($1, $2, $3, $4, 0)
             ON CONFLICT (credential_id) DO NOTHING",
            enrolment.factor,
            enrolment.principal.as_uuid(),
            passkey.cred_id().as_slice(),
            stored(passkey)?
        )
        .execute(&mut *transaction)
        .await
        .map_err(store_error)?;
        if added.rows_affected() == 0 {
            return Ok(EnrolmentOutcome::Refused);
        }
        keep_first_codes(&mut transaction, enrolment, outcome).await?;
        transaction.commit().await.map_err(store_error)?;
        Ok(outcome)
    }

    async fn record_use(
        &self,
        id: uuid::Uuid,
        passkey: &Passkey,
        counter: u32,
    ) -> Result<bool, IdentityStoreError> {
        let recorded = sqlx::query!(
            "UPDATE passkey SET credential = $2, counter = $3
             WHERE id = $1 AND (counter < $3 OR ($3 = 0 AND counter = 0))",
            id,
            stored(passkey)?,
            i64::from(counter)
        )
        .execute(&self.pool)
        .await
        .map_err(store_error)?;
        Ok(recorded.rows_affected() == 1)
    }

    async fn remove(
        &self,
        principal: PrincipalId,
        id: uuid::Uuid,
    ) -> Result<bool, IdentityStoreError> {
        let removed = sqlx::query!(
            "DELETE FROM passkey WHERE id = $1 AND principal_id = $2",
            id,
            principal.as_uuid()
        )
        .execute(&self.pool)
        .await
        .map_err(store_error)?;
        Ok(removed.rows_affected() == 1)
    }

    async fn rename(
        &self,
        principal: PrincipalId,
        id: uuid::Uuid,
        name: &FactorName,
    ) -> Result<bool, IdentityStoreError> {
        let renamed = sqlx::query!(
            "UPDATE passkey SET name = $3 WHERE id = $1 AND principal_id = $2",
            id,
            principal.as_uuid(),
            name.to_string()
        )
        .execute(&self.pool)
        .await
        .map_err(store_error)?;
        Ok(renamed.rows_affected() == 1)
    }
}
