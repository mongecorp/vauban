use std::time::{Duration, SystemTime};

use sqlx::PgPool;
use vauban_identity_contract::PrincipalId;

use super::enrolment::{foreseen, keep_first_codes};
use super::{name_from_column, store_error};
use crate::application::{
    EnrolledTotp, Enrolment, EnrolmentOutcome, IdentityStoreError, TotpFactors,
};
use crate::domain::{FactorName, SealedTotpSecret, TimeStep};

#[derive(Clone)]
pub struct PostgresTotpFactors {
    pool: PgPool,
}

impl PostgresTotpFactors {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

fn step_from_column(step: i64) -> Result<TimeStep, IdentityStoreError> {
    u64::try_from(step)
        .map(TimeStep)
        .map_err(|_| IdentityStoreError(format!("a stored time step is negative: {step}")))
}

fn step_to_column(step: TimeStep) -> i64 {
    i64::try_from(step.0).unwrap_or(i64::MAX)
}

impl TotpFactors for PostgresTotpFactors {
    async fn await_confirmation(
        &self,
        principal: PrincipalId,
        factor: uuid::Uuid,
        secret: &SealedTotpSecret,
    ) -> Result<(), IdentityStoreError> {
        let mut transaction = self.pool.begin().await.map_err(store_error)?;
        sqlx::query!(
            "DELETE FROM totp_factor WHERE principal_id = $1 AND enrolled_at IS NULL",
            principal.as_uuid()
        )
        .execute(&mut *transaction)
        .await
        .map_err(store_error)?;
        sqlx::query!(
            "INSERT INTO totp_factor (id, principal_id, key_id, sealed_secret) VALUES ($1, $2, $3, $4)",
            factor,
            principal.as_uuid(),
            secret.key_id,
            secret.sealed
        )
        .execute(&mut *transaction)
        .await
        .map_err(store_error)?;
        transaction.commit().await.map_err(store_error)
    }

    async fn awaiting(
        &self,
        principal: PrincipalId,
        factor: uuid::Uuid,
    ) -> Result<Option<SealedTotpSecret>, IdentityStoreError> {
        let row = sqlx::query!(
            "SELECT key_id, sealed_secret FROM totp_factor
             WHERE id = $1 AND principal_id = $2 AND enrolled_at IS NULL",
            factor,
            principal.as_uuid()
        )
        .fetch_optional(&self.pool)
        .await
        .map_err(store_error)?;
        Ok(row.map(|row| SealedTotpSecret {
            key_id: row.key_id,
            sealed: row.sealed_secret,
        }))
    }

    async fn confirm(
        &self,
        enrolment: &Enrolment<'_>,
        step: TimeStep,
    ) -> Result<EnrolmentOutcome, IdentityStoreError> {
        let mut transaction = self.pool.begin().await.map_err(store_error)?;
        let outcome = foreseen(&mut transaction, enrolment).await?;
        if outcome == EnrolmentOutcome::AnotherHeld {
            return Ok(outcome);
        }
        let confirmed = sqlx::query!(
            "UPDATE totp_factor SET enrolled_at = now(), last_used_step = $3
             WHERE id = $1 AND principal_id = $2 AND enrolled_at IS NULL",
            enrolment.factor,
            enrolment.principal.as_uuid(),
            step_to_column(step)
        )
        .execute(&mut *transaction)
        .await
        .map_err(store_error)?;
        if confirmed.rows_affected() == 0 {
            return Ok(EnrolmentOutcome::Refused);
        }
        keep_first_codes(&mut transaction, enrolment, outcome).await?;
        transaction.commit().await.map_err(store_error)?;
        Ok(outcome)
    }

    async fn enrolled(
        &self,
        principal: PrincipalId,
    ) -> Result<Vec<EnrolledTotp>, IdentityStoreError> {
        let rows = sqlx::query!(
            r#"SELECT id, name, key_id, sealed_secret, last_used_step, EXTRACT(EPOCH FROM enrolled_at)::float8 AS "enrolled_at!"
               FROM totp_factor WHERE principal_id = $1 AND enrolled_at IS NOT NULL
               ORDER BY enrolled_at"#,
            principal.as_uuid()
        )
        .fetch_all(&self.pool)
        .await
        .map_err(store_error)?;
        rows.into_iter()
            .map(|row| {
                Ok(EnrolledTotp {
                    id: row.id,
                    name: name_from_column(row.name)?,
                    secret: SealedTotpSecret {
                        key_id: row.key_id,
                        sealed: row.sealed_secret,
                    },
                    last_used: row.last_used_step.map(step_from_column).transpose()?,
                    enrolled_at: SystemTime::UNIX_EPOCH
                        + Duration::from_secs_f64(row.enrolled_at.max(0.0)),
                })
            })
            .collect()
    }

    async fn use_step(
        &self,
        factor: uuid::Uuid,
        step: TimeStep,
    ) -> Result<bool, IdentityStoreError> {
        let used = sqlx::query!(
            "UPDATE totp_factor SET last_used_step = $2
             WHERE id = $1 AND enrolled_at IS NOT NULL
               AND (last_used_step IS NULL OR last_used_step < $2)",
            factor,
            step_to_column(step)
        )
        .execute(&self.pool)
        .await
        .map_err(store_error)?;
        Ok(used.rows_affected() == 1)
    }

    async fn remove(
        &self,
        principal: PrincipalId,
        factor: uuid::Uuid,
    ) -> Result<bool, IdentityStoreError> {
        let removed = sqlx::query!(
            "DELETE FROM totp_factor WHERE id = $1 AND principal_id = $2",
            factor,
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
        factor: uuid::Uuid,
        name: &FactorName,
    ) -> Result<bool, IdentityStoreError> {
        let renamed = sqlx::query!(
            "UPDATE totp_factor SET name = $3 WHERE id = $1 AND principal_id = $2",
            factor,
            principal.as_uuid(),
            name.to_string()
        )
        .execute(&self.pool)
        .await
        .map_err(store_error)?;
        Ok(renamed.rows_affected() == 1)
    }

    async fn sealed_under_another_key(
        &self,
        key_id: &str,
    ) -> Result<Vec<(uuid::Uuid, SealedTotpSecret)>, IdentityStoreError> {
        let rows = sqlx::query!(
            "SELECT id, key_id, sealed_secret FROM totp_factor WHERE key_id <> $1",
            key_id
        )
        .fetch_all(&self.pool)
        .await
        .map_err(store_error)?;
        Ok(rows
            .into_iter()
            .map(|row| {
                let sealed = SealedTotpSecret {
                    key_id: row.key_id,
                    sealed: row.sealed_secret,
                };
                (row.id, sealed)
            })
            .collect())
    }

    async fn reseal(
        &self,
        factor: uuid::Uuid,
        was: &SealedTotpSecret,
        sealed: &SealedTotpSecret,
    ) -> Result<bool, IdentityStoreError> {
        let resealed = sqlx::query!(
            "UPDATE totp_factor SET key_id = $4, sealed_secret = $5
             WHERE id = $1 AND key_id = $2 AND sealed_secret = $3",
            factor,
            was.key_id,
            was.sealed,
            sealed.key_id,
            sealed.sealed
        )
        .execute(&self.pool)
        .await
        .map_err(store_error)?;
        Ok(resealed.rows_affected() == 1)
    }
}
