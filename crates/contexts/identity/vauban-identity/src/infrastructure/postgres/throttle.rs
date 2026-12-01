use std::time::Duration;

use sqlx::PgPool;

use super::store_error;
use crate::application::{IdentityStoreError, SignInThrottle};
use crate::domain::{ThrottleKey, ThrottlePolicy};

#[derive(Clone)]
pub struct PostgresSignInThrottle {
    pool: PgPool,
}

impl PostgresSignInThrottle {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

fn microseconds(duration: Duration) -> i64 {
    i64::try_from(duration.as_micros()).unwrap_or(i64::MAX)
}

impl SignInThrottle for PostgresSignInThrottle {
    /// Locks the key's row, so concurrent attempts are counted one after another.
    async fn attempt(
        &self,
        key: &ThrottleKey,
        policy: &ThrottlePolicy,
    ) -> Result<Option<Duration>, IdentityStoreError> {
        let mut transaction = self.pool.begin().await.map_err(store_error)?;
        sqlx::query!(
            "INSERT INTO sign_in_throttle (key, attempts) VALUES ($1, 0) ON CONFLICT (key) DO NOTHING",
            &key.0[..]
        )
        .execute(&mut *transaction)
        .await
        .map_err(store_error)?;
        let held = sqlx::query!(
            r#"SELECT attempts,
                      last_attempt_at < now() - make_interval(secs => $2::bigint / 1000000.0) AS "is_quiet!",
                      (EXTRACT(EPOCH FROM GREATEST(waits_until - now(), interval '0')) * 1000000)::bigint
                          AS "waiting_micros!"
               FROM sign_in_throttle WHERE key = $1 FOR UPDATE"#,
            &key.0[..],
            microseconds(policy.quiet_period)
        )
        .fetch_one(&mut *transaction)
        .await
        .map_err(store_error)?;
        if held.waiting_micros > 0 {
            return Ok(Some(Duration::from_micros(
                held.waiting_micros.unsigned_abs(),
            )));
        }
        let attempts = if held.is_quiet {
            1
        } else {
            held.attempts.saturating_add(1)
        };
        let wait = policy.delay_after(attempts.unsigned_abs());
        sqlx::query!(
            "UPDATE sign_in_throttle
             SET attempts = $2, last_attempt_at = now(),
                 waits_until = now() + make_interval(secs => $3::bigint / 1000000.0)
             WHERE key = $1",
            &key.0[..],
            attempts,
            wait.map_or(0, microseconds)
        )
        .execute(&mut *transaction)
        .await
        .map_err(store_error)?;
        transaction.commit().await.map_err(store_error)?;
        Ok(wait)
    }

    async fn refund(&self, key: &ThrottleKey) -> Result<(), IdentityStoreError> {
        sqlx::query!(
            "UPDATE sign_in_throttle SET attempts = GREATEST(attempts - 1, 0) WHERE key = $1",
            &key.0[..]
        )
        .execute(&self.pool)
        .await
        .map_err(store_error)?;
        Ok(())
    }

    async fn forgive(&self, key: &ThrottleKey) -> Result<(), IdentityStoreError> {
        sqlx::query!("DELETE FROM sign_in_throttle WHERE key = $1", &key.0[..])
            .execute(&self.pool)
            .await
            .map_err(store_error)?;
        Ok(())
    }

    async fn forget_quiet(&self, quiet_period: Duration) -> Result<u64, IdentityStoreError> {
        let forgotten = sqlx::query!(
            "DELETE FROM sign_in_throttle
             WHERE last_attempt_at < now() - make_interval(secs => $1::bigint / 1000000.0)
               AND (waits_until IS NULL OR waits_until <= now())",
            microseconds(quiet_period)
        )
        .execute(&self.pool)
        .await
        .map_err(store_error)?;
        Ok(forgotten.rows_affected())
    }
}
