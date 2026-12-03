use std::time::Duration;

use sqlx::PgPool;

use super::store_error;
use crate::application::{HeldProviderSignIn, IdentityStoreError, ProviderSignIns};
use crate::domain::{ProviderSignIn, ProviderStateHash};

#[derive(Clone)]
pub struct PostgresProviderSignIns {
    pool: PgPool,
}

impl PostgresProviderSignIns {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

impl ProviderSignIns for PostgresProviderSignIns {
    async fn begin(&self, sign_in: &ProviderSignIn) -> Result<(), IdentityStoreError> {
        sqlx::query!(
            "INSERT INTO provider_sign_in (state_hash, nonce, pkce_verifier) VALUES ($1, $2, $3)",
            &ProviderSignIn::state_hash(&sign_in.state).0[..],
            sign_in.nonce,
            sign_in.pkce_verifier
        )
        .execute(&self.pool)
        .await
        .map_err(store_error)?;
        Ok(())
    }

    async fn take(
        &self,
        state: &ProviderStateHash,
    ) -> Result<Option<HeldProviderSignIn>, IdentityStoreError> {
        let taken = sqlx::query!(
            r#"DELETE FROM provider_sign_in WHERE state_hash = $1
               RETURNING nonce, pkce_verifier,
                         (EXTRACT(EPOCH FROM now() - created_at) * 1000000)::bigint AS "age_micros!""#,
            &state.0[..]
        )
        .fetch_optional(&self.pool)
        .await
        .map_err(store_error)?;
        Ok(taken.map(|row| HeldProviderSignIn {
            nonce: row.nonce,
            pkce_verifier: row.pkce_verifier,
            age: Duration::from_micros(row.age_micros.max(0).unsigned_abs()),
        }))
    }

    async fn close_older_than(&self, age: Duration) -> Result<u64, IdentityStoreError> {
        let closed = sqlx::query!(
            "DELETE FROM provider_sign_in
             WHERE created_at < now() - make_interval(secs => $1::bigint / 1000000.0)",
            i64::try_from(age.as_micros()).unwrap_or(i64::MAX)
        )
        .execute(&self.pool)
        .await
        .map_err(store_error)?;
        Ok(closed.rows_affected())
    }
}
