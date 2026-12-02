use sqlx::PgPool;

use super::store_error;
use crate::application::{IdentityStoreError, SecondFactorPolicy, SecondFactorPolicySwitch};

#[derive(Clone)]
pub struct PostgresSecondFactorPolicy {
    pool: PgPool,
}

impl PostgresSecondFactorPolicy {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

impl SecondFactorPolicy for PostgresSecondFactorPolicy {
    async fn is_required(&self) -> Result<bool, IdentityStoreError> {
        sqlx::query_scalar!(
            r#"SELECT EXISTS (SELECT 1 FROM second_factor_policy) AS "is_required!""#
        )
        .fetch_one(&self.pool)
        .await
        .map_err(store_error)
    }
}

impl SecondFactorPolicySwitch for PostgresSecondFactorPolicy {
    async fn set_required(&self, is_required: bool) -> Result<bool, IdentityStoreError> {
        let changed = if is_required {
            sqlx::query!("INSERT INTO second_factor_policy (id) VALUES (1) ON CONFLICT DO NOTHING")
                .execute(&self.pool)
                .await
        } else {
            sqlx::query!("DELETE FROM second_factor_policy")
                .execute(&self.pool)
                .await
        }
        .map_err(store_error)?;
        Ok(changed.rows_affected() > 0)
    }
}
