use sqlx::PgPool;
use vauban_identity_contract::PrincipalId;

use super::store_error;
use crate::application::{IdentityStoreError, SecondFactorReset};

#[derive(Clone)]
pub struct PostgresSecondFactorReset {
    pool: PgPool,
}

impl PostgresSecondFactorReset {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

impl SecondFactorReset for PostgresSecondFactorReset {
    async fn reset(&self, principal: PrincipalId) -> Result<(), IdentityStoreError> {
        let principal = principal.as_uuid();
        let mut transaction = self.pool.begin().await.map_err(store_error)?;
        sqlx::query!("DELETE FROM totp_factor WHERE principal_id = $1", principal)
            .execute(&mut *transaction)
            .await
            .map_err(store_error)?;
        sqlx::query!("DELETE FROM passkey WHERE principal_id = $1", principal)
            .execute(&mut *transaction)
            .await
            .map_err(store_error)?;
        sqlx::query!(
            "DELETE FROM passkey_ceremony WHERE principal_id = $1",
            principal
        )
        .execute(&mut *transaction)
        .await
        .map_err(store_error)?;
        sqlx::query!(
            "DELETE FROM recovery_code WHERE principal_id = $1",
            principal
        )
        .execute(&mut *transaction)
        .await
        .map_err(store_error)?;
        sqlx::query!(
            "DELETE FROM pending_session WHERE principal_id = $1",
            principal
        )
        .execute(&mut *transaction)
        .await
        .map_err(store_error)?;
        sqlx::query!("DELETE FROM session WHERE principal_id = $1", principal)
            .execute(&mut *transaction)
            .await
            .map_err(store_error)?;
        transaction.commit().await.map_err(store_error)
    }
}
