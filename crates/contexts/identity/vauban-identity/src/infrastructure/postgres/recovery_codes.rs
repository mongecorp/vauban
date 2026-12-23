use sqlx::{PgConnection, PgPool};
use vauban_identity_contract::PrincipalId;

use super::store_error;
use crate::application::{IdentityStoreError, RecoveryCodes};
use crate::domain::RecoveryCodeHash;

#[derive(Clone)]
pub struct PostgresRecoveryCodes {
    pool: PgPool,
}

impl PostgresRecoveryCodes {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

pub(super) async fn replace_codes(
    transaction: &mut PgConnection,
    principal: PrincipalId,
    codes: &[RecoveryCodeHash],
) -> Result<(), IdentityStoreError> {
    let hashes: Vec<Vec<u8>> = codes.iter().map(|code| code.0.to_vec()).collect();
    sqlx::query!(
        "DELETE FROM recovery_code WHERE principal_id = $1",
        principal.as_uuid()
    )
    .execute(&mut *transaction)
    .await
    .map_err(store_error)?;
    sqlx::query!(
        "INSERT INTO recovery_code (principal_id, code_hash)
             SELECT $1, code_hash FROM UNNEST($2::bytea[]) AS code_hash",
        principal.as_uuid(),
        &hashes
    )
    .execute(&mut *transaction)
    .await
    .map_err(store_error)?;
    Ok(())
}

impl RecoveryCodes for PostgresRecoveryCodes {
    async fn replace(
        &self,
        principal: PrincipalId,
        codes: &[RecoveryCodeHash],
    ) -> Result<(), IdentityStoreError> {
        let mut transaction = self.pool.begin().await.map_err(store_error)?;
        replace_codes(&mut transaction, principal, codes).await?;
        transaction.commit().await.map_err(store_error)
    }

    async fn left(&self, principal: PrincipalId) -> Result<u64, IdentityStoreError> {
        let left = sqlx::query_scalar!(
            r#"SELECT count(*) AS "left!" FROM recovery_code WHERE principal_id = $1"#,
            principal.as_uuid()
        )
        .fetch_one(&self.pool)
        .await
        .map_err(store_error)?;
        Ok(left.unsigned_abs())
    }

    async fn take(
        &self,
        principal: PrincipalId,
        code: &RecoveryCodeHash,
    ) -> Result<bool, IdentityStoreError> {
        let taken = sqlx::query!(
            "DELETE FROM recovery_code WHERE principal_id = $1 AND code_hash = $2",
            principal.as_uuid(),
            &code.0[..]
        )
        .execute(&self.pool)
        .await
        .map_err(store_error)?;
        Ok(taken.rows_affected() == 1)
    }
}
