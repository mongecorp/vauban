use sqlx::PgPool;
use vauban_identity_contract::PrincipalId;

use super::store_error;
use crate::application::{HeldCredential, IdentityStoreError, Principals};
use crate::domain::{PasswordHash, PrincipalName};

#[derive(Clone)]
pub struct PostgresPrincipals {
    pool: PgPool,
}

impl PostgresPrincipals {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

impl Principals for PostgresPrincipals {
    async fn credential(
        &self,
        name: &PrincipalName,
    ) -> Result<Option<HeldCredential>, IdentityStoreError> {
        let held = sqlx::query!(
            "SELECT principal.id, password_credential.hash
             FROM principal JOIN password_credential ON password_credential.principal_id = principal.id
             WHERE principal.name = $1",
            name.to_string()
        )
        .fetch_optional(&self.pool)
        .await
        .map_err(store_error)?;
        Ok(held.map(|row| HeldCredential {
            principal: PrincipalId::from_uuid(row.id),
            password: PasswordHash::new(row.hash),
        }))
    }

    async fn create(
        &self,
        name: &PrincipalName,
        password: &PasswordHash,
    ) -> Result<bool, IdentityStoreError> {
        let created = sqlx::query!(
            "WITH created AS (
                 INSERT INTO principal (id, name) VALUES ($1, $2)
                 ON CONFLICT (name) DO NOTHING
                 RETURNING id
             )
             INSERT INTO password_credential (principal_id, hash)
             SELECT id, $3 FROM created",
            uuid::Uuid::now_v7(),
            name.to_string(),
            password.as_str()
        )
        .execute(&self.pool)
        .await
        .map_err(store_error)?;
        Ok(created.rows_affected() == 1)
    }
}
