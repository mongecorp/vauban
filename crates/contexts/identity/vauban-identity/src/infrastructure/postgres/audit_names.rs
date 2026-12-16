use std::collections::HashMap;

use sqlx::PgPool;
use vauban_identity_contract::{IdentityError, PrincipalId, PrincipalNames};

use crate::application::{AuditNames, IdentityStoreError};

/// What principals and tokens are named now, as the audit view resolves its references.
#[derive(Clone)]
pub struct PostgresAuditNames {
    pool: PgPool,
}

impl PostgresAuditNames {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

fn store_error(error: sqlx::Error) -> IdentityStoreError {
    IdentityStoreError(error.to_string())
}

impl AuditNames for PostgresAuditNames {
    async fn principal_named(&self, name: &str) -> Result<Option<uuid::Uuid>, IdentityStoreError> {
        sqlx::query_scalar!("SELECT id FROM principal WHERE name = $1", name)
            .fetch_optional(&self.pool)
            .await
            .map_err(store_error)
    }

    async fn principals(
        &self,
        ids: &[uuid::Uuid],
    ) -> Result<HashMap<uuid::Uuid, String>, IdentityStoreError> {
        let named = sqlx::query!("SELECT id, name FROM principal WHERE id = ANY($1)", ids)
            .fetch_all(&self.pool)
            .await
            .map_err(store_error)?;
        Ok(named.into_iter().map(|row| (row.id, row.name)).collect())
    }

    async fn tokens(
        &self,
        ids: &[uuid::Uuid],
    ) -> Result<HashMap<uuid::Uuid, String>, IdentityStoreError> {
        let named = sqlx::query!("SELECT id, name FROM token WHERE id = ANY($1)", ids)
            .fetch_all(&self.pool)
            .await
            .map_err(store_error)?;
        Ok(named.into_iter().map(|row| (row.id, row.name)).collect())
    }
}

impl PrincipalNames for PostgresAuditNames {
    async fn names(
        &self,
        principals: &[PrincipalId],
    ) -> Result<HashMap<PrincipalId, String>, IdentityError> {
        let ids: Vec<uuid::Uuid> = principals
            .iter()
            .map(|principal| principal.as_uuid())
            .collect();
        let named = self
            .principals(&ids)
            .await
            .map_err(|error| IdentityError::Unavailable(Box::new(error)))?;
        Ok(named
            .into_iter()
            .map(|(id, name)| (PrincipalId::from_uuid(id), name))
            .collect())
    }
}
