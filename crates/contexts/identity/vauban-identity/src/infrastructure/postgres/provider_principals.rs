use sqlx::PgPool;
use vauban_identity_contract::PrincipalId;

use super::store_error;
use crate::application::{
    IdentityStoreError, ProviderCreation, ProviderPrincipal, ProviderPrincipals, SignedInPrincipal,
};
use crate::domain::{ExternalIdentity, PrincipalName};

#[derive(Clone)]
pub struct PostgresProviderPrincipals {
    pool: PgPool,
}

impl PostgresProviderPrincipals {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

impl ProviderPrincipals for PostgresProviderPrincipals {
    async fn find(
        &self,
        identity: &ExternalIdentity,
    ) -> Result<Option<ProviderPrincipal>, IdentityStoreError> {
        let found = sqlx::query!(
            "SELECT principal.id, principal.name, principal.state = 'active' AS \"is_active!\"
             FROM provider_identity JOIN principal ON principal.id = provider_identity.principal_id
             WHERE provider_identity.issuer = $1 AND provider_identity.subject = $2",
            identity.issuer,
            identity.subject
        )
        .fetch_optional(&self.pool)
        .await
        .map_err(store_error)?;
        found
            .map(|row| {
                let name = row.name.parse().map_err(|_| {
                    IdentityStoreError(format!("a stored name is invalid: {}", row.name))
                })?;
                Ok(ProviderPrincipal {
                    principal: SignedInPrincipal {
                        id: PrincipalId::from_uuid(row.id),
                        name,
                    },
                    is_active: row.is_active,
                })
            })
            .transpose()
    }

    async fn create(
        &self,
        identity: &ExternalIdentity,
        name: &PrincipalName,
    ) -> Result<ProviderCreation, IdentityStoreError> {
        let mut transaction = self.pool.begin().await.map_err(store_error)?;
        let created = sqlx::query_scalar!(
            "INSERT INTO principal (id, name) VALUES ($1, $2)
             ON CONFLICT (name) DO NOTHING
             RETURNING id",
            uuid::Uuid::now_v7(),
            name.to_string()
        )
        .fetch_optional(&mut *transaction)
        .await
        .map_err(store_error)?;
        let Some(id) = created else {
            let holder =
                sqlx::query_scalar!("SELECT id FROM principal WHERE name = $1", name.to_string())
                    .fetch_one(&mut *transaction)
                    .await
                    .map_err(store_error)?;
            return Ok(ProviderCreation::NameHeldBy(PrincipalId::from_uuid(holder)));
        };
        sqlx::query!(
            "INSERT INTO provider_identity (principal_id, issuer, subject) VALUES ($1, $2, $3)",
            id,
            identity.issuer,
            identity.subject
        )
        .execute(&mut *transaction)
        .await
        .map_err(store_error)?;
        transaction.commit().await.map_err(store_error)?;
        Ok(ProviderCreation::Created(PrincipalId::from_uuid(id)))
    }
}
