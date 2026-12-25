use sqlx::PgPool;
use vauban_identity_contract::PrincipalId;

use super::awaited_grants::arrived;
use super::store_error;
use crate::application::{
    Arrival, HeldCredential, IdentityStoreError, ListedPrincipal, ListedServiceAccount,
    PrincipalDirectory, Principals,
};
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
             WHERE principal.name = $1 AND principal.state = 'active'",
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
        let mut transaction = self.pool.begin().await.map_err(store_error)?;
        let created = sqlx::query_scalar!(
            "WITH created AS (
                 INSERT INTO principal (id, name) VALUES ($1, $2)
                 ON CONFLICT (name) DO NOTHING
                 RETURNING id
             )
             INSERT INTO password_credential (principal_id, hash)
             SELECT id, $3 FROM created
             RETURNING principal_id",
            uuid::Uuid::now_v7(),
            name.to_string(),
            password.as_str()
        )
        .fetch_optional(&mut *transaction)
        .await
        .map_err(store_error)?;
        if let Some(principal) = created {
            arrived(transaction, principal).await?;
        }
        Ok(created.is_some())
    }

    async fn create_service(
        &self,
        name: &PrincipalName,
    ) -> Result<Option<Arrival>, IdentityStoreError> {
        let mut transaction = self.pool.begin().await.map_err(store_error)?;
        let created = sqlx::query_scalar!(
            "INSERT INTO principal (id, name, kind) VALUES ($1, $2, 'service')
             ON CONFLICT (name) DO NOTHING
             RETURNING id",
            uuid::Uuid::now_v7(),
            name.to_string()
        )
        .fetch_optional(&mut *transaction)
        .await
        .map_err(store_error)?;
        match created {
            Some(principal) => Ok(Some(arrived(transaction, principal).await?)),
            None => Ok(None),
        }
    }

    async fn service_named(
        &self,
        name: &PrincipalName,
    ) -> Result<Option<PrincipalId>, IdentityStoreError> {
        let id = sqlx::query_scalar!(
            "SELECT id FROM principal WHERE name = $1 AND kind = 'service'",
            name.to_string()
        )
        .fetch_optional(&self.pool)
        .await
        .map_err(store_error)?;
        Ok(id.map(PrincipalId::from_uuid))
    }

    async fn service_in_use(
        &self,
        name: &PrincipalName,
    ) -> Result<Option<PrincipalId>, IdentityStoreError> {
        let id = sqlx::query_scalar!(
            "SELECT id FROM principal WHERE name = $1 AND kind = 'service' AND state = 'active'",
            name.to_string()
        )
        .fetch_optional(&self.pool)
        .await
        .map_err(store_error)?;
        Ok(id.map(PrincipalId::from_uuid))
    }

    async fn named(&self, name: &PrincipalName) -> Result<Option<PrincipalId>, IdentityStoreError> {
        let id = sqlx::query_scalar!("SELECT id FROM principal WHERE name = $1", name.to_string())
            .fetch_optional(&self.pool)
            .await
            .map_err(store_error)?;
        Ok(id.map(PrincipalId::from_uuid))
    }

    async fn services(&self) -> Result<Vec<ListedServiceAccount>, IdentityStoreError> {
        let accounts = sqlx::query!(
            r#"SELECT name, is_declared, state = 'active' AS "is_in_use!"
               FROM principal WHERE kind = 'service' ORDER BY name"#
        )
        .fetch_all(&self.pool)
        .await
        .map_err(store_error)?;
        accounts
            .into_iter()
            .map(|account| {
                Ok(ListedServiceAccount {
                    name: account.name.parse().map_err(|_| {
                        IdentityStoreError(format!("a stored name is invalid: {}", account.name))
                    })?,
                    is_declared: account.is_declared,
                    is_in_use: account.is_in_use,
                })
            })
            .collect()
    }
}

impl PrincipalDirectory for PostgresPrincipals {
    async fn listed_after(
        &self,
        after: Option<&str>,
        is_ended_only: bool,
        limit: usize,
    ) -> Result<Vec<ListedPrincipal>, IdentityStoreError> {
        let rows = sqlx::query!(
            r#"SELECT name, kind = 'service' AS "is_service_account!",
                    state = 'ended' AS "has_access_ended!",
                    kind = 'person' AND state = 'active'
                      AND EXISTS (SELECT 1 FROM password_credential
                                  WHERE password_credential.principal_id = principal.id)
                      AND NOT EXISTS (SELECT 1 FROM provider_identity
                                      WHERE provider_identity.principal_id = principal.id)
                      AS "signs_in_with_a_password!"
             FROM principal
             WHERE state <> 'pre_activated' AND ($1::text IS NULL OR name COLLATE "C" > $1)
               AND (NOT $3 OR state = 'ended')
             ORDER BY name COLLATE "C"
             LIMIT $2"#,
            after,
            i64::try_from(limit).unwrap_or(i64::MAX),
            is_ended_only
        )
        .fetch_all(&self.pool)
        .await
        .map_err(store_error)?;
        rows.into_iter()
            .map(|row| {
                let name = row.name.parse().map_err(|_| {
                    IdentityStoreError(format!("a stored name is invalid: {}", row.name))
                })?;
                Ok(ListedPrincipal {
                    name,
                    is_service_account: row.is_service_account,
                    has_access_ended: row.has_access_ended,
                    signs_in_with_a_password: row.signs_in_with_a_password,
                })
            })
            .collect()
    }
}
