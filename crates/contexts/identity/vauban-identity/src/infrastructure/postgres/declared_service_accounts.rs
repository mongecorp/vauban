use sqlx::PgPool;
use vauban_identity_contract::PrincipalId;

use super::awaited_grants::arrived;
use super::store_error;
use crate::application::{DeclaredServiceAccount, DeclaredServiceAccounts, IdentityStoreError};
use crate::domain::PrincipalName;

#[derive(Clone)]
pub struct PostgresDeclaredServiceAccounts {
    pool: PgPool,
}

impl PostgresDeclaredServiceAccounts {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

fn texts(names: &[PrincipalName]) -> Vec<String> {
    names.iter().map(ToString::to_string).collect()
}

fn stored(name: &str) -> Result<PrincipalName, IdentityStoreError> {
    name.parse()
        .map_err(|_| IdentityStoreError(format!("a stored name is invalid: {name}")))
}

impl DeclaredServiceAccounts for PostgresDeclaredServiceAccounts {
    async fn held_by_people(
        &self,
        names: &[PrincipalName],
    ) -> Result<Vec<PrincipalName>, IdentityStoreError> {
        let held = sqlx::query_scalar!(
            "SELECT name FROM principal WHERE kind = 'person' AND name = ANY($1) ORDER BY name",
            &texts(names)
        )
        .fetch_all(&self.pool)
        .await
        .map_err(store_error)?;
        held.iter().map(|name| stored(name)).collect()
    }

    async fn declare(
        &self,
        name: &PrincipalName,
    ) -> Result<DeclaredServiceAccount, IdentityStoreError> {
        let mut transaction = self.pool.begin().await.map_err(store_error)?;
        let created = sqlx::query_scalar!(
            "INSERT INTO principal (id, name, kind, is_declared) VALUES ($1, $2, 'service', true)
             ON CONFLICT (name) DO NOTHING
             RETURNING id",
            uuid::Uuid::now_v7(),
            name.to_string()
        )
        .fetch_optional(&mut *transaction)
        .await
        .map_err(store_error)?;
        if let Some(account) = created {
            let arrival = arrived(transaction, account).await?;
            return Ok(DeclaredServiceAccount::Created(arrival));
        }
        let taken_over = sqlx::query_scalar!(
            "UPDATE principal SET is_declared = true, state = 'active'
             WHERE name = $1 AND kind = 'service' AND NOT (is_declared AND state = 'active')
             RETURNING id",
            name.to_string()
        )
        .fetch_optional(&mut *transaction)
        .await
        .map_err(store_error)?;
        let is_service_account = sqlx::query_scalar!(
            r#"SELECT kind = 'service' AS "is_service_account!" FROM principal WHERE name = $1"#,
            name.to_string()
        )
        .fetch_one(&mut *transaction)
        .await
        .map_err(store_error)?;
        transaction.commit().await.map_err(store_error)?;
        Ok(match (taken_over, is_service_account) {
            (Some(account), _) => {
                DeclaredServiceAccount::TakenOver(PrincipalId::from_uuid(account))
            }
            (None, true) => DeclaredServiceAccount::Unchanged,
            (None, false) => DeclaredServiceAccount::HeldByAPerson,
        })
    }

    async fn end_beyond(
        &self,
        names: &[PrincipalName],
    ) -> Result<Vec<(PrincipalId, PrincipalName)>, IdentityStoreError> {
        let mut transaction = self.pool.begin().await.map_err(store_error)?;
        let ended = sqlx::query!(
            "UPDATE principal SET state = 'ended'
             WHERE kind = 'service' AND is_declared AND state = 'active' AND name <> ALL($1)
             RETURNING id, name",
            &texts(names)
        )
        .fetch_all(&mut *transaction)
        .await
        .map_err(store_error)?;
        let accounts: Vec<uuid::Uuid> = ended.iter().map(|account| account.id).collect();
        sqlx::query!(
            "UPDATE token SET revoked_at = now() WHERE owner_id = ANY($1) AND revoked_at IS NULL",
            &accounts
        )
        .execute(&mut *transaction)
        .await
        .map_err(store_error)?;
        transaction.commit().await.map_err(store_error)?;
        ended
            .into_iter()
            .map(|account| Ok((PrincipalId::from_uuid(account.id), stored(&account.name)?)))
            .collect()
    }
}
