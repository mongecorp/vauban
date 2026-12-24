use sqlx::PgPool;

use super::store_error;
use crate::application::{Grants, IdentityStoreError};
use vauban_identity_contract::{Action, PrincipalId, Resource};

use crate::domain::Grant;
use crate::infrastructure::action_codes::action_from_code;

#[derive(Clone)]
pub struct PostgresGrants {
    pool: PgPool,
}

impl PostgresGrants {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

impl Grants for PostgresGrants {
    async fn is_service_account(&self, principal: PrincipalId) -> Result<bool, IdentityStoreError> {
        sqlx::query_scalar!(
            r#"SELECT EXISTS (SELECT 1 FROM principal WHERE id = $1 AND kind = 'service') AS "is_service!""#,
            principal.as_uuid()
        )
        .fetch_one(&self.pool)
        .await
        .map_err(store_error)
    }

    async fn held(&self, grants: &[Grant]) -> Result<Vec<bool>, IdentityStoreError> {
        let principals: Vec<_> = grants
            .iter()
            .map(|grant| grant.principal().as_uuid())
            .collect();
        let actions: Vec<_> = grants.iter().map(|grant| grant.action().code()).collect();
        let repositories: Vec<_> = grants
            .iter()
            .map(|grant| grant.resource().repository_id())
            .collect();
        sqlx::query_scalar!(
            r#"SELECT EXISTS (
                   SELECT 1
                   FROM permission_grant
                   WHERE permission_grant.principal_id = asked.principal_id
                     AND permission_grant.action = asked.action
                     AND permission_grant.repository IS NOT DISTINCT FROM asked.repository
                     AND NOT EXISTS (SELECT 1 FROM principal
                                     WHERE principal.id = asked.principal_id
                                       AND principal.state = 'ended')
               ) AS "is_held!"
               FROM unnest($1::uuid[], $2::text[], $3::uuid[])
                    WITH ORDINALITY AS asked (principal_id, action, repository, position)
               ORDER BY asked.position"#,
            &principals,
            &actions as &[&str],
            &repositories as &[Option<uuid::Uuid>]
        )
        .fetch_all(&self.pool)
        .await
        .map_err(store_error)
    }

    async fn give(&self, grant: &Grant) -> Result<(), IdentityStoreError> {
        sqlx::query!(
            "INSERT INTO permission_grant (principal_id, action, repository) VALUES ($1, $2, $3)
             ON CONFLICT (principal_id, action, COALESCE(repository, '00000000-0000-0000-0000-000000000000'))
             DO NOTHING",
            grant.principal().as_uuid(),
            grant.action().code(),
            grant.resource().repository_id()
        )
        .execute(&self.pool)
        .await
        .map_err(store_error)?;
        Ok(())
    }

    async fn take_back(&self, grant: &Grant) -> Result<(), IdentityStoreError> {
        sqlx::query!(
            "DELETE FROM permission_grant
             WHERE principal_id = $1 AND action = $2 AND repository IS NOT DISTINCT FROM $3",
            grant.principal().as_uuid(),
            grant.action().code(),
            grant.resource().repository_id()
        )
        .execute(&self.pool)
        .await
        .map_err(store_error)?;
        Ok(())
    }

    async fn on(&self, resource: Resource) -> Result<Vec<Grant>, IdentityStoreError> {
        let rows = sqlx::query!(
            "SELECT principal_id, action FROM permission_grant
             WHERE repository IS NOT DISTINCT FROM $1",
            resource.repository_id()
        )
        .fetch_all(&self.pool)
        .await
        .map_err(store_error)?;
        rows.into_iter()
            .map(|row| {
                let action = action_from_code(&row.action)?;
                Grant::new(PrincipalId::from_uuid(row.principal_id), action, resource)
                    .map_err(|error| IdentityStoreError(error.to_string()))
            })
            .collect()
    }

    async fn repositories_granted(
        &self,
        holders: &[PrincipalId],
        action: Action,
    ) -> Result<Vec<uuid::Uuid>, IdentityStoreError> {
        let holders: Vec<_> = holders.iter().map(|holder| holder.as_uuid()).collect();
        sqlx::query_scalar!(
            r#"SELECT DISTINCT repository AS "repository!" FROM permission_grant
               WHERE principal_id = ANY($1) AND action = $2 AND repository IS NOT NULL"#,
            &holders,
            action.code()
        )
        .fetch_all(&self.pool)
        .await
        .map_err(store_error)
    }
}
