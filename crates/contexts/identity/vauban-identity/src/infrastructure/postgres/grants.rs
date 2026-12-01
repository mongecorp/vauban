use sqlx::PgPool;

use super::store_error;
use crate::application::{Grants, IdentityStoreError};
use crate::domain::Grant;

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
    async fn hold_any(&self, grants: &[Grant]) -> Result<bool, IdentityStoreError> {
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
                   JOIN unnest($1::uuid[], $2::text[], $3::uuid[]) AS asked (principal_id, action, repository)
                     ON permission_grant.principal_id = asked.principal_id
                    AND permission_grant.action = asked.action
                    AND permission_grant.repository IS NOT DISTINCT FROM asked.repository
               ) AS "is_held!""#,
            &principals,
            &actions as &[&str],
            &repositories as &[Option<uuid::Uuid>]
        )
        .fetch_one(&self.pool)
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
}
