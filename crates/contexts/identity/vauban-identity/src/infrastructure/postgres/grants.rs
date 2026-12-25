use sqlx::PgPool;

use super::awaited_grants::hold_arrivals;
use super::store_error;
use crate::application::{
    Grants, Holder, IdentityStoreError, InstallGrantChange, InstallGrantChanges,
};
use vauban_identity_contract::{Action, PrincipalId};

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
             DO UPDATE SET is_taken_back_when_undeclared = false",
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

    async fn declare(
        &self,
        repository: uuid::Uuid,
        declared: &[(Action, Holder)],
    ) -> Result<Vec<String>, IdentityStoreError> {
        let mut transaction = self.pool.begin().await.map_err(store_error)?;
        hold_arrivals(&mut transaction).await?;
        let actions: Vec<&str> = declared.iter().map(|(action, _)| action.code()).collect();
        let names: Vec<Option<&str>> = declared
            .iter()
            .map(|(_, holder)| match holder {
                Holder::Anyone => None,
                Holder::Named(name) => Some(name.as_str()),
            })
            .collect();
        sqlx::query!(
            "WITH wanted AS (
                 SELECT principal.id AS principal_id, declared.action
                 FROM unnest($2::text[], $3::text[]) AS declared (action, name)
                 JOIN principal ON principal.name = declared.name
                 UNION
                 SELECT $4, declared.action
                 FROM unnest($2::text[], $3::text[]) AS declared (action, name)
                 WHERE declared.name IS NULL
             ),
             taken_back AS (
                 DELETE FROM permission_grant
                 WHERE repository = $1
                   AND (principal_id, action) NOT IN (SELECT principal_id, action FROM wanted)
             )
             INSERT INTO permission_grant (principal_id, action, repository)
             SELECT principal_id, action, $1 FROM wanted
             ON CONFLICT (principal_id, action, COALESCE(repository, '00000000-0000-0000-0000-000000000000'))
             DO NOTHING",
            repository,
            &actions as &[&str],
            &names as &[Option<&str>],
            PrincipalId::ANONYMOUS.as_uuid()
        )
        .execute(&mut *transaction)
        .await
        .map_err(store_error)?;
        sqlx::query!(
            "WITH awaited AS (
                 SELECT DISTINCT declared.name, declared.action
                 FROM unnest($2::text[], $3::text[]) AS declared (action, name)
                 WHERE declared.name IS NOT NULL
                   AND NOT EXISTS (SELECT 1 FROM principal
                                   WHERE principal.name = declared.name
                                     AND principal.state <> 'pre_activated')
             ),
             forgotten AS (
                 DELETE FROM awaited_grant
                 WHERE repository = $1
                   AND (principal_name, action) NOT IN (SELECT name, action FROM awaited)
             )
             INSERT INTO awaited_grant (principal_name, action, repository)
             SELECT name, action, $1 FROM awaited
             ON CONFLICT DO NOTHING",
            repository,
            &actions as &[&str],
            &names as &[Option<&str>]
        )
        .execute(&mut *transaction)
        .await
        .map_err(store_error)?;
        let unheld = sqlx::query_scalar!(
            r#"SELECT DISTINCT declared.name AS "name!"
               FROM unnest($1::text[]) AS declared (name)
               WHERE declared.name IS NOT NULL
                 AND NOT EXISTS (SELECT 1 FROM principal WHERE principal.name = declared.name)
               ORDER BY 1"#,
            &names as &[Option<&str>]
        )
        .fetch_all(&mut *transaction)
        .await
        .map_err(store_error)?;
        transaction.commit().await.map_err(store_error)?;
        Ok(unheld)
    }

    async fn declare_install(
        &self,
        declared: &[(Action, String)],
    ) -> Result<InstallGrantChanges, IdentityStoreError> {
        let mut transaction = self.pool.begin().await.map_err(store_error)?;
        let mut changes = InstallGrantChanges::default();
        for action in [Action::Administer, Action::SetPolicy] {
            let names: Vec<&str> = declared
                .iter()
                .filter(|(declared, _)| *declared == action)
                .map(|(_, name)| name.as_str())
                .collect();
            let taken_back = sqlx::query!(
                r#"WITH taken_back AS (
                       DELETE FROM permission_grant
                       WHERE repository IS NULL AND action = $1 AND is_taken_back_when_undeclared
                         AND principal_id NOT IN (SELECT id FROM principal
                                                  WHERE name = ANY($2)
                                                    AND kind = 'person' AND state = 'active')
                       RETURNING principal_id
                   )
                   SELECT principal.id AS "principal!", principal.name AS "name!"
                   FROM taken_back JOIN principal ON principal.id = taken_back.principal_id
                   ORDER BY principal.name"#,
                action.code(),
                &names as &[&str]
            )
            .fetch_all(&mut *transaction)
            .await
            .map_err(store_error)?;
            let given = sqlx::query!(
                r#"WITH given AS (
                       INSERT INTO permission_grant
                         (principal_id, action, repository, is_taken_back_when_undeclared)
                       SELECT id, $1, NULL, true FROM principal
                       WHERE name = ANY($2) AND kind = 'person' AND state = 'active'
                       ON CONFLICT (principal_id, action, COALESCE(repository, '00000000-0000-0000-0000-000000000000'))
                       DO NOTHING
                       RETURNING principal_id
                   )
                   SELECT principal.id AS "principal!", principal.name AS "name!"
                   FROM given JOIN principal ON principal.id = given.principal_id
                   ORDER BY principal.name"#,
                action.code(),
                &names as &[&str]
            )
            .fetch_all(&mut *transaction)
            .await
            .map_err(store_error)?;
            changes
                .taken_back
                .extend(taken_back.into_iter().map(|row| InstallGrantChange {
                    action,
                    principal: PrincipalId::from_uuid(row.principal),
                    name: row.name,
                }));
            changes
                .given
                .extend(given.into_iter().map(|row| InstallGrantChange {
                    action,
                    principal: PrincipalId::from_uuid(row.principal),
                    name: row.name,
                }));
        }
        let names: Vec<&str> = declared.iter().map(|(_, name)| name.as_str()).collect();
        changes.unheld = sqlx::query_scalar!(
            r#"SELECT DISTINCT declared.name AS "name!"
               FROM unnest($1::text[]) AS declared (name)
               WHERE NOT EXISTS (SELECT 1 FROM principal
                                 WHERE principal.name = declared.name
                                   AND principal.kind = 'person'
                                   AND principal.state = 'active')
               ORDER BY 1"#,
            &names as &[&str]
        )
        .fetch_all(&mut *transaction)
        .await
        .map_err(store_error)?;
        transaction.commit().await.map_err(store_error)?;
        Ok(changes)
    }

    async fn forget_awaited_beyond(
        &self,
        declared: &[uuid::Uuid],
    ) -> Result<(), IdentityStoreError> {
        sqlx::query!(
            "DELETE FROM awaited_grant WHERE repository <> ALL($1)",
            declared
        )
        .execute(&self.pool)
        .await
        .map_err(store_error)?;
        Ok(())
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
