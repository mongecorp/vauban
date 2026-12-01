use std::time::{Duration, SystemTime};

use sqlx::PgPool;
use vauban_identity_contract::{PrincipalId, Resource};

use super::store_error;
use crate::application::{HeldToken, IdentityStoreError, LiveToken, Tokens};
use crate::domain::{TokenHash, TokenScope, TokenTerms};
use crate::infrastructure::action_codes::{action_from_code, kind_code, kind_from_code};

#[derive(Clone)]
pub struct PostgresTokens {
    pool: PgPool,
}

impl PostgresTokens {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

const UNIQUE_VIOLATION: &str = "23505";

fn at(seconds: f64) -> SystemTime {
    SystemTime::UNIX_EPOCH + Duration::from_secs_f64(seconds.max(0.0))
}

impl Tokens for PostgresTokens {
    async fn mint(
        &self,
        terms: &TokenTerms,
        secret: &TokenHash,
    ) -> Result<Option<HeldToken>, IdentityStoreError> {
        let id = uuid::Uuid::now_v7();
        let mut transaction = self.pool.begin().await.map_err(store_error)?;
        let inserted = sqlx::query_scalar!(
            r#"INSERT INTO token (id, owner_id, name, kind, secret_hash, expires_at)
               VALUES ($1, $2, $3, $4, $5, now() + make_interval(secs => $6::bigint))
               RETURNING EXTRACT(EPOCH FROM expires_at)::float8 AS "expires!""#,
            id,
            terms.owner.as_uuid(),
            terms.name.to_string(),
            kind_code(terms.kind),
            &secret.0[..],
            i64::try_from(terms.lifetime.as_secs()).unwrap_or(i64::MAX)
        )
        .fetch_one(&mut *transaction)
        .await;
        let expires = match inserted {
            Ok(expires) => expires,
            Err(sqlx::Error::Database(error))
                if error.code().as_deref() == Some(UNIQUE_VIOLATION) =>
            {
                return Ok(None);
            }
            Err(error) => return Err(store_error(error)),
        };
        if let TokenScope::Only(pairs) = &terms.scope {
            for (resource, action) in pairs {
                sqlx::query!(
                    "INSERT INTO token_scope (token_id, repository, action) VALUES ($1, $2, $3)",
                    id,
                    resource.repository_id(),
                    action.code()
                )
                .execute(&mut *transaction)
                .await
                .map_err(store_error)?;
            }
        }
        transaction.commit().await.map_err(store_error)?;
        Ok(Some(HeldToken {
            id,
            name: terms.name.clone(),
            kind: terms.kind,
            scope: terms.scope.clone(),
            expires_at: at(expires),
            revoked_at: None,
        }))
    }

    async fn owned_by(&self, owner: PrincipalId) -> Result<Vec<HeldToken>, IdentityStoreError> {
        let rows = sqlx::query!(
            r#"SELECT token.id, token.name, token.kind,
                      EXTRACT(EPOCH FROM token.expires_at)::float8 AS "expires!",
                      EXTRACT(EPOCH FROM token.revoked_at)::float8 AS revoked,
                      array_remove(array_agg(token_scope.repository), NULL) AS "repositories!",
                      array_remove(array_agg(token_scope.action), NULL) AS "actions!"
               FROM token LEFT JOIN token_scope ON token_scope.token_id = token.id
               WHERE token.owner_id = $1
               GROUP BY token.id
               ORDER BY token.created_at DESC"#,
            owner.as_uuid()
        )
        .fetch_all(&self.pool)
        .await
        .map_err(store_error)?;
        rows.into_iter()
            .map(|row| {
                Ok(HeldToken {
                    id: row.id,
                    name: row.name.parse().map_err(|_| {
                        IdentityStoreError(format!("a stored token name is invalid: {}", row.id))
                    })?,
                    kind: kind_from_code(&row.kind)?,
                    scope: scope_of(&row.repositories, &row.actions)?,
                    expires_at: at(row.expires),
                    revoked_at: row.revoked.map(at),
                })
            })
            .collect()
    }

    async fn revoke(
        &self,
        owner: PrincipalId,
        token: uuid::Uuid,
    ) -> Result<bool, IdentityStoreError> {
        let revoked = sqlx::query!(
            "UPDATE token SET revoked_at = now()
             WHERE id = $1 AND owner_id = $2 AND revoked_at IS NULL",
            token,
            owner.as_uuid()
        )
        .execute(&self.pool)
        .await
        .map_err(store_error)?;
        Ok(revoked.rows_affected() == 1)
    }

    async fn live_by_secret(
        &self,
        secret: &TokenHash,
    ) -> Result<Option<LiveToken>, IdentityStoreError> {
        let row = sqlx::query!(
            r#"SELECT token.id, token.owner_id, principal.name AS owner_name,
                      array_remove(array_agg(token_scope.repository), NULL) AS "repositories!",
                      array_remove(array_agg(token_scope.action), NULL) AS "actions!"
               FROM token
               JOIN principal ON principal.id = token.owner_id
               LEFT JOIN token_scope ON token_scope.token_id = token.id
               WHERE token.secret_hash = $1 AND token.revoked_at IS NULL AND token.expires_at > now()
               GROUP BY token.id, principal.name"#,
            &secret.0[..]
        )
        .fetch_optional(&self.pool)
        .await
        .map_err(store_error)?;
        row.map(|row| {
            live(
                row.id,
                row.owner_id,
                &row.owner_name,
                &row.repositories,
                &row.actions,
            )
        })
        .transpose()
    }

    async fn live(&self, token: uuid::Uuid) -> Result<Option<LiveToken>, IdentityStoreError> {
        let row = sqlx::query!(
            r#"SELECT token.id, token.owner_id, principal.name AS owner_name,
                      array_remove(array_agg(token_scope.repository), NULL) AS "repositories!",
                      array_remove(array_agg(token_scope.action), NULL) AS "actions!"
               FROM token
               JOIN principal ON principal.id = token.owner_id
               LEFT JOIN token_scope ON token_scope.token_id = token.id
               WHERE token.id = $1 AND token.revoked_at IS NULL AND token.expires_at > now()
               GROUP BY token.id, principal.name"#,
            token
        )
        .fetch_optional(&self.pool)
        .await
        .map_err(store_error)?;
        row.map(|row| {
            live(
                row.id,
                row.owner_id,
                &row.owner_name,
                &row.repositories,
                &row.actions,
            )
        })
        .transpose()
    }
}

fn scope_of(
    repositories: &[uuid::Uuid],
    actions: &[String],
) -> Result<TokenScope, IdentityStoreError> {
    let pairs = repositories
        .iter()
        .zip(actions)
        .map(|(repository, action)| {
            Ok((Resource::repository(*repository), action_from_code(action)?))
        })
        .collect::<Result<Vec<_>, IdentityStoreError>>()?;
    Ok(if pairs.is_empty() {
        TokenScope::Everything
    } else {
        TokenScope::Only(pairs)
    })
}

fn live(
    id: uuid::Uuid,
    owner: uuid::Uuid,
    owner_name: &str,
    repositories: &[uuid::Uuid],
    actions: &[String],
) -> Result<LiveToken, IdentityStoreError> {
    Ok(LiveToken {
        id,
        owner: PrincipalId::from_uuid(owner),
        owner_name: owner_name.parse().map_err(|_| {
            IdentityStoreError(format!("a stored principal name is invalid: {owner}"))
        })?,
        scope: scope_of(repositories, actions)?,
    })
}
