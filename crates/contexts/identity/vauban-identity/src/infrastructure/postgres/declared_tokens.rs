use sqlx::{PgConnection, PgPool};
use vauban_identity_contract::PrincipalId;

use super::store_error;
use super::tokens::at;
use crate::application::{
    DeclaredTokens, FormerToken, IdentityStoreError, Taken, TakenToken, Taking,
};
use crate::domain::{LONGEST_TOKEN_LIFETIME, PrincipalName, TokenHash};

/// How long a token no longer declared is accepted, so that a cluster moves to the next one without
/// a failed pull.
const FORMER_TOKEN_HOURS: i32 = 24;

#[derive(Clone)]
pub struct PostgresDeclaredTokens {
    pool: PgPool,
}

impl PostgresDeclaredTokens {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

fn stored(name: &str) -> Result<PrincipalName, IdentityStoreError> {
    name.parse()
        .map_err(|_| IdentityStoreError(format!("a stored name is invalid: {name}")))
}

impl DeclaredTokens for PostgresDeclaredTokens {
    async fn owner_of(
        &self,
        token: &TokenHash,
    ) -> Result<Option<PrincipalName>, IdentityStoreError> {
        sqlx::query_scalar!(
            "SELECT principal.name FROM token JOIN principal ON principal.id = token.owner_id
             WHERE token.secret_hash = $1",
            &token.0[..]
        )
        .fetch_optional(&self.pool)
        .await
        .map_err(store_error)?
        .map(|name| stored(&name))
        .transpose()
    }

    async fn take(
        &self,
        account: &PrincipalName,
        token: &TokenHash,
    ) -> Result<Taking, IdentityStoreError> {
        let mut transaction = self.pool.begin().await.map_err(store_error)?;
        let owner = sqlx::query_scalar!(
            "SELECT id FROM principal
             WHERE name = $1 AND kind = 'service' AND state = 'active' FOR SHARE",
            account.to_string()
        )
        .fetch_one(&mut *transaction)
        .await
        .map_err(store_error)?;
        let known = sqlx::query!(
            r#"SELECT id, is_declared, revoked_at IS NOT NULL AS "is_revoked!",
                      first_expires_at IS NOT NULL AS "is_replaced!",
                      expires_at <= now() AS "has_ended!",
                      EXTRACT(EPOCH FROM coalesce(first_expires_at, expires_at))::float8 AS "expires!"
               FROM token WHERE secret_hash = $1 AND owner_id = $2 FOR UPDATE"#,
            &token.0[..],
            owner
        )
        .fetch_optional(&mut *transaction)
        .await
        .map_err(store_error)?;
        let (id, how, expires) = match known {
            None => {
                let (id, expires) = received(&mut transaction, owner, token).await?;
                (id, Taken::Received, expires)
            }
            Some(known) if known.is_revoked => {
                return Ok(Taking::Revoked {
                    token: known.id,
                    owner: PrincipalId::from_uuid(owner),
                });
            }
            Some(known) if known.has_ended => return Ok(Taking::Ended),
            Some(known) => {
                let how = match (known.is_declared, known.is_replaced) {
                    (false, _) => Taken::TakenOver,
                    (true, true) => Taken::Restored,
                    (true, false) => Taken::Unchanged,
                };
                sqlx::query!(
                    "UPDATE token SET is_declared = true, first_expires_at = NULL,
                            expires_at = coalesce(first_expires_at, expires_at)
                     WHERE id = $1",
                    known.id
                )
                .execute(&mut *transaction)
                .await
                .map_err(store_error)?;
                (known.id, how, known.expires)
            }
        };
        let replaced = let_go(&mut transaction, &[account.to_string()], Some(id)).await?;
        transaction.commit().await.map_err(store_error)?;
        Ok(Taking::Taken(TakenToken {
            token: id,
            owner: PrincipalId::from_uuid(owner),
            ends_at: at(expires),
            how,
            replaced: replaced.into_iter().next(),
        }))
    }

    async fn let_go(
        &self,
        accounts: &[PrincipalName],
    ) -> Result<Vec<FormerToken>, IdentityStoreError> {
        let names: Vec<String> = accounts.iter().map(ToString::to_string).collect();
        let mut connection = self.pool.acquire().await.map_err(store_error)?;
        let_go(&mut connection, &names, None).await
    }
}

/// Keeps a token received now for a year, reaching everything its owner may do, under a name of its
/// own.
async fn received(
    connection: &mut PgConnection,
    owner: uuid::Uuid,
    token: &TokenHash,
) -> Result<(uuid::Uuid, f64), IdentityStoreError> {
    let row = sqlx::query!(
        r#"INSERT INTO token (id, owner_id, name, kind, secret_hash, expires_at, is_declared)
           SELECT $1, $2, 'declared-' || coalesce(max(substring(name FROM '^declared-(\d{1,9})$')::bigint), 0) + 1,
                  'service', $3, now() + make_interval(secs => $4::bigint), true
           FROM token WHERE owner_id = $2
           RETURNING id, EXTRACT(EPOCH FROM expires_at)::float8 AS "expires!""#,
        uuid::Uuid::now_v7(),
        owner,
        &token.0[..],
        i64::try_from(LONGEST_TOKEN_LIFETIME.as_secs()).unwrap_or(i64::MAX)
    )
    .fetch_one(connection)
    .await
    .map_err(store_error)?;
    Ok((row.id, row.expires))
}

/// Gives the declared token of each of `accounts` but `kept` a last while.
async fn let_go(
    connection: &mut PgConnection,
    accounts: &[String],
    kept: Option<uuid::Uuid>,
) -> Result<Vec<FormerToken>, IdentityStoreError> {
    let former = sqlx::query!(
        r#"UPDATE token SET first_expires_at = token.expires_at,
                  expires_at = least(token.expires_at, now() + make_interval(hours => $3))
           FROM principal
           WHERE principal.id = token.owner_id AND principal.name = ANY($1)
             AND token.is_declared AND token.first_expires_at IS NULL AND token.revoked_at IS NULL
             AND token.expires_at > now() AND token.id IS DISTINCT FROM $2
           RETURNING token.id, token.owner_id, principal.name,
                     EXTRACT(EPOCH FROM token.expires_at)::float8 AS "until!""#,
        accounts,
        kept,
        FORMER_TOKEN_HOURS
    )
    .fetch_all(connection)
    .await
    .map_err(store_error)?;
    former
        .into_iter()
        .map(|row| {
            Ok(FormerToken {
                token: row.id,
                owner: PrincipalId::from_uuid(row.owner_id),
                account: stored(&row.name)?,
                accepted_until: at(row.until),
            })
        })
        .collect()
}
