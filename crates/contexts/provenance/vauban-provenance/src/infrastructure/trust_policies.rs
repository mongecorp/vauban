//! Each repository's trust policy in PostgreSQL: every version declared is kept, and the highest
//! is in force.

use sqlx::PgPool;
use sqlx::types::Json;
use uuid::Uuid;

use crate::application::port::{TrustPolicies, TrustPoliciesError};
use crate::contract::{REPOSITORY_TRUST_CHANGED, RepositoryTrustChanged};
use crate::domain::{Signer, TrustPolicy};

/// The unique violation a version already taken raises.
const VERSION_TAKEN: &str = "23505";

pub struct PostgresTrustPolicies {
    pool: PgPool,
}

impl PostgresTrustPolicies {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

fn unavailable(error: sqlx::Error) -> TrustPoliciesError {
    TrustPoliciesError::Unavailable(Box::new(error))
}

impl TrustPolicies for PostgresTrustPolicies {
    async fn current(&self, repository: Uuid) -> Result<TrustPolicy, TrustPoliciesError> {
        let in_force = sqlx::query!(
            r#"SELECT version, signers AS "signers: Json<Vec<Signer>>", keys
               FROM trust_policy WHERE repository = $1
               ORDER BY version DESC LIMIT 1"#,
            repository,
        )
        .fetch_optional(&self.pool)
        .await
        .map_err(unavailable)?;
        Ok(in_force.map_or_else(
            || TrustPolicy::none(repository),
            |row| TrustPolicy {
                repository,
                version: row.version,
                signers: row.signers.0,
                keys: row.keys,
            },
        ))
    }

    async fn keep(&self, policy: &TrustPolicy, repository: &str) -> Result<(), TrustPoliciesError> {
        let mut transaction = self.pool.begin().await.map_err(unavailable)?;
        let kept = sqlx::query!(
            "INSERT INTO trust_policy (repository, version, signers, keys)
             SELECT $1, $2, $3, $4
             WHERE $2 = 1 + (SELECT coalesce(max(version), 0)
                             FROM trust_policy WHERE repository = $1)",
            policy.repository,
            policy.version,
            Json(&policy.signers) as _,
            &policy.keys,
        )
        .execute(&mut *transaction)
        .await;
        match kept {
            Ok(kept) if kept.rows_affected() == 1 => {}
            Ok(_) => return Err(TrustPoliciesError::Superseded),
            Err(sqlx::Error::Database(error)) if error.code().as_deref() == Some(VERSION_TAKEN) => {
                return Err(TrustPoliciesError::Superseded);
            }
            Err(error) => return Err(unavailable(error)),
        }
        let changed = RepositoryTrustChanged {
            repository: repository.to_owned(),
        };
        vauban_outbox::enqueue(&mut transaction, REPOSITORY_TRUST_CHANGED, &changed)
            .await
            .map_err(|error| TrustPoliciesError::Unavailable(Box::new(error)))?;
        transaction.commit().await.map_err(unavailable)
    }
}
