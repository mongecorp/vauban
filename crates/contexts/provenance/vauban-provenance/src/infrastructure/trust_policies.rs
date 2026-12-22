//! Each repository's trust policy in PostgreSQL: every version declared is kept, and the highest
//! is in force.

use sqlx::PgPool;
use sqlx::types::Json;
use uuid::Uuid;

use crate::application::port::{TrustPolicies, TrustPoliciesError};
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

    async fn keep(&self, policy: &TrustPolicy) -> Result<(), TrustPoliciesError> {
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
        .execute(&self.pool)
        .await;
        match kept {
            Ok(kept) if kept.rows_affected() == 1 => Ok(()),
            Ok(_) => Err(TrustPoliciesError::Superseded),
            Err(sqlx::Error::Database(error)) if error.code().as_deref() == Some(VERSION_TAKEN) => {
                Err(TrustPoliciesError::Superseded)
            }
            Err(error) => Err(unavailable(error)),
        }
    }
}
