//! The install's policy kept in PostgreSQL, one row per version.

use sqlx::PgPool;
use vauban_policy_contract::{ChangedInput, VERDICT_INPUTS_CHANGED, VerdictInputsChanged};

use crate::application::port::{Policies, PoliciesError};
use crate::contract::{PolicyState, PolicyStateUnavailable};
use crate::domain::Policy;

const UNIQUE_VIOLATION: &str = "23505";

pub struct PostgresPolicies {
    pool: PgPool,
}

impl PostgresPolicies {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

impl Policies for PostgresPolicies {
    async fn current(&self) -> Result<(i64, Policy), PoliciesError> {
        let kept = sqlx::query!("SELECT version, text FROM policy ORDER BY version DESC LIMIT 1")
            .fetch_optional(&self.pool)
            .await
            .map_err(unavailable)?;
        let Some(kept) = kept else {
            return Ok((0, Policy::default()));
        };
        let policy = Policy::from_kept_text(&kept.text).map_err(unavailable)?;
        Ok((kept.version, policy))
    }

    async fn current_version(&self) -> Result<i64, PoliciesError> {
        let version = sqlx::query_scalar!("SELECT max(version) FROM policy")
            .fetch_one(&self.pool)
            .await
            .map_err(unavailable)?;
        Ok(version.unwrap_or(0))
    }

    async fn supersede(&self, superseded: i64, policy: &Policy) -> Result<i64, PoliciesError> {
        let version = superseded + 1;
        let mut transaction = self.pool.begin().await.map_err(unavailable)?;
        let inserted = sqlx::query!(
            "INSERT INTO policy (version, text) VALUES ($1, $2)",
            version,
            policy.to_text(),
        )
        .execute(&mut *transaction)
        .await;
        match inserted {
            Ok(_) => {}
            Err(sqlx::Error::Database(error))
                if error.code().as_deref() == Some(UNIQUE_VIOLATION) =>
            {
                return Err(PoliciesError::Superseded);
            }
            Err(error) => return Err(unavailable(error)),
        }
        vauban_outbox::enqueue(
            &mut transaction,
            VERDICT_INPUTS_CHANGED,
            &VerdictInputsChanged {
                input: ChangedInput::Policy,
                version,
                after: None,
            },
        )
        .await
        .map_err(unavailable)?;
        transaction.commit().await.map_err(unavailable)?;
        Ok(version)
    }
}

fn unavailable(error: impl std::error::Error + Send + Sync + 'static) -> PoliciesError {
    PoliciesError::Unavailable(Box::new(error))
}

impl PolicyState for PostgresPolicies {
    async fn is_policy_set(&self) -> Result<bool, PolicyStateUnavailable> {
        let version = self
            .current_version()
            .await
            .map_err(|error| PolicyStateUnavailable(Box::new(error)))?;
        Ok(version > 0)
    }
}
