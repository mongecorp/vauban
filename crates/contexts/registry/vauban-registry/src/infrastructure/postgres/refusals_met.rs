use sqlx::PgPool;
use vauban_identity_contract::PrincipalId;
use vauban_policy_contract::DenialReference;

use crate::application::port::{RefusalsMet, RefusalsMetUnavailable};

pub struct PostgresRefusalsMet {
    pool: PgPool,
}

impl PostgresRefusalsMet {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

impl RefusalsMet for PostgresRefusalsMet {
    async fn first_met(
        &self,
        reader: PrincipalId,
        refusal: &DenialReference,
    ) -> Result<bool, RefusalsMetUnavailable> {
        let marked = sqlx::query!(
            "INSERT INTO pull_refusal_met (reader, refusal) VALUES ($1, $2)
             ON CONFLICT (reader, refusal) DO NOTHING",
            reader.as_uuid(),
            refusal.as_str(),
        )
        .execute(&self.pool)
        .await
        .map_err(unavailable)?;
        Ok(marked.rows_affected() == 1)
    }

    async fn forget(
        &self,
        reader: PrincipalId,
        refusal: &DenialReference,
    ) -> Result<(), RefusalsMetUnavailable> {
        sqlx::query!(
            "DELETE FROM pull_refusal_met WHERE reader = $1 AND refusal = $2",
            reader.as_uuid(),
            refusal.as_str(),
        )
        .execute(&self.pool)
        .await
        .map_err(unavailable)?;
        Ok(())
    }
}

fn unavailable(error: sqlx::Error) -> RefusalsMetUnavailable {
    RefusalsMetUnavailable(Box::new(error))
}
