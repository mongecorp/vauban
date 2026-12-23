use sqlx::PgPool;
use vauban_identity_contract::PrincipalId;
use vauban_policy_contract::DenialReference;

use crate::application::port::{RefusalsMet, RefusalsMetUnavailable};

/// The meetings forgotten in one statement, so that none holds its rows long.
const FORGOTTEN_AT_A_TIME: i64 = 10_000;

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

    async fn forget_met_past_retention(&self, months: u16) -> Result<u64, RefusalsMetUnavailable> {
        let mut forgotten = 0;
        loop {
            let removed = sqlx::query!(
                "DELETE FROM pull_refusal_met WHERE ctid = ANY (ARRAY(
                     SELECT ctid FROM pull_refusal_met
                     WHERE met_at < date_trunc('month', now()) - make_interval(months => $1)
                     LIMIT $2))",
                i32::from(months),
                FORGOTTEN_AT_A_TIME,
            )
            .execute(&self.pool)
            .await
            .map_err(unavailable)?
            .rows_affected();
            forgotten += removed;
            if removed < FORGOTTEN_AT_A_TIME as u64 {
                return Ok(forgotten);
            }
        }
    }
}

fn unavailable(error: sqlx::Error) -> RefusalsMetUnavailable {
    RefusalsMetUnavailable(Box::new(error))
}
