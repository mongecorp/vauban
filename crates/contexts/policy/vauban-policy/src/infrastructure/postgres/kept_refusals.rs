use sqlx::PgPool;
use time::OffsetDateTime;
use vauban_registry::contract::Holding;

use crate::application::RejudgingError;
use crate::application::port::KeptRefusals;

pub struct PostgresKeptRefusals {
    pool: PgPool,
}

impl PostgresKeptRefusals {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

impl KeptRefusals for PostgresKeptRefusals {
    async fn end_those_before_the_push(&self, holdings: &[Holding]) -> Result<u64, RejudgingError> {
        let (repositories, digests): (Vec<String>, Vec<String>) = holdings
            .iter()
            .map(|holding| (holding.repository.clone(), holding.digest.to_string()))
            .unzip();
        let pushed_at: Vec<OffsetDateTime> =
            holdings.iter().map(|holding| holding.pushed_at).collect();
        let ended = sqlx::query!(
            "UPDATE verdict v SET valid_until = now()
               FROM unnest($1::text[], $2::text[], $3::timestamptz[])
                    AS held (repository, digest, pushed_at), denial d
              WHERE v.repository = held.repository AND v.artefact_digest = held.digest
                AND d.ref = v.denial_ref AND d.created_at < held.pushed_at
                AND (v.valid_until IS NULL OR v.valid_until > now())",
            &repositories,
            &digests,
            &pushed_at,
        )
        .execute(&self.pool)
        .await
        .map_err(|error| RejudgingError(Box::new(error)))?;
        Ok(ended.rows_affected())
    }
}
