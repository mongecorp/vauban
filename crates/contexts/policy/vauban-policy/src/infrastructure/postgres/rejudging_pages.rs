//! The next page of a re-judging, asked for through the outbox on the topic it continues.

use sqlx::PgPool;
use vauban_policy_contract::VerdictInputsChanged;

use crate::application::RejudgingError;
use crate::application::port::RejudgingPages;

pub struct PostgresRejudgingPages {
    pool: PgPool,
    topic: &'static str,
}

impl PostgresRejudgingPages {
    pub fn new(pool: PgPool, topic: &'static str) -> Self {
        Self { pool, topic }
    }
}

impl RejudgingPages for PostgresRejudgingPages {
    async fn continue_after(&self, next: &VerdictInputsChanged) -> Result<(), RejudgingError> {
        let mut connection = self.pool.acquire().await.map_err(unavailable)?;
        vauban_outbox::enqueue(&mut connection, self.topic, next)
            .await
            .map_err(unavailable)
    }
}

fn unavailable(error: impl std::error::Error + Send + Sync + 'static) -> RejudgingError {
    RejudgingError(Box::new(error))
}
