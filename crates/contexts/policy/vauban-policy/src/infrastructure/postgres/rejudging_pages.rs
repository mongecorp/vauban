//! The next page of a re-judging, asked for through the outbox.

use sqlx::PgPool;
use vauban_policy_contract::{VERDICT_INPUTS_CHANGED, VerdictInputsChanged};

use crate::application::RejudgingError;
use crate::application::port::RejudgingPages;

pub struct PostgresRejudgingPages {
    pool: PgPool,
}

impl PostgresRejudgingPages {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

impl RejudgingPages for PostgresRejudgingPages {
    async fn continue_after(&self, next: &VerdictInputsChanged) -> Result<(), RejudgingError> {
        let mut connection = self.pool.acquire().await.map_err(unavailable)?;
        vauban_outbox::enqueue(&mut connection, VERDICT_INPUTS_CHANGED, next)
            .await
            .map_err(unavailable)
    }
}

fn unavailable(error: impl std::error::Error + Send + Sync + 'static) -> RejudgingError {
    RejudgingError(Box::new(error))
}
