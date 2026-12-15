//! The next page of judging the released artefacts, asked for through the outbox.

use sqlx::PgPool;
use vauban_policy_contract::{RELEASED_JUDGING, ReleasedJudging};

use crate::application::RejudgingError;
use crate::application::port::ReleasedJudgingPages;

pub struct PostgresReleasedJudgingPages {
    pool: PgPool,
}

impl PostgresReleasedJudgingPages {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

impl ReleasedJudgingPages for PostgresReleasedJudgingPages {
    async fn continue_after(&self, next: &ReleasedJudging) -> Result<(), RejudgingError> {
        let mut connection = self.pool.acquire().await.map_err(unavailable)?;
        vauban_outbox::enqueue(&mut connection, RELEASED_JUDGING, next)
            .await
            .map_err(unavailable)
    }
}

fn unavailable(error: impl std::error::Error + Send + Sync + 'static) -> RejudgingError {
    RejudgingError(Box::new(error))
}
