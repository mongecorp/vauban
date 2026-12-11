//! The next page of judging a repository that began enforcing policy, asked for through the outbox.

use sqlx::PgPool;
use vauban_policy_contract::{ENFORCED_REPOSITORY_JUDGING, EnforcedRepositoryJudging};

use crate::application::RejudgingError;
use crate::application::port::EnforcedRepositoryPages;

pub struct PostgresEnforcedRepositoryPages {
    pool: PgPool,
}

impl PostgresEnforcedRepositoryPages {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

impl EnforcedRepositoryPages for PostgresEnforcedRepositoryPages {
    async fn continue_after(&self, next: &EnforcedRepositoryJudging) -> Result<(), RejudgingError> {
        let mut connection = self.pool.acquire().await.map_err(unavailable)?;
        vauban_outbox::enqueue(&mut connection, ENFORCED_REPOSITORY_JUDGING, next)
            .await
            .map_err(unavailable)
    }
}

fn unavailable(error: impl std::error::Error + Send + Sync + 'static) -> RejudgingError {
    RejudgingError(Box::new(error))
}
