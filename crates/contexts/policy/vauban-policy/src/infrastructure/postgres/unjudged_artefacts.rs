//! The artefacts a re-judging could not judge, left in the outbox: its retries judge them later.

use sqlx::PgPool;
use vauban_policy_contract::{ARTEFACTS_UNJUDGED, ArtefactsUnjudged};

use crate::application::RejudgingError;
use crate::application::port::UnjudgedArtefacts;

pub struct PostgresUnjudgedArtefacts {
    pool: PgPool,
}

impl PostgresUnjudgedArtefacts {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

impl UnjudgedArtefacts for PostgresUnjudgedArtefacts {
    async fn judge_later(&self, artefacts: &[String]) -> Result<(), RejudgingError> {
        let unjudged = ArtefactsUnjudged {
            artefacts: artefacts.to_vec(),
        };
        let mut connection = self.pool.acquire().await.map_err(unavailable)?;
        vauban_outbox::enqueue(&mut connection, ARTEFACTS_UNJUDGED, &unjudged)
            .await
            .map_err(unavailable)
    }
}

fn unavailable(error: impl std::error::Error + Send + Sync + 'static) -> RejudgingError {
    RejudgingError(Box::new(error))
}
