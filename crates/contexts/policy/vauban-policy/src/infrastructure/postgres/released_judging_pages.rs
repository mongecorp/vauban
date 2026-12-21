//! The walk over the released artefacts, kept in PostgreSQL, its next page asked for through the
//! outbox.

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
    async fn start(&self) -> Result<ReleasedJudging, RejudgingError> {
        let walk = sqlx::query_scalar!(
            "UPDATE released_judging_walk
             SET walk = walk + 1, judged_up_to_repository = NULL, judged_up_to_digest = NULL
             RETURNING walk"
        )
        .fetch_one(&self.pool)
        .await
        .map_err(unavailable)?;
        Ok(ReleasedJudging { walk, after: None })
    }

    async fn is_due(&self, page: &ReleasedJudging) -> Result<bool, RejudgingError> {
        let (repository, digest) = judged_up_to(page);
        sqlx::query_scalar!(
            r#"SELECT EXISTS (
                 SELECT 1 FROM released_judging_walk
                 WHERE walk = $1
                   AND judged_up_to_repository IS NOT DISTINCT FROM $2
                   AND judged_up_to_digest IS NOT DISTINCT FROM $3
               ) AS "is_due!""#,
            page.walk,
            repository,
            digest,
        )
        .fetch_one(&self.pool)
        .await
        .map_err(unavailable)
    }

    async fn judged(
        &self,
        page: &ReleasedJudging,
        next: &ReleasedJudging,
        is_last: bool,
    ) -> Result<(), RejudgingError> {
        let (repository, digest) = judged_up_to(page);
        let (next_repository, next_digest) = judged_up_to(next);
        let mut transaction = self.pool.begin().await.map_err(unavailable)?;
        let advanced = sqlx::query!(
            "UPDATE released_judging_walk
             SET judged_up_to_repository = $4, judged_up_to_digest = $5
             WHERE walk = $1
               AND judged_up_to_repository IS NOT DISTINCT FROM $2
               AND judged_up_to_digest IS NOT DISTINCT FROM $3",
            page.walk,
            repository,
            digest,
            next_repository,
            next_digest,
        )
        .execute(&mut *transaction)
        .await
        .map_err(unavailable)?
        .rows_affected();
        if advanced == 1 && !is_last {
            vauban_outbox::enqueue(&mut transaction, RELEASED_JUDGING, next)
                .await
                .map_err(unavailable)?;
        }
        transaction.commit().await.map_err(unavailable)
    }
}

fn judged_up_to(page: &ReleasedJudging) -> (Option<&str>, Option<&str>) {
    page.after.as_ref().map_or((None, None), |after| {
        (Some(after.repository.as_str()), Some(after.digest.as_str()))
    })
}

fn unavailable(error: impl std::error::Error + Send + Sync + 'static) -> RejudgingError {
    RejudgingError(Box::new(error))
}
