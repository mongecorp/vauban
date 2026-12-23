use sqlx::PgPool;
use vauban_policy_contract::ARTEFACTS_UNJUDGED;

use crate::application::RejudgingError;
use crate::application::port::ExpiredVerdicts;

pub struct PostgresExpiredVerdicts {
    pool: PgPool,
    judged_by: &'static str,
}

impl PostgresExpiredVerdicts {
    /// The verdicts that the outbox's subscriber `judged_by` judges again once ended.
    pub fn new(pool: PgPool, judged_by: &'static str) -> Self {
        Self { pool, judged_by }
    }
}

impl ExpiredVerdicts for PostgresExpiredVerdicts {
    async fn are_awaited(&self) -> Result<bool, RejudgingError> {
        let topics = [ARTEFACTS_UNJUDGED.to_owned()];
        let backlog = vauban_outbox::backlog(&self.pool, self.judged_by, &topics)
            .await
            .map_err(|error| RejudgingError(Box::new(error)))?;
        Ok(backlog.depth > 0)
    }

    async fn end_those_of_unknown_end(&self) -> Result<u64, RejudgingError> {
        let ended = sqlx::query!(
            "UPDATE verdict SET valid_until = now()
              WHERE NOT is_end_known AND (valid_until IS NULL OR valid_until > now())
                AND policy_version = (SELECT coalesce(max(version), 0) FROM policy)
                AND waiver_set_version = (SELECT coalesce(max(version), 0) FROM waiver_set)",
        )
        .execute(&self.pool)
        .await
        .map_err(|error| RejudgingError(Box::new(error)))?;
        Ok(ended.rows_affected())
    }

    /// Under the policy and the waivers in force alone: a change to either judges again by itself.
    /// One that still holds hides an ended one only where it was kept since.
    async fn expired(&self, left_alone: &[String]) -> Result<Vec<String>, RejudgingError> {
        sqlx::query_scalar!(
            "SELECT DISTINCT v.artefact_digest
               FROM verdict v
              WHERE v.valid_until <= now()
                AND v.policy_version = (SELECT coalesce(max(version), 0) FROM policy)
                AND v.waiver_set_version = (SELECT coalesce(max(version), 0) FROM waiver_set)
                AND NOT EXISTS (SELECT 1 FROM denial d
                                 WHERE d.ref = v.denial_ref AND d.rule = ANY($1))
                AND NOT EXISTS (SELECT 1 FROM verdict holding
                                 WHERE holding.repository = v.repository
                                   AND holding.artefact_digest = v.artefact_digest
                                   AND holding.policy_version = v.policy_version
                                   AND holding.waiver_set_version = v.waiver_set_version
                                   AND holding.kept_at >= v.kept_at
                                   AND (holding.valid_until IS NULL
                                        OR holding.valid_until > now()))
              ORDER BY v.artefact_digest",
            left_alone,
        )
        .fetch_all(&self.pool)
        .await
        .map_err(|error| RejudgingError(Box::new(error)))
    }
}
