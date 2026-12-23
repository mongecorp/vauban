//! The scoring of the advisories not scored yet, as the role that may ask for the
//! findings to be rebuilt; queries are checked at run time, since the compile-time checker connects
//! as the app role.

use sqlx::PgPool;

use crate::application::port::{
    AdvisoryReference, AdvisoryScoring, MatchingError, UnscoredAdvisory,
};
use crate::contract::BaseScore;

pub struct PostgresAdvisoryScoring {
    pool: PgPool,
}

impl PostgresAdvisoryScoring {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

impl AdvisoryScoring for PostgresAdvisoryScoring {
    async fn requested(&self) -> Result<Option<i64>, MatchingError> {
        sqlx::query_scalar("SELECT max(id) FROM advisory_scoring WHERE scored_at IS NULL")
            .fetch_one(&self.pool)
            .await
            .map_err(unavailable)
    }

    async fn unscored_following(
        &self,
        after: Option<&AdvisoryReference>,
        advisories: i64,
    ) -> Result<Vec<UnscoredAdvisory>, MatchingError> {
        let (feed, id) = after.map_or((None, None), |key| (Some(&key.feed), Some(&key.id)));
        let rows: Vec<(String, String, String)> = sqlx::query_as(
            r#"SELECT feed, id, document::text FROM advisory
                WHERE NOT is_scored
                  AND ($1::text IS NULL OR (feed, id) > ($1, $2))
                ORDER BY feed, id
                LIMIT $3"#,
        )
        .bind(feed)
        .bind(id)
        .bind(advisories)
        .fetch_all(&self.pool)
        .await
        .map_err(unavailable)?;
        Ok(rows
            .into_iter()
            .map(|(feed, id, document)| UnscoredAdvisory {
                advisory: AdvisoryReference { feed, id },
                document: document.into_bytes(),
            })
            .collect())
    }

    async fn keep(
        &self,
        scores: &[(AdvisoryReference, Option<BaseScore>)],
    ) -> Result<usize, MatchingError> {
        let (feeds, ids): (Vec<&str>, Vec<&str>) = scores
            .iter()
            .map(|(advisory, _)| (advisory.feed.as_str(), advisory.id.as_str()))
            .unzip();
        let values: Vec<Option<f64>> = scores
            .iter()
            .map(|(_, score)| score.map(BaseScore::value))
            .collect();
        let mut transaction = self.pool.begin().await.map_err(unavailable)?;
        let (kept, is_carried_otherwise): (i64, bool) = sqlx::query_as(
            "WITH scored AS (
               UPDATE advisory SET is_scored = true, score = scored.score
                 FROM unnest($1::text[], $2::text[], $3::float8[]) AS scored (feed, id, score)
                WHERE advisory.feed = scored.feed AND advisory.id = scored.id
                  AND NOT advisory.is_scored
               RETURNING advisory.feed, advisory.id, advisory.score
             )
             SELECT count(*),
                    EXISTS (SELECT 1 FROM finding JOIN scored
                              ON finding.feed = scored.feed AND finding.advisory_id = scored.id
                             WHERE NOT finding.is_scored
                                OR finding.score IS DISTINCT FROM scored.score)
               FROM scored",
        )
        .bind(&feeds)
        .bind(&ids)
        .bind(&values)
        .fetch_one(&mut *transaction)
        .await
        .map_err(unavailable)?;
        if is_carried_otherwise {
            sqlx::query("INSERT INTO findings_rebuild DEFAULT VALUES")
                .execute(&mut *transaction)
                .await
                .map_err(unavailable)?;
        }
        transaction.commit().await.map_err(unavailable)?;
        Ok(usize::try_from(kept).unwrap_or(0))
    }

    async fn answer(&self, request: i64) -> Result<(), MatchingError> {
        sqlx::query(
            "UPDATE advisory_scoring SET scored_at = now() WHERE id <= $1 AND scored_at IS NULL",
        )
        .bind(request)
        .execute(&self.pool)
        .await
        .map_err(unavailable)?;
        Ok(())
    }
}

fn unavailable(error: sqlx::Error) -> MatchingError {
    MatchingError::Unavailable(Box::new(error))
}
