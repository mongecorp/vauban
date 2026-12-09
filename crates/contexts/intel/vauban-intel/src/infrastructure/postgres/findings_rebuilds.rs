//! Rebuilds of the finding projection, as the role that holds the DDL to build its next table;
//! queries are checked at run time, since the compile-time checker connects as the app role.

use sqlx::PgPool;

use crate::application::port::{FindingsRebuilds, MatchingError};
use crate::domain::Finding;

pub struct PostgresFindingsRebuilds {
    pool: PgPool,
}

impl PostgresFindingsRebuilds {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

impl FindingsRebuilds for PostgresFindingsRebuilds {
    async fn requested(&self) -> Result<Option<i64>, MatchingError> {
        sqlx::query_scalar("SELECT max(id) FROM findings_rebuild WHERE rebuilt_at IS NULL")
            .fetch_one(&self.pool)
            .await
            .map_err(unavailable)
    }

    async fn begin(&self) -> Result<(), MatchingError> {
        sqlx::raw_sql(
            "DROP TABLE IF EXISTS finding_next;
             CREATE TABLE finding_next (LIKE finding INCLUDING ALL);",
        )
        .execute(&self.pool)
        .await
        .map_err(unavailable)?;
        Ok(())
    }

    async fn keep(&self, findings: &[Finding]) -> Result<(), MatchingError> {
        let column = |field: fn(&Finding) -> Option<&str>| -> Vec<Option<&str>> {
            findings.iter().map(field).collect()
        };
        sqlx::query(
            "INSERT INTO finding_next
                   (artefact_digest, component_purl, path, feed, advisory_id, severity,
                    fixed_version)
             SELECT * FROM unnest($1::text[], $2::text[], $3::text[], $4::text[], $5::text[],
                                  $6::text[], $7::text[])
             ON CONFLICT DO NOTHING",
        )
        .bind(column(|finding| Some(&finding.artefact_digest)))
        .bind(column(|finding| Some(&finding.component_purl)))
        .bind(column(|finding| Some(&finding.path)))
        .bind(column(|finding| Some(&finding.feed)))
        .bind(column(|finding| Some(&finding.advisory_id)))
        .bind(column(|finding| finding.severity.as_deref()))
        .bind(column(|finding| finding.fixed_version.as_deref()))
        .execute(&self.pool)
        .await
        .map_err(unavailable)?;
        Ok(())
    }

    async fn swap(&self, request: i64) -> Result<(), MatchingError> {
        let mut transaction = self.pool.begin().await.map_err(unavailable)?;
        sqlx::raw_sql(
            "LOCK TABLE finding IN ACCESS EXCLUSIVE MODE;
             DROP TABLE finding;
             ALTER TABLE finding_next RENAME TO finding;
             ALTER TABLE finding RENAME CONSTRAINT finding_next_pkey TO finding_pkey;
             ALTER INDEX finding_next_feed_advisory_id_idx RENAME TO finding_advisory;
             GRANT SELECT, INSERT, DELETE ON finding TO vauban_app;",
        )
        .execute(&mut *transaction)
        .await
        .map_err(unavailable)?;
        sqlx::query(
            "UPDATE findings_rebuild SET rebuilt_at = now()
             WHERE id <= $1 AND rebuilt_at IS NULL",
        )
        .bind(request)
        .execute(&mut *transaction)
        .await
        .map_err(unavailable)?;
        transaction.commit().await.map_err(unavailable)
    }
}

fn unavailable(error: sqlx::Error) -> MatchingError {
    MatchingError::Unavailable(Box::new(error))
}
