//! Rebuilds of the finding projection, as the role that holds the DDL to build its next table;
//! queries are checked at run time, since the compile-time checker connects as the app role.

use sqlx::PgPool;

use crate::application::port::{AffectedVersion, FindingsRebuilds, MatchingError};
use crate::contract::{
    EXPOSURE_REBUILD_REQUESTED, ExposureRebuildRequested, FINDINGS_REBUILT, FindingsRebuilt,
};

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
             CREATE TABLE finding_next (LIKE finding INCLUDING DEFAULTS);",
        )
        .execute(&self.pool)
        .await
        .map_err(unavailable)?;
        Ok(())
    }

    async fn keep(&self, affected: &[AffectedVersion]) -> Result<usize, MatchingError> {
        if affected.is_empty() {
            return Ok(0);
        }
        let mut transaction = self.pool.begin().await.map_err(unavailable)?;
        sqlx::raw_sql(
            "CREATE TEMPORARY TABLE affected_version (
                 component     bigint NOT NULL,
                 feed          text   NOT NULL,
                 advisory_id   text   NOT NULL,
                 severity      text,
                 fixed_version text
             ) ON COMMIT DROP",
        )
        .execute(&mut *transaction)
        .await
        .map_err(unavailable)?;
        let mut copy = transaction
            .copy_in_raw(
                "COPY affected_version (component, feed, advisory_id, severity, fixed_version)
                 FROM STDIN (FORMAT csv)",
            )
            .await
            .map_err(unavailable)?;
        copy.send(csv(affected).into_bytes())
            .await
            .map_err(unavailable)?;
        copy.finish().await.map_err(unavailable)?;
        let fanned_out = sqlx::query(
            "INSERT INTO finding_next (artefact_digest, component_purl, path, feed, advisory_id,
                                       severity, fixed_version)
             SELECT occurrence.artefact_digest, occurrence.purl, occurrence.path, affected.feed,
                    affected.advisory_id, affected.severity, affected.fixed_version
               FROM affected_version AS affected
               JOIN artefact_occurrence AS occurrence
                 ON occurrence.component_id = affected.component",
        )
        .execute(&mut *transaction)
        .await
        .map_err(unavailable)?
        .rows_affected();
        transaction.commit().await.map_err(unavailable)?;
        Ok(usize::try_from(fanned_out).unwrap_or(usize::MAX))
    }

    async fn swap(&self, request: i64) -> Result<(), MatchingError> {
        sqlx::raw_sql(
            "ALTER TABLE finding_next ADD CONSTRAINT finding_next_pkey
                 PRIMARY KEY (artefact_digest, component_purl, path, feed, advisory_id);
             CREATE INDEX finding_next_feed_advisory_id_idx ON finding_next (feed, advisory_id);
             CREATE INDEX finding_next_stated_severity ON finding_next (severity, feed, advisory_id)
                 WHERE severity IS NOT NULL;
             CREATE INDEX finding_next_fixed ON finding_next (feed, advisory_id)
                 WHERE fixed_version IS NOT NULL;
             DROP TABLE IF EXISTS advisory_summary_next;
             CREATE TABLE advisory_summary_next
                 (LIKE advisory_summary INCLUDING DEFAULTS INCLUDING CONSTRAINTS);
             INSERT INTO advisory_summary_next (feed, advisory_id, affected)
                 SELECT feed, advisory_id, count(DISTINCT artefact_digest)
                 FROM finding_next GROUP BY feed, advisory_id;
             ALTER TABLE advisory_summary_next ADD CONSTRAINT advisory_summary_next_pkey
                 PRIMARY KEY (feed, advisory_id);
             CREATE INDEX advisory_summary_next_widest
                 ON advisory_summary_next (affected DESC, feed, advisory_id);",
        )
        .execute(&self.pool)
        .await
        .map_err(unavailable)?;
        let mut transaction = self.pool.begin().await.map_err(unavailable)?;
        sqlx::raw_sql(
            "LOCK TABLE finding IN ACCESS EXCLUSIVE MODE;
             DROP TABLE finding;
             ALTER TABLE finding_next RENAME TO finding;
             ALTER TABLE finding RENAME CONSTRAINT finding_next_pkey TO finding_pkey;
             ALTER INDEX finding_next_feed_advisory_id_idx RENAME TO finding_advisory;
             ALTER INDEX finding_next_stated_severity RENAME TO finding_stated_severity;
             ALTER INDEX finding_next_fixed RENAME TO finding_fixed;
             GRANT SELECT, INSERT, DELETE ON finding TO vauban_app;
             LOCK TABLE advisory_summary IN ACCESS EXCLUSIVE MODE;
             DROP TABLE advisory_summary;
             ALTER TABLE advisory_summary_next RENAME TO advisory_summary;
             ALTER TABLE advisory_summary
                 RENAME CONSTRAINT advisory_summary_next_pkey TO advisory_summary_pkey;
             ALTER INDEX advisory_summary_next_widest RENAME TO advisory_summary_widest;
             GRANT SELECT, INSERT, UPDATE, DELETE ON advisory_summary TO vauban_app;
             INSERT INTO findings_matched (artefact_digest, facts_version)
             SELECT artefact_digest, nextval('findings_revision')
               FROM (SELECT artefact_digest FROM findings_matched
                     UNION SELECT artefact_digest FROM finding) AS rebuilt
             ON CONFLICT (artefact_digest) DO UPDATE SET facts_version = EXCLUDED.facts_version;",
        )
        .execute(&mut *transaction)
        .await
        .map_err(unavailable)?;
        vauban_outbox::enqueue(&mut transaction, FINDINGS_REBUILT, &FindingsRebuilt {})
            .await
            .map_err(|error| MatchingError::Unavailable(Box::new(error)))?;
        sqlx::query(
            "UPDATE findings_rebuild SET rebuilt_at = now()
             WHERE id <= $1 AND rebuilt_at IS NULL",
        )
        .bind(request)
        .execute(&mut *transaction)
        .await
        .map_err(unavailable)?;
        let from_the_start = ExposureRebuildRequested { after: None };
        vauban_outbox::enqueue(
            &mut transaction,
            EXPOSURE_REBUILD_REQUESTED,
            &from_the_start,
        )
        .await
        .map_err(|error| MatchingError::Unavailable(Box::new(error)))?;
        transaction.commit().await.map_err(unavailable)
    }
}

/// `affected` as `COPY` reads CSV: every text quoted, an absent one left empty, which reads NULL.
fn csv(affected: &[AffectedVersion]) -> String {
    let field = |value: Option<&str>| {
        value.map_or_else(String::new, |value| {
            format!("\"{}\"", value.replace('"', "\"\""))
        })
    };
    affected
        .iter()
        .map(|version| {
            [
                version.component.to_string(),
                field(Some(&version.feed)),
                field(Some(&version.advisory_id)),
                field(version.severity.as_deref()),
                field(version.fixed_version.as_deref()),
            ]
            .join(",")
                + "\n"
        })
        .collect()
}

fn unavailable(error: sqlx::Error) -> MatchingError {
    MatchingError::Unavailable(Box::new(error))
}
