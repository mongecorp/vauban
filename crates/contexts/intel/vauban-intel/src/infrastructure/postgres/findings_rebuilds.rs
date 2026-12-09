//! Rebuilds of the finding projection, as the role that holds the DDL to build its next table;
//! queries are checked at run time, since the compile-time checker connects as the app role.

use sqlx::PgPool;
use sqlx::postgres::PgPoolCopyExt;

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
             CREATE TABLE finding_next (LIKE finding INCLUDING DEFAULTS);",
        )
        .execute(&self.pool)
        .await
        .map_err(unavailable)?;
        Ok(())
    }

    async fn keep(&self, findings: &[Finding]) -> Result<(), MatchingError> {
        if findings.is_empty() {
            return Ok(());
        }
        let mut copy = self
            .pool
            .copy_in_raw(
                "COPY finding_next (artefact_digest, component_purl, path, feed, advisory_id,
                                    severity, fixed_version)
                 FROM STDIN (FORMAT csv)",
            )
            .await
            .map_err(unavailable)?;
        copy.send(csv(findings).into_bytes())
            .await
            .map_err(unavailable)?;
        copy.finish().await.map_err(unavailable)?;
        Ok(())
    }

    async fn swap(&self, request: i64) -> Result<(), MatchingError> {
        sqlx::raw_sql(
            "ALTER TABLE finding_next ADD CONSTRAINT finding_next_pkey
                 PRIMARY KEY (artefact_digest, component_purl, path, feed, advisory_id);
             CREATE INDEX finding_next_feed_advisory_id_idx ON finding_next (feed, advisory_id);",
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

/// `findings` as `COPY` reads CSV: every value quoted, an absent one left empty, which reads NULL.
fn csv(findings: &[Finding]) -> String {
    let field = |value: Option<&str>| {
        value.map_or_else(String::new, |value| {
            format!("\"{}\"", value.replace('"', "\"\""))
        })
    };
    findings
        .iter()
        .map(|finding| {
            [
                field(Some(&finding.artefact_digest)),
                field(Some(&finding.component_purl)),
                field(Some(&finding.path)),
                field(Some(&finding.feed)),
                field(Some(&finding.advisory_id)),
                field(finding.severity.as_deref()),
                field(finding.fixed_version.as_deref()),
            ]
            .join(",")
                + "\n"
        })
        .collect()
}

fn unavailable(error: sqlx::Error) -> MatchingError {
    MatchingError::Unavailable(Box::new(error))
}
