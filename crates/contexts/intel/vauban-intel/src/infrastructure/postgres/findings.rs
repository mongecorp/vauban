//! The finding projection kept in PostgreSQL, replaced an artefact at a time.

use sqlx::PgPool;

use crate::application::port::{Findings, MatchingError};
use crate::domain::Finding;

pub struct PostgresFindings {
    pool: PgPool,
}

impl PostgresFindings {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

impl Findings for PostgresFindings {
    async fn replace(&self, digest: &str, findings: &[Finding]) -> Result<(), MatchingError> {
        let mut transaction = self.pool.begin().await.map_err(unavailable)?;
        sqlx::query!("DELETE FROM finding WHERE artefact_digest = $1", digest)
            .execute(&mut *transaction)
            .await
            .map_err(unavailable)?;
        for finding in findings {
            sqlx::query!(
                "INSERT INTO finding
                   (artefact_digest, component_purl, path, feed, advisory_id, severity,
                    fixed_version)
                 VALUES ($1, $2, $3, $4, $5, $6, $7)",
                finding.artefact_digest,
                finding.component_purl,
                finding.path,
                finding.feed,
                finding.advisory_id,
                finding.severity,
                finding.fixed_version,
            )
            .execute(&mut *transaction)
            .await
            .map_err(unavailable)?;
        }
        transaction.commit().await.map_err(unavailable)
    }
}

fn unavailable(error: sqlx::Error) -> MatchingError {
    MatchingError::Unavailable(Box::new(error))
}
