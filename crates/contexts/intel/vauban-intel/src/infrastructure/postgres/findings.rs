//! The finding projection kept in PostgreSQL, replaced an artefact at a time.

use sqlx::PgPool;

use crate::application::port::{AdvisoryReference, Findings, FindingsByAdvisory, MatchingError};
use crate::contract::{ArtefactFindings, FindingsCount, FindingsUnavailable, PublishedFinding};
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
        insert(&mut transaction, findings).await?;
        transaction.commit().await.map_err(unavailable)
    }
}

impl FindingsByAdvisory for PostgresFindings {
    async fn replace_advisories(
        &self,
        advisories: &[AdvisoryReference],
        findings: &[Finding],
    ) -> Result<Vec<String>, MatchingError> {
        let feeds: Vec<&str> = advisories.iter().map(|a| a.feed.as_str()).collect();
        let ids: Vec<&str> = advisories.iter().map(|a| a.id.as_str()).collect();
        let mut transaction = self.pool.begin().await.map_err(unavailable)?;
        let mut touched = sqlx::query_scalar!(
            "DELETE FROM finding
             USING unnest($1::text[], $2::text[]) AS changed (feed, id)
             WHERE finding.feed = changed.feed AND finding.advisory_id = changed.id
             RETURNING finding.artefact_digest",
            &feeds as &[&str],
            &ids as &[&str],
        )
        .fetch_all(&mut *transaction)
        .await
        .map_err(unavailable)?;
        insert(&mut transaction, findings).await?;
        transaction.commit().await.map_err(unavailable)?;
        touched.extend(
            findings
                .iter()
                .map(|finding| finding.artefact_digest.clone()),
        );
        touched.sort();
        touched.dedup();
        Ok(touched)
    }
}

async fn insert(
    transaction: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    findings: &[Finding],
) -> Result<(), MatchingError> {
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
        .execute(&mut **transaction)
        .await
        .map_err(unavailable)?;
    }
    Ok(())
}

fn unavailable(error: sqlx::Error) -> MatchingError {
    MatchingError::Unavailable(Box::new(error))
}

impl ArtefactFindings for PostgresFindings {
    async fn of(&self, digest: &str) -> Result<Vec<PublishedFinding>, FindingsUnavailable> {
        sqlx::query_as!(
            PublishedFinding,
            r#"SELECT advisory_id AS advisory, feed, component_purl AS component, path,
                      severity, fixed_version
               FROM finding WHERE artefact_digest = $1
               ORDER BY component_purl, path, feed, advisory_id"#,
            digest,
        )
        .fetch_all(&self.pool)
        .await
        .map_err(|error| FindingsUnavailable(Box::new(error)))
    }
}

impl FindingsCount for PostgresFindings {
    async fn advisories_found(&self) -> Result<u64, FindingsUnavailable> {
        let found = sqlx::query_scalar!(
            r#"SELECT count(*) AS "found!" FROM (SELECT DISTINCT feed, advisory_id FROM finding) AS found"#
        )
        .fetch_one(&self.pool)
        .await
        .map_err(|error| FindingsUnavailable(Box::new(error)))?;
        Ok(u64::try_from(found).unwrap_or(0))
    }
}
