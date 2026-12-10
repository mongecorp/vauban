//! The finding projection kept in PostgreSQL, replaced an artefact at a time.

use sqlx::PgPool;

use crate::application::port::{
    AdvisoryReference, AffectedComponent, Findings, FindingsByAdvisory, FindingsRegister,
    FoundAdvisory, MatchingError, RegisterCursor,
};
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
        sqlx::query!(
            "SELECT pg_advisory_xact_lock(hashtextextended($1, 1))",
            digest
        )
        .execute(&mut *transaction)
        .await
        .map_err(unavailable)?;
        let before = advisories_of(&mut transaction, digest).await?;
        sqlx::query!("DELETE FROM finding WHERE artefact_digest = $1", digest)
            .execute(&mut *transaction)
            .await
            .map_err(unavailable)?;
        insert(&mut transaction, findings).await?;
        let after = advisories_of(&mut transaction, digest).await?;
        count_in(&mut transaction, &missing_from(&after, &before)).await?;
        count_out(&mut transaction, &missing_from(&before, &after)).await?;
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
        recount(&mut transaction, &feeds, &ids).await?;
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

/// The advisories found in the artefact, in key order.
async fn advisories_of(
    transaction: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    digest: &str,
) -> Result<Vec<(String, String)>, MatchingError> {
    let rows = sqlx::query!(
        r#"SELECT DISTINCT feed, advisory_id FROM finding WHERE artefact_digest = $1
           ORDER BY feed, advisory_id"#,
        digest,
    )
    .fetch_all(&mut **transaction)
    .await
    .map_err(unavailable)?;
    Ok(rows
        .into_iter()
        .map(|row| (row.feed, row.advisory_id))
        .collect())
}

/// The advisories of `these` not in `those`, in key order.
fn missing_from(these: &[(String, String)], those: &[(String, String)]) -> Vec<(String, String)> {
    these
        .iter()
        .filter(|advisory| !those.contains(advisory))
        .cloned()
        .collect()
}

/// One more artefact for each of `advisories`, taken in key order.
async fn count_in(
    transaction: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    advisories: &[(String, String)],
) -> Result<(), MatchingError> {
    let (feeds, ids): (Vec<String>, Vec<String>) = advisories.iter().cloned().unzip();
    sqlx::query!(
        "INSERT INTO advisory_summary (feed, advisory_id, affected)
         SELECT feed, id, 1 FROM unnest($1::text[], $2::text[]) AS gained (feed, id)
         ORDER BY feed, id
         ON CONFLICT (feed, advisory_id)
         DO UPDATE SET affected = advisory_summary.affected + 1",
        &feeds,
        &ids,
    )
    .execute(&mut **transaction)
    .await
    .map_err(unavailable)?;
    Ok(())
}

/// One artefact fewer for each of `advisories`, none left once it reaches no artefact; their rows
/// are locked in key order first.
async fn count_out(
    transaction: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    advisories: &[(String, String)],
) -> Result<(), MatchingError> {
    if advisories.is_empty() {
        return Ok(());
    }
    let (feeds, ids): (Vec<String>, Vec<String>) = advisories.iter().cloned().unzip();
    sqlx::query!(
        "SELECT 1 AS locked FROM advisory_summary AS summary
         JOIN unnest($1::text[], $2::text[]) AS lost (feed, id)
           ON summary.feed = lost.feed AND summary.advisory_id = lost.id
         ORDER BY summary.feed, summary.advisory_id
         FOR UPDATE OF summary",
        &feeds,
        &ids,
    )
    .fetch_all(&mut **transaction)
    .await
    .map_err(unavailable)?;
    sqlx::query!(
        "DELETE FROM advisory_summary AS summary
         USING unnest($1::text[], $2::text[]) AS lost (feed, id)
         WHERE summary.feed = lost.feed AND summary.advisory_id = lost.id
           AND summary.affected = 1",
        &feeds,
        &ids,
    )
    .execute(&mut **transaction)
    .await
    .map_err(unavailable)?;
    sqlx::query!(
        "UPDATE advisory_summary AS summary SET affected = summary.affected - 1
         FROM unnest($1::text[], $2::text[]) AS lost (feed, id)
         WHERE summary.feed = lost.feed AND summary.advisory_id = lost.id",
        &feeds,
        &ids,
    )
    .execute(&mut **transaction)
    .await
    .map_err(unavailable)?;
    Ok(())
}

/// Counts afresh the artefacts each of the advisories is found in.
async fn recount(
    transaction: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    feeds: &[&str],
    ids: &[&str],
) -> Result<(), MatchingError> {
    sqlx::query!(
        "DELETE FROM advisory_summary AS summary
         USING unnest($1::text[], $2::text[]) AS changed (feed, id)
         WHERE summary.feed = changed.feed AND summary.advisory_id = changed.id",
        feeds as &[&str],
        ids as &[&str],
    )
    .execute(&mut **transaction)
    .await
    .map_err(unavailable)?;
    sqlx::query!(
        "INSERT INTO advisory_summary (feed, advisory_id, affected)
         SELECT finding.feed, finding.advisory_id, count(DISTINCT finding.artefact_digest)
         FROM finding
         JOIN unnest($1::text[], $2::text[]) AS changed (feed, id)
           ON finding.feed = changed.feed AND finding.advisory_id = changed.id
         GROUP BY finding.feed, finding.advisory_id",
        feeds as &[&str],
        ids as &[&str],
    )
    .execute(&mut **transaction)
    .await
    .map_err(unavailable)?;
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
        let found = sqlx::query_scalar!(r#"SELECT count(*) AS "found!" FROM advisory_summary"#)
            .fetch_one(&self.pool)
            .await
            .map_err(|error| FindingsUnavailable(Box::new(error)))?;
        Ok(u64::try_from(found).unwrap_or(0))
    }
}

impl FindingsRegister for PostgresFindings {
    async fn page(
        &self,
        after: Option<&RegisterCursor>,
        limit: usize,
    ) -> Result<Vec<FoundAdvisory>, FindingsUnavailable> {
        let affected = after.map(|cursor| i64::try_from(cursor.affected).unwrap_or(i64::MAX));
        let feed = after.map(|cursor| cursor.feed.as_str());
        let advisory = after.map(|cursor| cursor.advisory.as_str());
        let mut transaction = self.pool.begin().await.map_err(findings_unavailable)?;
        sqlx::query!("SET LOCAL plan_cache_mode = force_custom_plan")
            .execute(&mut *transaction)
            .await
            .map_err(findings_unavailable)?;
        let rows = sqlx::query!(
            r#"SELECT summary.feed, summary.advisory_id, summary.affected,
                      (SELECT finding.severity FROM finding
                       WHERE finding.feed = summary.feed
                         AND finding.advisory_id = summary.advisory_id
                         AND finding.severity IS NOT NULL
                       LIMIT 1) AS severity,
                      EXISTS (SELECT 1 FROM finding
                              WHERE finding.feed = summary.feed
                                AND finding.advisory_id = summary.advisory_id
                                AND finding.fixed_version IS NOT NULL) AS "is_fix_available!"
               FROM advisory_summary AS summary
               WHERE $1::bigint IS NULL
                  OR summary.affected < $1
                  OR (summary.affected = $1 AND (summary.feed, summary.advisory_id) > ($2, $3))
               ORDER BY summary.affected DESC, summary.feed, summary.advisory_id
               LIMIT $4"#,
            affected,
            feed,
            advisory,
            i64::try_from(limit).unwrap_or(i64::MAX),
        )
        .fetch_all(&mut *transaction)
        .await
        .map_err(findings_unavailable)?;
        transaction.commit().await.map_err(findings_unavailable)?;
        Ok(rows
            .into_iter()
            .map(|row| FoundAdvisory {
                feed: row.feed,
                advisory: row.advisory_id,
                severity: row.severity,
                is_fix_available: row.is_fix_available,
                affected: u64::try_from(row.affected).unwrap_or(0),
            })
            .collect())
    }

    async fn affected(
        &self,
        feed: &str,
        advisory: &str,
    ) -> Result<Vec<AffectedComponent>, FindingsUnavailable> {
        sqlx::query_as!(
            AffectedComponent,
            r#"SELECT DISTINCT artefact_digest AS digest, component_purl AS component
               FROM finding WHERE feed = $1 AND advisory_id = $2
               ORDER BY artefact_digest, component_purl"#,
            feed,
            advisory,
        )
        .fetch_all(&self.pool)
        .await
        .map_err(findings_unavailable)
    }
}

fn findings_unavailable(error: sqlx::Error) -> FindingsUnavailable {
    FindingsUnavailable(Box::new(error))
}
