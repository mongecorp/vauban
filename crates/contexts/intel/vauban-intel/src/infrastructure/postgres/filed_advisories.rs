//! An audit's index: the ranges filed against a page of packages, with what it shows of each.

use sqlx::PgPool;

use super::advisory_ranges::upper_bound;
use crate::application::port::{FiledAdvisories, FiledAdvisory};
use crate::contract::PackageAdvisoriesUnavailable;
use crate::domain::AdvisoryRange;

pub struct PostgresFiledAdvisories {
    pool: PgPool,
}

impl PostgresFiledAdvisories {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

impl FiledAdvisories for PostgresFiledAdvisories {
    async fn filed_against(
        &self,
        ecosystem: &str,
        packages: &[String],
    ) -> Result<Vec<FiledAdvisory>, PackageAdvisoriesUnavailable> {
        let rows = sqlx::query!(
            r#"SELECT range.feed, range.advisory_id, range.package, advisory.severity,
                      advisory.document->>'summary' AS summary,
                      (SELECT reference->>'url'
                       FROM jsonb_array_elements(COALESCE(advisory.document->'references', '[]'))
                            WITH ORDINALITY AS listed (reference, position)
                       ORDER BY COALESCE(reference->>'type' = 'ADVISORY', false) DESC, position
                       LIMIT 1) AS url,
                      range.introduced, range.fixed, range.last_affected
               FROM advisory_range AS range
               JOIN advisory ON advisory.feed = range.feed AND advisory.id = range.advisory_id
               WHERE range.ecosystem = $1 AND range.package = ANY($2)
               ORDER BY range.feed, range.advisory_id, range.introduced"#,
            ecosystem,
            packages,
        )
        .fetch_all(&self.pool)
        .await
        .map_err(|error| PackageAdvisoriesUnavailable(Box::new(error)))?;
        Ok(rows
            .into_iter()
            .map(|row| FiledAdvisory {
                feed: row.feed,
                id: row.advisory_id,
                summary: row.summary,
                severity: row.severity,
                url: row.url,
                range: AdvisoryRange {
                    ecosystem: ecosystem.to_owned(),
                    package: row.package,
                    introduced: row.introduced,
                    upper: upper_bound(row.fixed, row.last_affected),
                },
            })
            .collect())
    }
}
