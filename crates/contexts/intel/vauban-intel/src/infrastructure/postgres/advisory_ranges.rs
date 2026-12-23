//! Candidate selection's index: ranges looked up by `(ecosystem, package)` alone.

use sqlx::PgPool;

use super::scoring_kept;
use crate::application::port::{FiledRange, MatchingError, PackageKey, RangesByKey, RangesInOrder};
use crate::domain::{AdvisoryRange, UpperBound};

pub struct PostgresAdvisoryRanges {
    pool: PgPool,
}

impl PostgresAdvisoryRanges {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

impl RangesByKey for PostgresAdvisoryRanges {
    async fn filed_under(
        &self,
        ecosystem: &str,
        package: &str,
    ) -> Result<Vec<FiledRange>, MatchingError> {
        let rows = sqlx::query!(
            "SELECT range.feed, range.advisory_id, advisory.severity, advisory.is_scored,
                    advisory.score, range.introduced, range.fixed, range.last_affected
             FROM advisory_range AS range
             JOIN advisory ON advisory.feed = range.feed AND advisory.id = range.advisory_id
             WHERE range.ecosystem = $1 AND range.package = $2",
            ecosystem,
            package,
        )
        .fetch_all(&self.pool)
        .await
        .map_err(|error| MatchingError::Unavailable(Box::new(error)))?;
        Ok(rows
            .into_iter()
            .map(|row| FiledRange {
                feed: row.feed,
                advisory_id: row.advisory_id,
                severity: row.severity,
                scoring: scoring_kept(row.is_scored, row.score),
                range: AdvisoryRange {
                    ecosystem: ecosystem.to_owned(),
                    package: package.to_owned(),
                    introduced: row.introduced,
                    upper: upper_bound(row.fixed, row.last_affected),
                },
            })
            .collect())
    }
}

/// A kept range's end: `fixed` where a fix is known, else the last version affected, else none.
pub(super) fn upper_bound(fixed: Option<String>, last_affected: Option<String>) -> UpperBound {
    match (fixed, last_affected) {
        (Some(fixed), _) => UpperBound::Fixed(fixed),
        (None, Some(last)) => UpperBound::LastAffected(last),
        (None, None) => UpperBound::Open,
    }
}

impl RangesInOrder for PostgresAdvisoryRanges {
    async fn following(
        &self,
        after: Option<&PackageKey>,
        packages: i64,
    ) -> Result<Vec<FiledRange>, MatchingError> {
        let (ecosystem, package) = after.map_or((None, None), |key| {
            (Some(key.ecosystem.as_str()), Some(key.package.as_str()))
        });
        let rows = sqlx::query!(
            r#"WITH keys AS (
                 SELECT DISTINCT ecosystem, package FROM advisory_range
                 WHERE $1::text IS NULL OR (ecosystem, package) > ($1, $2)
                 ORDER BY ecosystem, package
                 LIMIT $3
               )
               SELECT range.ecosystem, range.package, range.feed, range.advisory_id,
                      advisory.severity, advisory.is_scored, advisory.score, range.introduced,
                      range.fixed, range.last_affected
               FROM advisory_range AS range
               JOIN keys ON keys.ecosystem = range.ecosystem AND keys.package = range.package
               JOIN advisory ON advisory.feed = range.feed AND advisory.id = range.advisory_id
               ORDER BY range.ecosystem, range.package"#,
            ecosystem,
            package,
            packages,
        )
        .fetch_all(&self.pool)
        .await
        .map_err(|error| MatchingError::Unavailable(Box::new(error)))?;
        Ok(rows
            .into_iter()
            .map(|row| FiledRange {
                feed: row.feed,
                advisory_id: row.advisory_id,
                severity: row.severity,
                scoring: scoring_kept(row.is_scored, row.score),
                range: AdvisoryRange {
                    ecosystem: row.ecosystem,
                    package: row.package,
                    introduced: row.introduced,
                    upper: upper_bound(row.fixed, row.last_affected),
                },
            })
            .collect())
    }
}
