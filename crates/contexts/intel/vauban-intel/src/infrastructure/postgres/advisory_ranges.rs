//! Candidate selection's index: ranges looked up by `(ecosystem, package)` alone.

use sqlx::PgPool;

use super::scoring_kept;
use crate::application::port::{
    EcosystemsHeld, FiledRange, MatchingError, PackageKey, RangeInForce, RangesByKey,
    RangesInForce, RangesInOrder, RangesOfSet,
};
use crate::contract::FindingsUnavailable;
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

impl EcosystemsHeld for PostgresAdvisoryRanges {
    async fn held_among(&self, ecosystems: &[String]) -> Result<Vec<String>, FindingsUnavailable> {
        sqlx::query_scalar!(
            r#"SELECT asked.ecosystem AS "ecosystem!"
               FROM unnest($1::text[]) AS asked(ecosystem)
               WHERE EXISTS (SELECT FROM advisory_range AS range
                             WHERE range.ecosystem = asked.ecosystem
                               AND range.feed = ANY(ARRAY(SELECT name FROM feed
                                                          WHERE is_synced)))"#,
            ecosystems,
        )
        .fetch_all(&self.pool)
        .await
        .map_err(|error| FindingsUnavailable(Box::new(error)))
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

impl RangesInForce for PostgresAdvisoryRanges {
    async fn filed_in_force(&self, keys: &[PackageKey]) -> Result<RangesOfSet, MatchingError> {
        let unavailable = |error: sqlx::Error| MatchingError::Unavailable(Box::new(error));
        let mut snapshot = self.pool.begin().await.map_err(unavailable)?;
        sqlx::query!("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
            .execute(&mut *snapshot)
            .await
            .map_err(unavailable)?;
        let advisory_set = sqlx::query_scalar!(
            r#"SELECT coalesce(max(version), 0) AS "version!"
               FROM advisory_set WHERE committed_at IS NOT NULL"#
        )
        .fetch_one(&mut *snapshot)
        .await
        .map_err(unavailable)?;
        let (ecosystems, packages): (Vec<String>, Vec<String>) = keys
            .iter()
            .map(|key| (key.ecosystem.clone(), key.package.clone()))
            .unzip();
        let rows = sqlx::query!(
            "SELECT range.ecosystem, range.package, range.feed, range.advisory_id,
                    advisory.severity, advisory.is_scored, advisory.score, range.introduced,
                    range.fixed, range.last_affected, advisory.aliases,
                    advisory.is_informational
             FROM unnest($1::text[], $2::text[]) AS asked(ecosystem, package)
             JOIN advisory_range AS range
               ON range.ecosystem = asked.ecosystem AND range.package = asked.package
             JOIN advisory ON advisory.feed = range.feed AND advisory.id = range.advisory_id",
            &ecosystems,
            &packages,
        )
        .fetch_all(&mut *snapshot)
        .await
        .map_err(unavailable)?;
        snapshot.commit().await.map_err(unavailable)?;
        let ranges = rows
            .into_iter()
            .map(|row| RangeInForce {
                filed: FiledRange {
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
                },
                aliases: row.aliases,
                is_informational: row.is_informational,
            })
            .collect();
        Ok(RangesOfSet {
            advisory_set,
            ranges,
        })
    }
}
