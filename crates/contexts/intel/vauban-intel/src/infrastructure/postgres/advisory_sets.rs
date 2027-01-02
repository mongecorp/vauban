//! Advisories and their ranges kept in PostgreSQL, tagged with the set that changed them.

use futures_util::TryStreamExt;
use sqlx::{PgPool, Postgres, Transaction};
use time::OffsetDateTime;

use super::advisory_ranges::upper_bound;
use super::scoring_kept;
use crate::application::port::{
    AdvisoryReference, AdvisorySetDeltas, AdvisorySets, AdvisorySetsError, ChangedAdvisories,
    FeedListings, FeedRefresh, FiledRange, MatchingError,
};
use crate::contract::{
    AdvisorySetChanges, AdvisorySetUnavailable, BaseScore, CHANGED_ADVISORIES_LISTED,
    ChangedAdvisory, CurrentAdvisorySet, SetChanges,
};
use crate::domain::{Advisory, AdvisoryRange, Listing, UpperBound};

pub struct PostgresAdvisorySets {
    pool: PgPool,
}

impl PostgresAdvisorySets {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

impl AdvisorySets for PostgresAdvisorySets {
    async fn current(&self) -> Result<i64, AdvisorySetsError> {
        sqlx::query_scalar!(
            r#"SELECT coalesce(max(version), 0) AS "version!"
               FROM advisory_set WHERE committed_at IS NOT NULL"#
        )
        .fetch_one(&self.pool)
        .await
        .map_err(unavailable)
    }

    /// Syncs that start together take turns, so they share the set the first opens.
    async fn open(&self) -> Result<i64, AdvisorySetsError> {
        let mut transaction = self.pool.begin().await.map_err(unavailable)?;
        sqlx::query!("LOCK TABLE advisory_set IN SHARE ROW EXCLUSIVE MODE")
            .execute(&mut *transaction)
            .await
            .map_err(unavailable)?;
        let open = sqlx::query_scalar!(
            "SELECT version FROM advisory_set WHERE committed_at IS NULL ORDER BY version LIMIT 1"
        )
        .fetch_optional(&mut *transaction)
        .await
        .map_err(unavailable)?;
        let version = match open {
            Some(version) => version,
            None => sqlx::query_scalar!(
                "INSERT INTO advisory_set (version)
                 SELECT coalesce(max(version), 0) + 1 FROM advisory_set
                 RETURNING version"
            )
            .fetch_one(&mut *transaction)
            .await
            .map_err(unavailable)?,
        };
        transaction.commit().await.map_err(unavailable)?;
        Ok(version)
    }

    async fn record(
        &self,
        set: i64,
        feed: &str,
        advisories: &[Advisory],
    ) -> Result<(), AdvisorySetsError> {
        let mut transaction = self.pool.begin().await.map_err(unavailable)?;
        sqlx::query!(
            "SELECT version FROM advisory_set WHERE version = $1 FOR SHARE",
            set
        )
        .fetch_optional(&mut *transaction)
        .await
        .map_err(unavailable)?;
        for advisory in advisories {
            keep(&mut transaction, set, feed, advisory).await?;
        }
        transaction.commit().await.map_err(unavailable)
    }

    async fn commit(&self, set: i64) -> Result<i64, AdvisorySetsError> {
        sqlx::query!(
            "UPDATE advisory_set SET committed_at = now()
             WHERE version = $1 AND committed_at IS NULL
               AND EXISTS (SELECT 1 FROM advisory WHERE changed_in_set = $1)",
            set,
        )
        .execute(&self.pool)
        .await
        .map_err(unavailable)?;
        self.current().await
    }

    async fn sync_only(&self, feeds: &[String]) -> Result<(), AdvisorySetsError> {
        sqlx::query!(
            "UPDATE feed SET is_synced = NOT is_synced WHERE is_synced <> (name = ANY($1))",
            feeds,
        )
        .execute(&self.pool)
        .await
        .map_err(unavailable)?;
        Ok(())
    }

    async fn refreshed(&self, feed: &str, at: OffsetDateTime) -> Result<(), AdvisorySetsError> {
        sqlx::query!(
            "INSERT INTO feed (name, last_refreshed_at) VALUES ($1, $2)
             ON CONFLICT (name) DO UPDATE SET last_refreshed_at = EXCLUDED.last_refreshed_at",
            feed,
            at,
        )
        .execute(&self.pool)
        .await
        .map_err(unavailable)?;
        Ok(())
    }

    async fn last_refreshed(
        &self,
        feed: &str,
    ) -> Result<Option<OffsetDateTime>, AdvisorySetsError> {
        sqlx::query_scalar!("SELECT last_refreshed_at FROM feed WHERE name = $1", feed)
            .fetch_optional(&self.pool)
            .await
            .map_err(unavailable)
    }

    async fn least_recent_refresh(&self) -> Result<Option<OffsetDateTime>, AdvisorySetsError> {
        sqlx::query_scalar!("SELECT min(last_refreshed_at) FROM feed WHERE is_synced")
            .fetch_one(&self.pool)
            .await
            .map_err(unavailable)
    }

    async fn refreshes(&self) -> Result<Vec<FeedRefresh>, AdvisorySetsError> {
        sqlx::query_as!(
            FeedRefresh,
            "SELECT name AS feed, last_refreshed_at FROM feed WHERE is_synced ORDER BY name"
        )
        .fetch_all(&self.pool)
        .await
        .map_err(unavailable)
    }

    async fn current_committed_at(&self) -> Result<Option<OffsetDateTime>, AdvisorySetsError> {
        sqlx::query_scalar!(
            "SELECT committed_at FROM advisory_set WHERE committed_at IS NOT NULL
             ORDER BY version DESC LIMIT 1"
        )
        .fetch_optional(&self.pool)
        .await
        .map(Option::flatten)
        .map_err(unavailable)
    }
}

impl FeedListings for PostgresAdvisorySets {
    async fn listed(&self, feed: &str) -> Result<u64, AdvisorySetsError> {
        sqlx::query_scalar!(
            r#"SELECT count(*) AS "listed!" FROM advisory
               WHERE feed = $1 AND unlisted_in_set IS NULL"#,
            feed,
        )
        .fetch_one(&self.pool)
        .await
        .map(|listed| listed.unsigned_abs())
        .map_err(unavailable)
    }

    async fn unlisted(
        &self,
        feed: &str,
        listing: &Listing,
    ) -> Result<Vec<String>, AdvisorySetsError> {
        sqlx::query_scalar!(
            "SELECT id FROM advisory WHERE feed = $1 AND unlisted_in_set IS NULL",
            feed,
        )
        .fetch(&self.pool)
        .try_filter(|id| std::future::ready(!listing.names(id)))
        .try_collect()
        .await
        .map_err(unavailable)
    }

    async fn no_longer_listed(
        &self,
        set: i64,
        feed: &str,
        advisories: &[String],
    ) -> Result<(), AdvisorySetsError> {
        let mut transaction = self.pool.begin().await.map_err(unavailable)?;
        sqlx::query!(
            "SELECT version FROM advisory_set WHERE version = $1 FOR SHARE",
            set
        )
        .fetch_optional(&mut *transaction)
        .await
        .map_err(unavailable)?;
        sqlx::query!(
            "WITH unlisted AS (
               UPDATE advisory
                  SET unlisted_in_set = $1, changed_in_set = $1, changed_at = clock_timestamp()
                WHERE feed = $2 AND id = ANY($3) AND unlisted_in_set IS NULL
               RETURNING feed, id
             )
             DELETE FROM advisory_range
              USING unlisted
              WHERE advisory_range.feed = unlisted.feed AND advisory_range.advisory_id = unlisted.id",
            set,
            feed,
            advisories,
        )
        .execute(&mut *transaction)
        .await
        .map_err(unavailable)?;
        transaction.commit().await.map_err(unavailable)
    }
}

/// Replaces `advisory` and its ranges if the feed modified it since it was kept, withdrew it while
/// its ranges were kept, or lists it again after a complete sync found it no longer did.
async fn keep(
    transaction: &mut Transaction<'_, Postgres>,
    set: i64,
    feed: &str,
    advisory: &Advisory,
) -> Result<(), AdvisorySetsError> {
    let document: serde_json::Value =
        serde_json::from_slice(&advisory.document).map_err(unavailable)?;
    let changed = sqlx::query_scalar!(
        "INSERT INTO advisory
                (feed, id, modified, aliases, document, changed_in_set, severity, is_scored,
                 score, is_informational, changed_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7, true, $8, $9, clock_timestamp())
         ON CONFLICT (feed, id) DO UPDATE
           SET modified = EXCLUDED.modified, aliases = EXCLUDED.aliases,
               document = EXCLUDED.document, changed_in_set = EXCLUDED.changed_in_set,
               severity = EXCLUDED.severity, is_scored = true, score = EXCLUDED.score,
               is_informational = EXCLUDED.is_informational,
               changed_at = EXCLUDED.changed_at,
               unlisted_in_set = NULL
           WHERE advisory.modified < EXCLUDED.modified
              OR advisory.unlisted_in_set IS NOT NULL
              OR (EXCLUDED.document ? 'withdrawn'
                  AND EXISTS (SELECT 1 FROM advisory_range
                               WHERE advisory_range.feed = advisory.feed
                                 AND advisory_range.advisory_id = advisory.id))
         RETURNING id",
        feed,
        advisory.id,
        advisory.modified,
        &advisory.aliases,
        document,
        set,
        advisory.severity,
        advisory.score.map(BaseScore::value),
        advisory.is_informational,
    )
    .fetch_optional(&mut **transaction)
    .await
    .map_err(unavailable)?;
    if changed.is_none() {
        return Ok(());
    }
    sqlx::query!(
        "DELETE FROM advisory_range WHERE feed = $1 AND advisory_id = $2",
        feed,
        advisory.id,
    )
    .execute(&mut **transaction)
    .await
    .map_err(unavailable)?;
    for range in &advisory.ranges {
        insert_range(transaction, feed, &advisory.id, range).await?;
    }
    Ok(())
}

async fn insert_range(
    transaction: &mut Transaction<'_, Postgres>,
    feed: &str,
    advisory_id: &str,
    range: &AdvisoryRange,
) -> Result<(), AdvisorySetsError> {
    let (fixed, last_affected) = match &range.upper {
        UpperBound::Fixed(version) => (Some(version.as_str()), None),
        UpperBound::LastAffected(version) => (None, Some(version.as_str())),
        UpperBound::Open => (None, None),
    };
    sqlx::query!(
        "INSERT INTO advisory_range
           (feed, advisory_id, ecosystem, package, introduced, fixed, last_affected)
         VALUES ($1, $2, $3, $4, $5, $6, $7)",
        feed,
        advisory_id,
        range.ecosystem,
        range.package,
        range.introduced,
        fixed,
        last_affected,
    )
    .execute(&mut **transaction)
    .await
    .map_err(unavailable)?;
    Ok(())
}

impl AdvisorySetChanges for PostgresAdvisorySets {
    async fn of(&self, version: i64) -> Result<Option<SetChanges>, AdvisorySetUnavailable> {
        let unreadable = |error: sqlx::Error| AdvisorySetUnavailable(Box::new(error));
        let Some(previous) = sqlx::query_scalar!(
            r#"SELECT (SELECT coalesce(max(earlier.version), 0) FROM advisory_set AS earlier
                       WHERE earlier.committed_at IS NOT NULL AND earlier.version < set.version)
                      AS "previous!"
               FROM advisory_set AS set
               WHERE set.version = $1 AND set.committed_at IS NOT NULL"#,
            version,
        )
        .fetch_optional(&self.pool)
        .await
        .map_err(unreadable)?
        else {
            return Ok(None);
        };
        let changed = sqlx::query_as!(
            ChangedAdvisory,
            "SELECT feed, id FROM advisory WHERE changed_in_set = $1 ORDER BY feed, id LIMIT $2",
            version,
            CHANGED_ADVISORIES_LISTED as i64,
        )
        .fetch_all(&self.pool)
        .await
        .map_err(unreadable)?;
        let changed_count = sqlx::query_scalar!(
            r#"SELECT count(*) AS "count!" FROM advisory WHERE changed_in_set = $1"#,
            version
        )
        .fetch_one(&self.pool)
        .await
        .map_err(unreadable)?;
        Ok(Some(SetChanges {
            previous,
            changed,
            changed_count: u64::try_from(changed_count).unwrap_or_default(),
        }))
    }
}

impl AdvisorySetDeltas for PostgresAdvisorySets {
    async fn unmatched(&self) -> Result<Vec<i64>, MatchingError> {
        sqlx::query_scalar!(
            "SELECT version FROM advisory_set AS set
             WHERE committed_at IS NOT NULL
               AND (rematched_at IS NULL
                    OR EXISTS (SELECT 1 FROM advisory
                               WHERE advisory.changed_in_set = set.version
                                 AND advisory.changed_at > set.rematched_at))
             ORDER BY version"
        )
        .fetch_all(&self.pool)
        .await
        .map_err(unmatched)
    }

    async fn changed_count(&self, set: i64) -> Result<u64, MatchingError> {
        let count = sqlx::query_scalar!(
            r#"SELECT count(*) AS "count!" FROM advisory WHERE changed_in_set = $1"#,
            set
        )
        .fetch_one(&self.pool)
        .await
        .map_err(unmatched)?;
        Ok(u64::try_from(count).unwrap_or_default())
    }

    async fn changed_in(
        &self,
        set: i64,
        after: Option<&AdvisoryReference>,
        limit: usize,
    ) -> Result<ChangedAdvisories, MatchingError> {
        let mut transaction = self.pool.begin().await.map_err(unmatched)?;
        sqlx::query!(
            "SELECT version FROM advisory_set WHERE version = $1 FOR UPDATE",
            set
        )
        .fetch_one(&mut *transaction)
        .await
        .map_err(unmatched)?;
        let as_of = sqlx::query_scalar!(r#"SELECT clock_timestamp() AS "as_of!""#)
            .fetch_one(&mut *transaction)
            .await
            .map_err(unmatched)?;
        let advisories: Vec<AdvisoryReference> = sqlx::query!(
            "SELECT feed, id FROM advisory
             WHERE changed_in_set = $1 AND (feed, id) > (COALESCE($2, ''), COALESCE($3, ''))
             ORDER BY feed, id
             LIMIT $4",
            set,
            after.map(|after| after.feed.as_str()),
            after.map(|after| after.id.as_str()),
            i64::try_from(limit).unwrap_or(i64::MAX),
        )
        .fetch_all(&mut *transaction)
        .await
        .map_err(unmatched)?
        .into_iter()
        .map(|row| AdvisoryReference {
            feed: row.feed,
            id: row.id,
        })
        .collect();
        let feeds: Vec<&str> = advisories
            .iter()
            .map(|advisory| advisory.feed.as_str())
            .collect();
        let ids: Vec<&str> = advisories
            .iter()
            .map(|advisory| advisory.id.as_str())
            .collect();
        let ranges = sqlx::query!(
            "SELECT range.feed, range.advisory_id, advisory.severity, advisory.is_scored,
                    advisory.score, range.ecosystem, range.package, range.introduced, range.fixed, range.last_affected
             FROM advisory_range AS range
             JOIN unnest($1::text[], $2::text[]) AS page (feed, id)
               ON page.feed = range.feed AND page.id = range.advisory_id
             JOIN advisory ON advisory.feed = range.feed AND advisory.id = range.advisory_id",
            &feeds as &[&str],
            &ids as &[&str],
        )
        .fetch_all(&mut *transaction)
        .await
        .map_err(unmatched)?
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
        .collect();
        transaction.commit().await.map_err(unmatched)?;
        Ok(ChangedAdvisories {
            advisories,
            ranges,
            as_of,
        })
    }

    async fn rematched(&self, set: i64, as_of: OffsetDateTime) -> Result<(), MatchingError> {
        sqlx::query!(
            "UPDATE advisory_set SET rematched_at = $2 WHERE version = $1",
            set,
            as_of,
        )
        .execute(&self.pool)
        .await
        .map_err(unmatched)?;
        Ok(())
    }
}

fn unmatched(error: sqlx::Error) -> MatchingError {
    MatchingError::Unavailable(Box::new(error))
}

fn unavailable(error: impl std::error::Error + Send + Sync + 'static) -> AdvisorySetsError {
    AdvisorySetsError::Unavailable(Box::new(error))
}

impl CurrentAdvisorySet for PostgresAdvisorySets {
    async fn version(&self) -> Result<i64, AdvisorySetUnavailable> {
        self.current()
            .await
            .map_err(|error| AdvisorySetUnavailable(Box::new(error)))
    }

    async fn refreshed_at(&self) -> Result<Option<OffsetDateTime>, AdvisorySetUnavailable> {
        self.least_recent_refresh()
            .await
            .map_err(|error| AdvisorySetUnavailable(Box::new(error)))
    }
}
