//! Advisories and their ranges kept in PostgreSQL, tagged with the set that changed them.

use sqlx::{PgPool, Postgres, Transaction};
use time::OffsetDateTime;

use crate::application::port::{AdvisorySets, AdvisorySetsError, FeedRefresh};
use crate::contract::{AdvisorySetUnavailable, CurrentAdvisorySet};
use crate::domain::{Advisory, AdvisoryRange, UpperBound};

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
        sqlx::query_scalar!("SELECT min(last_refreshed_at) FROM feed")
            .fetch_one(&self.pool)
            .await
            .map_err(unavailable)
    }

    async fn refreshes(&self) -> Result<Vec<FeedRefresh>, AdvisorySetsError> {
        sqlx::query_as!(
            FeedRefresh,
            "SELECT name AS feed, last_refreshed_at FROM feed ORDER BY name"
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

/// Replaces `advisory` and its ranges if the feed modified it since it was kept.
async fn keep(
    transaction: &mut Transaction<'_, Postgres>,
    set: i64,
    feed: &str,
    advisory: &Advisory,
) -> Result<(), AdvisorySetsError> {
    let document: serde_json::Value =
        serde_json::from_slice(&advisory.document).map_err(unavailable)?;
    let changed = sqlx::query_scalar!(
        "INSERT INTO advisory (feed, id, modified, aliases, document, changed_in_set, severity)
         VALUES ($1, $2, $3, $4, $5, $6, $7)
         ON CONFLICT (feed, id) DO UPDATE
           SET modified = EXCLUDED.modified, aliases = EXCLUDED.aliases,
               document = EXCLUDED.document, changed_in_set = EXCLUDED.changed_in_set,
               severity = EXCLUDED.severity
           WHERE advisory.modified < EXCLUDED.modified
         RETURNING id",
        feed,
        advisory.id,
        advisory.modified,
        &advisory.aliases,
        document,
        set,
        advisory.severity,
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
