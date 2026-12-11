//! The read cache's signals each replica writes down by the hour, kept in PostgreSQL.

use sqlx::PgPool;
use time::OffsetDateTime;
use uuid::Uuid;

use crate::application::CacheSignals;
use crate::application::port::{
    CacheSignalActivity, CacheSignalLog, CacheSignalLogError, CacheSignalsUnavailable,
};

#[derive(Clone)]
pub struct PostgresCacheSignals {
    pool: PgPool,
}

impl PostgresCacheSignals {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

fn stored(count: u64) -> i64 {
    i64::try_from(count).unwrap_or(i64::MAX)
}

impl CacheSignalLog for PostgresCacheSignals {
    async fn keep(
        &self,
        replica: Uuid,
        hours: &[(OffsetDateTime, CacheSignals)],
    ) -> Result<(), CacheSignalLogError> {
        let at: Vec<OffsetDateTime> = hours.iter().map(|(hour, _)| *hour).collect();
        let hits: Vec<i64> = hours.iter().map(|(_, done)| stored(done.hits)).collect();
        let evictions: Vec<i64> = hours
            .iter()
            .map(|(_, done)| stored(done.evictions))
            .collect();
        let bypasses: Vec<i64> = hours
            .iter()
            .map(|(_, done)| stored(done.bypasses))
            .collect();
        sqlx::query!(
            "INSERT INTO read_cache_signal (replica, hour, hits, evictions, bypasses)
             SELECT $1, hour, hits, evictions, bypasses
               FROM unnest($2::timestamptz[], $3::bigint[], $4::bigint[], $5::bigint[])
                    AS held (hour, hits, evictions, bypasses)
             ON CONFLICT (replica, hour) DO UPDATE
                SET hits = greatest(read_cache_signal.hits, excluded.hits),
                    evictions = greatest(read_cache_signal.evictions, excluded.evictions),
                    bypasses = greatest(read_cache_signal.bypasses, excluded.bypasses)",
            replica,
            &at,
            &hits,
            &evictions,
            &bypasses,
        )
        .execute(&self.pool)
        .await
        .map_err(|error| CacheSignalLogError(Box::new(error)))?;
        Ok(())
    }

    async fn forget_before(&self, moment: OffsetDateTime) -> Result<(), CacheSignalLogError> {
        sqlx::query!("DELETE FROM read_cache_signal WHERE hour < $1", moment)
            .execute(&self.pool)
            .await
            .map_err(|error| CacheSignalLogError(Box::new(error)))?;
        Ok(())
    }
}

impl CacheSignalActivity for PostgresCacheSignals {
    async fn signals_since(
        &self,
        since: OffsetDateTime,
    ) -> Result<CacheSignals, CacheSignalsUnavailable> {
        let summed = sqlx::query!(
            r#"SELECT coalesce(sum(hits), 0)::bigint AS "hits!",
                      coalesce(sum(evictions), 0)::bigint AS "evictions!",
                      coalesce(sum(bypasses), 0)::bigint AS "bypasses!"
                 FROM read_cache_signal
                WHERE hour >= date_trunc('hour', $1::timestamptz)"#,
            since,
        )
        .fetch_one(&self.pool)
        .await
        .map_err(|error| CacheSignalsUnavailable(Box::new(error)))?;
        let counted = |sum: i64| u64::try_from(sum).expect("a count is never negative");
        Ok(CacheSignals {
            hits: counted(summed.hits),
            evictions: counted(summed.evictions),
            bypasses: counted(summed.bypasses),
        })
    }
}
