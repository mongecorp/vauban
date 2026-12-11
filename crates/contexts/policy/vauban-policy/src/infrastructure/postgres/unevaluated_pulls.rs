//! The unevaluated pulls each replica writes down by the hour, kept in PostgreSQL.

use sqlx::PgPool;
use time::OffsetDateTime;
use uuid::Uuid;

use crate::application::port::{UnevaluatedPullLog, UnevaluatedPullLogError};
use crate::contract::{PolicyStateUnavailable, UnevaluatedPullActivity};

#[derive(Clone)]
pub struct PostgresUnevaluatedPulls {
    pool: PgPool,
}

impl PostgresUnevaluatedPulls {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

impl UnevaluatedPullLog for PostgresUnevaluatedPulls {
    async fn keep(
        &self,
        replica: Uuid,
        hours: &[(OffsetDateTime, u64)],
    ) -> Result<(), UnevaluatedPullLogError> {
        let (at, pulls): (Vec<OffsetDateTime>, Vec<i64>) = hours
            .iter()
            .map(|(hour, pulls)| (*hour, i64::try_from(*pulls).unwrap_or(i64::MAX)))
            .unzip();
        sqlx::query!(
            "INSERT INTO unevaluated_pull (replica, hour, pulls)
             SELECT $1, hour, pulls FROM unnest($2::timestamptz[], $3::bigint[]) AS held (hour, pulls)
             ON CONFLICT (replica, hour) DO UPDATE
                SET pulls = greatest(unevaluated_pull.pulls, excluded.pulls)",
            replica,
            &at,
            &pulls,
        )
        .execute(&self.pool)
        .await
        .map_err(|error| UnevaluatedPullLogError(Box::new(error)))?;
        Ok(())
    }

    async fn forget_before(&self, moment: OffsetDateTime) -> Result<(), UnevaluatedPullLogError> {
        sqlx::query!("DELETE FROM unevaluated_pull WHERE hour < $1", moment)
            .execute(&self.pool)
            .await
            .map_err(|error| UnevaluatedPullLogError(Box::new(error)))?;
        Ok(())
    }
}

impl UnevaluatedPullActivity for PostgresUnevaluatedPulls {
    async fn unevaluated_since(
        &self,
        since: OffsetDateTime,
    ) -> Result<u64, PolicyStateUnavailable> {
        let pulls = sqlx::query_scalar!(
            r#"SELECT coalesce(sum(pulls), 0)::bigint AS "pulls!" FROM unevaluated_pull
                WHERE hour >= date_trunc('hour', $1::timestamptz)"#,
            since,
        )
        .fetch_one(&self.pool)
        .await
        .map_err(|error| PolicyStateUnavailable(Box::new(error)))?;
        Ok(u64::try_from(pulls).expect("a count is never negative"))
    }

    async fn first_unevaluated_since(
        &self,
        since: OffsetDateTime,
    ) -> Result<Option<OffsetDateTime>, PolicyStateUnavailable> {
        sqlx::query_scalar!(
            "SELECT min(hour) FROM unevaluated_pull WHERE hour >= date_trunc('hour', $1::timestamptz)",
            since,
        )
        .fetch_one(&self.pool)
        .await
        .map_err(|error| PolicyStateUnavailable(Box::new(error)))
    }
}
