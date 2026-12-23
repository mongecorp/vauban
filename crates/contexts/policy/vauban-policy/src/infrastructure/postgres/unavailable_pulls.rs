//! The pulls each replica refused because policy could not be asked, written down by the hour and kept
//! in PostgreSQL.

use sqlx::PgPool;
use time::OffsetDateTime;
use uuid::Uuid;

use crate::application::port::{HourlyPullLog, HourlyPullLogError};
use crate::contract::{PolicyStateUnavailable, UnavailablePullActivity};

#[derive(Clone)]
pub struct PostgresUnavailablePulls {
    pool: PgPool,
}

impl PostgresUnavailablePulls {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

impl HourlyPullLog for PostgresUnavailablePulls {
    async fn keep(
        &self,
        replica: Uuid,
        hours: &[(OffsetDateTime, u64)],
    ) -> Result<(), HourlyPullLogError> {
        let (at, pulls): (Vec<OffsetDateTime>, Vec<i64>) = hours
            .iter()
            .map(|(hour, pulls)| (*hour, i64::try_from(*pulls).unwrap_or(i64::MAX)))
            .unzip();
        sqlx::query!(
            "INSERT INTO unavailable_pull (replica, hour, pulls)
             SELECT $1, hour, pulls FROM unnest($2::timestamptz[], $3::bigint[]) AS held (hour, pulls)
             ON CONFLICT (replica, hour) DO UPDATE
                SET pulls = greatest(unavailable_pull.pulls, excluded.pulls)",
            replica,
            &at,
            &pulls,
        )
        .execute(&self.pool)
        .await
        .map_err(|error| HourlyPullLogError(Box::new(error)))?;
        Ok(())
    }

    async fn forget_before(&self, moment: OffsetDateTime) -> Result<(), HourlyPullLogError> {
        sqlx::query!("DELETE FROM unavailable_pull WHERE hour < $1", moment)
            .execute(&self.pool)
            .await
            .map_err(|error| HourlyPullLogError(Box::new(error)))?;
        Ok(())
    }
}

impl UnavailablePullActivity for PostgresUnavailablePulls {
    async fn unavailable_since(
        &self,
        since: OffsetDateTime,
    ) -> Result<u64, PolicyStateUnavailable> {
        let pulls = sqlx::query_scalar!(
            r#"SELECT coalesce(sum(pulls), 0)::bigint AS "pulls!" FROM unavailable_pull
                WHERE hour >= date_trunc('hour', $1::timestamptz)"#,
            since,
        )
        .fetch_one(&self.pool)
        .await
        .map_err(|error| PolicyStateUnavailable(Box::new(error)))?;
        Ok(u64::try_from(pulls).expect("a count is never negative"))
    }

    async fn first_unavailable_since(
        &self,
        since: OffsetDateTime,
    ) -> Result<Option<OffsetDateTime>, PolicyStateUnavailable> {
        sqlx::query_scalar!(
            "SELECT min(hour) FROM unavailable_pull WHERE hour >= date_trunc('hour', $1::timestamptz)",
            since,
        )
        .fetch_one(&self.pool)
        .await
        .map_err(|error| PolicyStateUnavailable(Box::new(error)))
    }
}
