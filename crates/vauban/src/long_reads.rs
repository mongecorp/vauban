//! The limit on how long one read behind a screen may take.

use std::time::Duration;

use sqlx::AssertSqlSafe;
use sqlx::postgres::PgPoolOptions;

/// How long one read behind a screen may take before PostgreSQL stops it.
pub const SCREEN_READ_LIMIT: Duration = Duration::from_secs(30);

/// `options` whose connections stop each statement after [`SCREEN_READ_LIMIT`].
pub fn stopping_long_reads(options: PgPoolOptions) -> PgPoolOptions {
    options.after_connect(|connection, _| {
        Box::pin(async move {
            let limit = format!("SET statement_timeout = {}", SCREEN_READ_LIMIT.as_millis());
            sqlx::raw_sql(AssertSqlSafe(limit))
                .execute(connection)
                .await?;
            Ok(())
        })
    })
}
