//! The pool every entry point reads the database through.

use std::time::Duration;

use sqlx::Connection;
use sqlx::postgres::PgPoolOptions;

/// A connection used more recently than this is taken as open; checking it costs a round trip.
const TAKEN_AS_OPEN: Duration = Duration::from_secs(1);

pub fn database_pool() -> PgPoolOptions {
    PgPoolOptions::new()
        .test_before_acquire(false)
        .before_acquire(|connection, metadata| {
            Box::pin(async move {
                if metadata.idle_for > TAKEN_AS_OPEN {
                    connection.ping().await?;
                }
                Ok(true)
            })
        })
}
