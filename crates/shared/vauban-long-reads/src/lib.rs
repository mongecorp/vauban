//! How long one read behind a screen may take, and how a read PostgreSQL stopped is answered.

use std::error::Error;
use std::time::Duration;

use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};
use sqlx::AssertSqlSafe;
use sqlx::postgres::PgPoolOptions;

/// How long one read behind a screen may take before PostgreSQL stops it.
pub const READ_LIMIT: Duration = Duration::from_secs(30);

/// The code PostgreSQL gives a statement it stopped.
const QUERY_CANCELED: &str = "57014";

/// `options` whose connections stop each statement after `limit`.
pub fn stopping_reads_after(limit: Duration, options: PgPoolOptions) -> PgPoolOptions {
    options.after_connect(move |connection, _| {
        Box::pin(async move {
            let limit = format!("SET statement_timeout = {}", limit.as_millis());
            sqlx::raw_sql(AssertSqlSafe(limit))
                .execute(connection)
                .await?;
            Ok(())
        })
    })
}

/// What a request is answered when `error` comes of a read PostgreSQL stopped; none for any other
/// failure, which keeps its own words.
pub fn stopped(error: &(dyn Error + 'static)) -> Option<Response> {
    is_stopped(error).then(|| {
        let status = StatusCode::SERVICE_UNAVAILABLE;
        let problem = serde_json::json!({
            "type": "urn:vauban:problem:read-stopped",
            "detail": "Reading this took too long and was stopped. Try again in a moment.",
            "status": status.as_u16(),
        });
        (
            status,
            [(header::CONTENT_TYPE, "application/problem+json")],
            problem.to_string(),
        )
            .into_response()
    })
}

fn is_stopped(error: &(dyn Error + 'static)) -> bool {
    std::iter::successors(Some(error), |&error| error.source())
        .filter_map(|error| error.downcast_ref::<sqlx::Error>())
        .filter_map(sqlx::Error::as_database_error)
        .any(|error| error.code().as_deref() == Some(QUERY_CANCELED))
}
