//! Reads refused once they have been worked on for too long, while who asked still listens.

use std::time::Duration;

use axum::Router;
use axum::extract::Request;
use axum::http::StatusCode;
use axum::middleware::{Next, from_fn};
use axum::response::{IntoResponse, Response};
use tokio::time::timeout;

/// With the 30 s a request may wait for its turn, less than the two minutes proxies allow.
const LONGEST: Duration = Duration::from_secs(80);

/// `app`, whose reads are refused unless their answer starts in time. How long it takes to send is
/// not counted.
pub fn answering_reads_in_time(app: Router) -> Router {
    app.layer(from_fn(in_time))
}

async fn in_time(request: Request, next: Next) -> Response {
    if !request.method().is_safe() {
        return next.run(request).await;
    }
    let path = request.uri().path().to_owned();
    answered_in_time(&path, next.run(request)).await
}

/// `answer`, to a read of `path`, or a refusal once it took too long to start.
pub async fn answered_in_time(path: &str, answer: impl Future<Output = Response>) -> Response {
    timeout(LONGEST, answer).await.unwrap_or_else(|_| {
        tracing::warn!(
            path,
            "a read was refused: its answer took too long to start"
        );
        StatusCode::SERVICE_UNAVAILABLE.into_response()
    })
}
