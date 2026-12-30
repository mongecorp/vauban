//! How many requests `serve` handles at once: each holds memory no budget counts until it is
//! answered, so the others wait for their turn.

use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::extract::{Request, State};
use axum::http::StatusCode;
use axum::middleware::{Next, from_fn_with_state};
use axum::response::{IntoResponse, Response};
use tokio::sync::Semaphore;
use tokio::time::timeout;

/// About 40 MiB of them.
pub const HANDLED_AT_ONCE: usize = 1024;
/// How long a request waits for its turn before it is refused.
const PATIENCE: Duration = Duration::from_secs(30);
/// What watches over `serve` asks these, and is answered however many wait.
const ALWAYS_ADMITTED: [&str; 2] = ["/health", "/metrics"];

/// `app`, handling at most `at_once` requests at once. One whose answer is being sent is no longer
/// handled.
pub fn admitting(app: Router, at_once: usize) -> Router {
    app.layer(from_fn_with_state(
        Arc::new(Semaphore::new(at_once)),
        admitted,
    ))
}

async fn admitted(State(places): State<Arc<Semaphore>>, request: Request, next: Next) -> Response {
    if ALWAYS_ADMITTED.contains(&request.uri().path()) {
        return next.run(request).await;
    }
    match timeout(PATIENCE, places.acquire()).await {
        Ok(_place) => next.run(request).await,
        Err(_) => {
            tracing::warn!("a request was refused: too many were being handled");
            StatusCode::SERVICE_UNAVAILABLE.into_response()
        }
    }
}

#[cfg(test)]
mod tests {
    use axum::body::Body;
    use axum::routing::get;
    use tower::ServiceExt;
    use vauban_policy::application::PULLS_WAITING_AT_ONCE;

    use super::*;

    /// One request at once, `/held` never answered.
    fn admitting_one() -> Router {
        let app = Router::new()
            .route("/held", get(std::future::pending::<StatusCode>))
            .route("/answered", get(StatusCode::OK))
            .route("/health", get(StatusCode::OK));
        admitting(app, 1)
    }

    async fn asked(app: &Router, path: &str) -> StatusCode {
        let request = Request::get(path).body(Body::empty()).expect("a request");
        let answer = app.clone().oneshot(request).await;
        answer.expect("the router answers").status()
    }

    async fn holding_the_only_place(app: &Router) -> tokio::task::JoinHandle<StatusCode> {
        let holding = app.clone();
        let held = tokio::spawn(async move { asked(&holding, "/held").await });
        tokio::task::yield_now().await;
        held
    }

    #[tokio::test]
    async fn a_request_waits_while_as_many_as_are_handled_at_once_are_and_goes_on_once_one_ends() {
        let app = admitting_one();
        let held = holding_the_only_place(&app).await;
        let asking = app.clone();
        let waiting = tokio::spawn(async move { asked(&asking, "/answered").await });
        tokio::task::yield_now().await;
        assert!(!waiting.is_finished());

        held.abort();

        assert_eq!(waiting.await.expect("it is answered"), StatusCode::OK);
    }

    #[tokio::test(start_paused = true)]
    async fn a_request_is_refused_once_it_waited_too_long() {
        let app = admitting_one();
        let _held = holding_the_only_place(&app).await;

        let refused = asked(&app, "/answered").await;

        assert_eq!(refused, StatusCode::SERVICE_UNAVAILABLE);
    }

    #[test]
    fn pulls_waiting_for_an_evaluation_leave_a_quarter_of_the_places_to_other_requests() {
        assert_eq!(PULLS_WAITING_AT_ONCE, HANDLED_AT_ONCE / 4 * 3);
    }

    #[tokio::test]
    async fn health_is_answered_however_many_requests_wait() {
        let app = admitting_one();
        let _held = holding_the_only_place(&app).await;

        assert_eq!(asked(&app, "/health").await, StatusCode::OK);
    }
}
