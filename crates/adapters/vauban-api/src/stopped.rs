//! An answer that failed once its reads had run out of time, said so rather than as unavailable.

use std::time::{Duration, Instant};

use axum::Router;
use axum::extract::{Request, State};
use axum::http::StatusCode;
use axum::middleware::{self, Next};
use axum::response::Response;

use crate::administration::problem;

/// `routes`, whose database stops each read after `limit`: a failure answered later than that is
/// said to be a read stopped.
pub fn saying_what_was_stopped(routes: Router, limit: Duration) -> Router {
    routes.layer(middleware::from_fn_with_state(limit, stopped_as_problem))
}

async fn stopped_as_problem(
    State(limit): State<Duration>,
    request: Request,
    next: Next,
) -> Response {
    let asked = Instant::now();
    let response = next.run(request).await;
    if !response.status().is_server_error() || asked.elapsed() < limit {
        return response;
    }
    problem(
        StatusCode::SERVICE_UNAVAILABLE,
        "urn:vauban:problem:read-stopped",
        "Reading this took too long and was stopped. Try again in a moment.",
    )
}

#[cfg(test)]
mod tests {
    use axum::Router;
    use axum::body::{Body, to_bytes};
    use axum::http::{Request, StatusCode};
    use axum::routing::get;
    use tower::ServiceExt;

    use super::{Duration, saying_what_was_stopped};

    const LIMIT: Duration = Duration::from_millis(50);

    /// What a route is answered that takes `took` to answer `status`.
    async fn answered(status: StatusCode, took: Duration) -> (StatusCode, String) {
        let answer = move || async move {
            tokio::time::sleep(took).await;
            (status, "its own answer")
        };
        let routes = Router::new().route("/", get(answer));
        let response = saying_what_was_stopped(routes, LIMIT)
            .oneshot(Request::get("/").body(Body::empty()).unwrap())
            .await
            .unwrap();
        let status = response.status();
        let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        (status, String::from_utf8(body.to_vec()).unwrap())
    }

    #[tokio::test]
    async fn a_failure_past_the_limit_is_said_to_be_a_read_stopped() {
        let (status, body) = answered(StatusCode::INTERNAL_SERVER_ERROR, LIMIT * 2).await;

        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert!(body.contains("urn:vauban:problem:read-stopped"), "{body}");
    }

    #[tokio::test]
    async fn a_failure_within_the_limit_keeps_its_own_words() {
        let answer = answered(StatusCode::SERVICE_UNAVAILABLE, Duration::ZERO).await;

        assert_eq!(
            answer,
            (StatusCode::SERVICE_UNAVAILABLE, "its own answer".to_owned())
        );
    }

    #[tokio::test]
    async fn an_answer_made_of_many_reads_may_take_longer_than_one() {
        let answer = answered(StatusCode::OK, LIMIT * 2).await;

        assert_eq!(answer, (StatusCode::OK, "its own answer".to_owned()));
    }
}
