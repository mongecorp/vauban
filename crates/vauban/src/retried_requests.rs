//! When to send again a request `serve` could not answer for now.

use axum::Router;
use axum::http::{HeaderValue, StatusCode, header};
use axum::middleware::map_response;
use axum::response::Response;
use vauban_telemetry::RefusedOnPurpose;

const RETRY_AFTER_SECONDS: HeaderValue = HeaderValue::from_static("30");

/// `app`, each 503 of which says when to send the request again, unless it is refused for good.
pub fn saying_when_to_retry(app: Router) -> Router {
    app.layer(map_response(with_retry_after))
}

async fn with_retry_after(mut answer: Response) -> Response {
    let is_for_good = answer.extensions().get::<RefusedOnPurpose>().is_some();
    if answer.status() == StatusCode::SERVICE_UNAVAILABLE && !is_for_good {
        let headers = answer.headers_mut();
        headers
            .entry(header::RETRY_AFTER)
            .or_insert(RETRY_AFTER_SECONDS);
    }
    answer
}

#[cfg(test)]
mod tests {
    use axum::body::Body;
    use axum::extract::Request;
    use axum::response::IntoResponse;
    use axum::routing::get;
    use tower::ServiceExt;

    use super::*;

    async fn given_up() -> Response {
        let mut refused = StatusCode::SERVICE_UNAVAILABLE.into_response();
        refused.extensions_mut().insert(RefusedOnPurpose);
        refused
    }

    async fn retry_after(path: &str) -> Option<String> {
        let app = Router::new()
            .route("/unavailable", get(StatusCode::SERVICE_UNAVAILABLE))
            .route(
                "/being-evaluated",
                get((StatusCode::SERVICE_UNAVAILABLE, [("retry-after", "5")])),
            )
            .route("/given-up", get(given_up))
            .route("/answered", get(StatusCode::OK));
        let request = Request::get(path).body(Body::empty()).expect("a request");
        let answer = saying_when_to_retry(app).oneshot(request).await;
        let answer = answer.expect("the router answers");
        let after = answer.headers().get(header::RETRY_AFTER)?;
        Some(after.to_str().expect("seconds").to_owned())
    }

    #[tokio::test]
    async fn a_request_refused_for_now_is_told_when_to_come_back() {
        assert_eq!(retry_after("/unavailable").await.as_deref(), Some("30"));
    }

    #[tokio::test]
    async fn a_refusal_that_already_says_when_to_come_back_is_left_as_it_is() {
        assert_eq!(retry_after("/being-evaluated").await.as_deref(), Some("5"));
    }

    #[tokio::test]
    async fn a_request_refused_for_good_is_not_told_to_come_back() {
        assert_eq!(retry_after("/given-up").await, None);
    }

    #[tokio::test]
    async fn an_answered_request_is_told_nothing_of_the_kind() {
        assert_eq!(retry_after("/answered").await, None);
    }
}
