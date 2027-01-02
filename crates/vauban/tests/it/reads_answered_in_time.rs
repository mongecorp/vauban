//! A read whose answer does not start in time is refused for now.

#[path = "../../src/reads_in_time.rs"]
pub(crate) mod reads_in_time;

use std::time::Duration;

use axum::Router;
use axum::body::Body;
use axum::http::{Method, Request, StatusCode};
use axum::routing::any;
use reads_in_time::answering_reads_in_time;
use tokio::time::sleep;
use tower::ServiceExt;

const LONGEST: Duration = Duration::from_secs(80);

/// What a request answered after `taking` is told.
async fn told(method: Method, taking: Duration) -> StatusCode {
    let app = Router::new().fallback(any(move || async move {
        sleep(taking).await;
        StatusCode::OK
    }));
    let request = Request::builder().method(method).body(Body::empty());
    let request = request.expect("a request");
    let answer = answering_reads_in_time(app).oneshot(request).await;
    answer.expect("the router answers").status()
}

#[tokio::test(start_paused = true)]
async fn a_read_worked_on_for_too_long_is_refused_for_now() {
    let told = told(Method::GET, LONGEST * 2).await;

    assert_eq!(told, StatusCode::SERVICE_UNAVAILABLE);
}

#[tokio::test(start_paused = true)]
async fn a_read_answered_just_in_time_is_served() {
    let told = told(Method::GET, LONGEST - Duration::from_secs(1)).await;

    assert_eq!(told, StatusCode::OK);
}

#[tokio::test(start_paused = true)]
async fn a_publication_takes_the_time_it_needs() {
    let told = told(Method::PUT, LONGEST * 2).await;

    assert_eq!(told, StatusCode::OK);
}
