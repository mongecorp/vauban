use axum::Router;
use axum::body::{Body, to_bytes};
use axum::http::{Method, Request, StatusCode, header};
use axum::middleware;
use axum::routing::any;
use tower::ServiceExt;

use super::refuse_another_origin;

const REFUSAL: &str = r#"{"type":"urn:vauban:problem:another-origin","detail":"This request did not come from Vauban's own pages.","status":403}"#;

fn guarded() -> Router {
    Router::new()
        .route("/api/session", any(|| async { StatusCode::NO_CONTENT }))
        .route("/v2/{*rest}", any(|| async { StatusCode::NO_CONTENT }))
        .layer(middleware::from_fn(refuse_another_origin))
}

fn request(method: Method, path: &str, headers: &[(&str, &str)]) -> Request<Body> {
    let mut builder = Request::builder().method(method).uri(path);
    for (name, value) in headers {
        builder = builder.header(*name, *value);
    }
    builder.body(Body::empty()).expect("a well-formed request")
}

async fn status_of(request: Request<Body>) -> StatusCode {
    guarded()
        .oneshot(request)
        .await
        .expect("infallible")
        .status()
}

#[tokio::test]
async fn refuses_a_cross_site_unsafe_api_request_with_the_another_origin_problem() {
    let response = guarded()
        .oneshot(request(
            Method::POST,
            "/api/session",
            &[("sec-fetch-site", "cross-site")],
        ))
        .await
        .expect("infallible");

    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        response.headers()[header::CONTENT_TYPE],
        "application/problem+json"
    );
    let body = to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("a body");
    assert_eq!(body, REFUSAL.as_bytes());
}

#[tokio::test]
async fn accepts_an_unsafe_api_request_from_the_same_origin() {
    let status = status_of(request(
        Method::DELETE,
        "/api/session",
        &[("sec-fetch-site", "same-origin")],
    ))
    .await;

    assert_eq!(status, StatusCode::NO_CONTENT);
}

#[tokio::test]
async fn refuses_an_unsafe_api_request_from_a_sibling_site() {
    let status = status_of(request(
        Method::PUT,
        "/api/session",
        &[("sec-fetch-site", "same-site")],
    ))
    .await;

    assert_eq!(status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn accepts_a_cross_site_request_carrying_its_own_credential() {
    let status = status_of(request(
        Method::POST,
        "/api/session",
        &[
            ("sec-fetch-site", "cross-site"),
            ("authorization", "Bearer vbn_x"),
        ],
    ))
    .await;

    assert_eq!(status, StatusCode::NO_CONTENT);
}

#[tokio::test]
async fn accepts_a_cross_site_safe_request() {
    for method in [Method::GET, Method::HEAD, Method::OPTIONS] {
        let status = status_of(request(
            method,
            "/api/session",
            &[("sec-fetch-site", "cross-site")],
        ))
        .await;

        assert_eq!(status, StatusCode::NO_CONTENT);
    }
}

#[tokio::test]
async fn leaves_the_ecosystem_protocols_alone() {
    let status = status_of(request(
        Method::PUT,
        "/v2/team/app/manifests/1.0",
        &[("sec-fetch-site", "cross-site")],
    ))
    .await;

    assert_eq!(status, StatusCode::NO_CONTENT);
}

#[tokio::test]
async fn without_fetch_metadata_accepts_an_origin_naming_the_host() {
    let status = status_of(request(
        Method::POST,
        "/api/session",
        &[
            ("host", "vauban.example"),
            ("origin", "https://vauban.example"),
        ],
    ))
    .await;

    assert_eq!(status, StatusCode::NO_CONTENT);
}

#[tokio::test]
async fn without_fetch_metadata_refuses_an_origin_naming_another_host() {
    let status = status_of(request(
        Method::POST,
        "/api/session",
        &[
            ("host", "vauban.example"),
            ("origin", "https://elsewhere.example"),
        ],
    ))
    .await;

    assert_eq!(status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn without_fetch_metadata_or_origin_refuses_an_unsafe_api_request() {
    let status = status_of(request(
        Method::POST,
        "/api/session",
        &[("host", "vauban.example")],
    ))
    .await;

    assert_eq!(status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn distrusts_fetch_metadata_sent_twice() {
    let status = status_of(request(
        Method::POST,
        "/api/session",
        &[
            ("sec-fetch-site", "same-origin"),
            ("sec-fetch-site", "same-origin"),
        ],
    ))
    .await;

    assert_eq!(status, StatusCode::FORBIDDEN);
}
