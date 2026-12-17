//! The npm registry protocol, spoken over HTTP.

use axum::body::Body;
use axum::http::{Request, StatusCode};
use serde_json::json;

use crate::support::{Answer, Answering, Packages, TOKEN, Unreachable, declared, send};

async fn get(path: &str, token: Option<&str>) -> Answer {
    answer(declared(), path, token).await
}

async fn answer(
    repositories: impl vauban_ecosystem::application::port::NpmRepositories + 'static,
    path: &str,
    token: Option<&str>,
) -> Answer {
    let mut request = Request::get(path);
    if let Some(token) = token {
        request = request.header("authorization", format!("Bearer {token}"));
    }
    send(
        repositories,
        Packages::answering(Answering::Kept),
        request.body(Body::empty()).expect("a request"),
    )
    .await
}

#[tokio::test]
async fn an_npm_repository_answers_a_ping() {
    let answer = get("/npm/open/js/-/ping", None).await;

    assert_eq!((answer.status, answer.body), (StatusCode::OK, json!({})));
}

#[tokio::test]
async fn an_npm_repository_answers_a_ping_to_a_token_that_may_read_it() {
    let answer = get("/npm/team/js/-/ping", Some(TOKEN)).await;

    assert_eq!(answer.status, StatusCode::OK);
}

#[tokio::test]
async fn a_repository_nobody_declared_is_not_found() {
    let answer = get("/npm/other/js/-/ping", Some(TOKEN)).await;

    assert_eq!(
        (answer.status, answer.body),
        (StatusCode::NOT_FOUND, json!({ "error": "Not found" }))
    );
}

#[tokio::test]
async fn what_the_protocol_does_not_answer_yet_is_not_found() {
    let answer = get("/npm/open/js/left-pad/-/left-pad-1.0.0.tgz", None).await;

    assert_eq!(answer.status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn an_anonymous_client_is_asked_to_authenticate_for_a_repository_it_may_not_read() {
    let answer = get("/npm/team/js/-/ping", None).await;

    assert_eq!(answer.status, StatusCode::UNAUTHORIZED);
    assert_eq!(answer.authenticate.as_deref(), Some("Bearer"));
    assert_eq!(answer.body, json!({ "error": "Unauthorized" }));
}

#[tokio::test]
async fn a_token_that_names_nobody_is_refused() {
    let answer = get("/npm/open/js/-/ping", Some("a-revoked-token")).await;

    assert_eq!(answer.status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn the_protocol_is_unavailable_while_the_repositories_are() {
    let answer = answer(Unreachable, "/npm/open/js/-/ping", None).await;

    assert_eq!(answer.status, StatusCode::SERVICE_UNAVAILABLE);
}
