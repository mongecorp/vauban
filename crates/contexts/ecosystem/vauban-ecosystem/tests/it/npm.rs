//! The npm registry protocol, spoken over HTTP.

use axum::body::Body;
use axum::http::{Request, StatusCode};
use serde_json::json;

use crate::support::{
    Answer, Answering, FORGOTTEN_TOKEN, Packages, TOKEN, Unreachable, declared, send,
};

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
async fn answers_a_ping_to_anyone_without_credentials() {
    for path in ["/npm/-/ping", "/npm/team/js/-/ping", "/npm/other/js/-/ping"] {
        let answer = get(path, None).await;

        assert_eq!(
            (answer.status, answer.body),
            (StatusCode::OK, json!({})),
            "{path}"
        );
    }
}

#[tokio::test]
async fn answers_a_ping_whatever_token_it_carries() {
    let answer = get("/npm/team/js/-/ping", Some("a-revoked-token")).await;

    assert_eq!(answer.status, StatusCode::OK);
}

#[tokio::test]
async fn answers_a_ping_while_the_repositories_are_unavailable() {
    let answer = answer(Unreachable, "/npm/open/js/-/ping", None).await;

    assert_eq!(answer.status, StatusCode::OK);
}

#[tokio::test]
async fn asks_an_anonymous_whoami_to_authenticate() {
    for path in ["/npm/-/whoami", "/npm/open/js/-/whoami"] {
        let answer = get(path, None).await;

        assert_eq!(answer.status, StatusCode::UNAUTHORIZED, "{path}");
    }
}

#[tokio::test]
async fn a_repository_nobody_declared_is_not_found() {
    let answer = get("/npm/other/js/left-pad", Some(TOKEN)).await;

    assert_eq!(
        (answer.status, answer.body),
        (StatusCode::NOT_FOUND, json!({ "error": "Not found" }))
    );
}

#[tokio::test]
async fn what_the_protocol_does_not_answer_yet_is_not_found() {
    let answer = get("/npm/open/js/-/v1/search", None).await;

    assert_eq!(answer.status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn an_anonymous_client_is_asked_to_authenticate_for_a_repository_it_may_not_read() {
    let answer = get("/npm/team/js/left-pad", None).await;

    assert_eq!(answer.status, StatusCode::UNAUTHORIZED);
    assert_eq!(answer.authenticate.as_deref(), Some("Bearer"));
    assert_eq!(answer.body, json!({ "error": "Unauthorized" }));
}

#[tokio::test]
async fn a_token_that_names_nobody_is_refused() {
    let answer = get("/npm/open/js/left-pad", Some("a-revoked-token")).await;

    assert_eq!(answer.status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn the_protocol_is_unavailable_while_the_repositories_are() {
    let answer = answer(Unreachable, "/npm/open/js/left-pad", None).await;

    assert_eq!(answer.status, StatusCode::SERVICE_UNAVAILABLE);
}

#[tokio::test]
async fn answers_whoami_with_the_name_of_the_token_s_owner() {
    for path in ["/npm/-/whoami", "/npm/team/js/-/whoami"] {
        let answer = get(path, Some(TOKEN)).await;

        assert_eq!(
            (answer.status, answer.body),
            (StatusCode::OK, json!({ "username": "sam" })),
            "{path}"
        );
    }
}

#[tokio::test]
async fn asks_whoami_to_authenticate_for_an_owner_nobody_is_named_after_any_more() {
    let answer = get("/npm/-/whoami", Some(FORGOTTEN_TOKEN)).await;

    assert_eq!(answer.status, StatusCode::UNAUTHORIZED);
}
