//! Maven and Gradle authenticate as a stock `settings.xml` makes them: with a name and a Vauban
//! token as Basic credentials, sent once a challenge offers Basic.

use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use vauban_ecosystem::infrastructure::http::maven::{Maven, router};

use crate::maven::Declared;
use crate::support::{Answer, Deployments, Downloads, Holding, TOKEN, Tokens, answered};

const JAR: &str = "/maven/team/java/com/acme/app/1.0/app-1.0.jar";

fn basic(name: &str, token: &str) -> String {
    format!("Basic {}", STANDARD.encode(format!("{name}:{token}")))
}

async fn send(method: Method, authorization: Option<&str>, body: &str) -> Answer {
    let mut request = Request::builder().method(method).uri(JAR);
    if let Some(authorization) = authorization {
        request = request.header("authorization", authorization);
    }
    answered(
        router(Maven::new(
            Tokens,
            Tokens,
            Declared,
            Deployments::default(),
            Downloads::holding(Holding::Served),
        )),
        request
            .body(Body::from(body.to_owned()))
            .expect("a request"),
    )
    .await
}

fn challenges(answer: &Answer) -> Vec<&str> {
    answer
        .headers
        .get_all(header::WWW_AUTHENTICATE)
        .iter()
        .map(|value| value.to_str().expect("a header"))
        .collect()
}

#[tokio::test]
async fn challenges_a_request_without_credentials_with_basic_first_then_bearer() {
    let answer = send(Method::GET, None, "").await;

    assert_eq!(
        (answer.status, challenges(&answer)),
        (
            StatusCode::UNAUTHORIZED,
            vec!["Basic realm=\"Vauban\"", "Bearer"]
        )
    );
}

#[tokio::test]
async fn serves_a_file_to_a_token_s_owner_sending_it_as_basic_credentials() {
    let answer = send(Method::GET, Some(&basic("sam", TOKEN)), "").await;

    assert_eq!(answer.status, StatusCode::OK);
}

#[tokio::test]
async fn deploys_a_file_for_a_token_s_owner_sending_it_as_basic_credentials() {
    let answer = send(Method::PUT, Some(&basic("sam", TOKEN)), "a jar's bytes").await;

    assert_eq!(answer.status, StatusCode::CREATED);
}

#[tokio::test]
async fn challenges_again_basic_credentials_identity_refuses() {
    let answer = send(Method::GET, Some(&basic("sam", "not-a-token")), "").await;

    assert_eq!(
        (answer.status, challenges(&answer)),
        (
            StatusCode::UNAUTHORIZED,
            vec!["Basic realm=\"Vauban\"", "Bearer"]
        )
    );
}

#[tokio::test]
async fn challenges_again_basic_credentials_that_do_not_decode() {
    let answer = send(Method::GET, Some("Basic not base64!"), "").await;

    assert_eq!(answer.status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn asks_a_client_whose_refusals_are_used_up_to_wait() {
    let answer = send(Method::GET, Some(&basic("throttled", TOKEN)), "").await;

    assert_eq!(
        (
            answer.status,
            answer
                .headers
                .get(header::RETRY_AFTER)
                .map(|value| value.to_str().expect("a header"))
        ),
        (StatusCode::TOO_MANY_REQUESTS, Some("7"))
    );
}

#[tokio::test]
async fn still_serves_a_token_sent_as_the_bearer() {
    let answer = send(Method::GET, Some(&format!("Bearer {TOKEN}")), "").await;

    assert_eq!(answer.status, StatusCode::OK);
}

#[tokio::test]
async fn takes_basic_credentials_whatever_the_case_of_their_scheme() {
    let credentials = STANDARD.encode(format!("sam:{TOKEN}"));

    let answer = send(Method::GET, Some(&format!("bASIC {credentials}")), "").await;

    assert_eq!(answer.status, StatusCode::OK);
}

#[tokio::test]
async fn takes_a_bearer_token_whatever_the_case_of_its_scheme() {
    let answer = send(Method::GET, Some(&format!("bearer {TOKEN}")), "").await;

    assert_eq!(answer.status, StatusCode::OK);
}
