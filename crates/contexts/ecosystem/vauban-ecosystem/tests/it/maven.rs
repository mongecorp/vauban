//! A Maven repository under `/maven/<repository>`, its files addressed by Maven's layout.

use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use vauban_ecosystem::application::port::{
    FoundMavenRepository, MavenRepositories, MavenRepositoriesUnavailable, MavenRepository,
};
use vauban_ecosystem::infrastructure::http::maven::{Maven, router};
use vauban_identity_contract::{Caller, PrincipalId};

use crate::support::{Answer, Deployments, Downloads, TOKEN, Tokens, answered};

const JAR: &str = "com/acme/app/1.0/app-1.0.jar";

/// `open` anyone may read, `open/java` and `team/java` only a token, `team/locked` nobody.
pub struct Declared;

impl MavenRepositories for Declared {
    async fn find(
        &self,
        caller: &Caller,
        name: &str,
    ) -> Result<Option<FoundMavenRepository>, MavenRepositoriesUnavailable> {
        let is_signed_in = caller.principal() != PrincipalId::ANONYMOUS;
        let is_readable = match name {
            "open" => true,
            "open/java" | "team/java" => is_signed_in,
            "team/locked" => false,
            _ => return Ok(None),
        };
        Ok(Some(match is_readable {
            true => FoundMavenRepository::Readable(MavenRepository {
                name: name.to_owned(),
            }),
            false => FoundMavenRepository::Unreadable,
        }))
    }
}

/// Repositories that cannot be read.
struct Unreachable;

impl MavenRepositories for Unreachable {
    async fn find(
        &self,
        _: &Caller,
        _: &str,
    ) -> Result<Option<FoundMavenRepository>, MavenRepositoriesUnavailable> {
        Err(MavenRepositoriesUnavailable("the database is down".into()))
    }
}

async fn send(
    repositories: impl MavenRepositories + 'static,
    method: Method,
    path: &str,
    token: Option<&str>,
) -> Answer {
    let mut request = Request::builder().method(method).uri(path);
    if let Some(token) = token {
        request = request.header("authorization", format!("Bearer {token}"));
    }
    answered(
        router(Maven::new(
            Tokens,
            Tokens,
            repositories,
            Deployments::default(),
            Downloads::default(),
        )),
        request.body(Body::empty()).expect("a request"),
    )
    .await
}

async fn get(path: &str, token: Option<&str>) -> Answer {
    send(Declared, Method::GET, path, token).await
}

#[tokio::test]
async fn answers_a_file_it_keeps_nothing_of_as_not_found() {
    let answer = get(&format!("/maven/team/java/{JAR}"), Some(TOKEN)).await;

    assert_eq!(answer.status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn answers_a_head_of_a_file_it_keeps_nothing_of_as_not_found() {
    let answer = send(
        Declared,
        Method::HEAD,
        &format!("/maven/team/java/{JAR}"),
        Some(TOKEN),
    )
    .await;

    assert_eq!(answer.status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn answers_a_file_of_a_repository_anyone_reads_without_a_token() {
    let answer = get(&format!("/maven/open/{JAR}"), None).await;

    assert_eq!(answer.status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn answers_the_artifact_s_metadata_as_not_found_while_it_keeps_none() {
    let answers = [
        get(
            "/maven/team/java/com/acme/app/maven-metadata.xml",
            Some(TOKEN),
        )
        .await,
        get(
            "/maven/team/java/com/acme/app/maven-metadata.xml.sha1",
            Some(TOKEN),
        )
        .await,
    ];

    assert_eq!(
        answers.map(|answer| answer.status),
        [StatusCode::NOT_FOUND, StatusCode::NOT_FOUND]
    );
}

#[tokio::test]
async fn refuses_a_path_maven_s_layout_does_not_name() {
    let answer = get(
        "/maven/team/java/com/acme/app/1.0/other-1.0.jar",
        Some(TOKEN),
    )
    .await;

    assert_eq!(answer.status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn refuses_a_percent_encoded_parent_directory() {
    let answer = get(
        "/maven/team/java/com/%2e%2e/app/1.0/app-1.0.jar",
        Some(TOKEN),
    )
    .await;

    assert_eq!(answer.status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn refuses_a_percent_encoded_slash_inside_a_segment() {
    let answer = get(
        "/maven/team/java/com/acme/app/1.0/app-1.0%2Fapp-1.0.jar",
        Some(TOKEN),
    )
    .await;

    assert_eq!(answer.status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn refuses_any_method_but_reading_and_deploying_with_the_methods_it_allows() {
    let answer = send(
        Declared,
        Method::DELETE,
        &format!("/maven/team/java/{JAR}"),
        Some(TOKEN),
    )
    .await;

    assert_eq!(
        (
            answer.status,
            answer
                .headers
                .get(header::ALLOW)
                .map(|allow| allow.to_str().unwrap().to_owned())
        ),
        (
            StatusCode::METHOD_NOT_ALLOWED,
            Some("GET, HEAD, PUT".to_owned())
        )
    );
}

#[tokio::test]
async fn asks_an_anonymous_caller_to_sign_in_for_a_repository_only_tokens_read() {
    let answer = get(&format!("/maven/team/java/{JAR}"), None).await;

    assert_eq!(answer.status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn asks_a_caller_whose_token_names_nobody_to_sign_in() {
    let answer = get(
        &format!("/maven/team/java/{JAR}"),
        Some("a-token-nobody-holds"),
    )
    .await;

    assert_eq!(answer.status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn addresses_the_longest_declared_repository_whoever_asks() {
    let answer = get(&format!("/maven/open/java/{JAR}"), None).await;

    assert_eq!(answer.status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn answers_a_repository_the_caller_may_not_read_as_one_nobody_declared() {
    let unreadable = get(&format!("/maven/team/locked/{JAR}"), Some(TOKEN)).await;
    let undeclared = get(&format!("/maven/nobody/java/{JAR}"), Some(TOKEN)).await;

    assert_eq!(
        (unreadable.status, unreadable.headers, unreadable.body),
        (undeclared.status, undeclared.headers, undeclared.body)
    );
    assert_eq!(unreadable.status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn answers_unavailable_while_the_repositories_cannot_be_read() {
    let answer = send(
        Unreachable,
        Method::GET,
        &format!("/maven/team/java/{JAR}"),
        Some(TOKEN),
    )
    .await;

    assert_eq!(answer.status, StatusCode::SERVICE_UNAVAILABLE);
}
