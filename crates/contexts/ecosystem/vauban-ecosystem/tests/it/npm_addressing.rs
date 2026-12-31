//! A request addresses the longest declared repository its path names, whoever asks; access is
//! decided once that repository is known.

use axum::body::Body;
use axum::http::{Method, Request, StatusCode};
use serde_json::json;
use vauban_ecosystem::application::port::{
    FoundRepository, NpmRepositories, NpmRepositoriesUnavailable, NpmRepository,
};
use vauban_ecosystem::domain::Publication;
use vauban_identity_contract::{Caller, PrincipalId};

use crate::support::{Answer, Answering, Packages, TOKEN, send};

const HELLO_INTEGRITY: &str = "sha512-m3HSJL1i83hdltRq0+o9czGb+8KJDKra4t/3JRlnPKcjI8PZm6XBHXx6zG4UuMXaDEZjR1wuXDre9G9zvN7AQw==";

/// `open` anyone may read, `open/js` and `team` only a token, `team/js` nobody.
struct Nested;

impl NpmRepositories for Nested {
    async fn find(
        &self,
        caller: &Caller,
        name: &str,
    ) -> Result<Option<FoundRepository>, NpmRepositoriesUnavailable> {
        let is_signed_in = caller.principal() != PrincipalId::ANONYMOUS;
        let is_readable = match name {
            "open" => true,
            "open/js" | "team" => is_signed_in,
            "team/js" => false,
            _ => return Ok(None),
        };
        Ok(Some(match is_readable {
            true => FoundRepository::Readable(NpmRepository {
                name: name.to_owned(),
            }),
            false => FoundRepository::Unreadable,
        }))
    }

    async fn writable(
        &self,
        caller: &Caller,
        name: &str,
    ) -> Result<bool, NpmRepositoriesUnavailable> {
        Ok(caller.principal() != PrincipalId::ANONYMOUS && name == "team")
    }
}

/// `js@1.0.0` kept in `team`.
fn holding_js_in_team() -> Packages {
    let packages = Packages::answering(Answering::Kept);
    let document = json!({
        "name": "js",
        "versions": { "1.0.0": {
            "name": "js",
            "version": "1.0.0",
            "dist": { "integrity": HELLO_INTEGRITY }
        }},
        "_attachments": { "js-1.0.0.tgz": { "data": "aGVsbG8=", "length": 5 } }
    });
    let publication = Publication::read("js", &serde_json::to_vec(&document).unwrap())
        .expect("a valid publication");
    packages
        .kept
        .lock()
        .unwrap()
        .push(("team".to_owned(), publication));
    packages
}

async fn request(method: Method, path: &str, token: Option<&str>) -> Answer {
    let mut request = Request::builder()
        .method(method)
        .uri(path)
        .header("content-type", "application/json");
    if let Some(token) = token {
        request = request.header("authorization", format!("Bearer {token}"));
    }
    send(
        Nested,
        holding_js_in_team(),
        request.body(Body::from("{}")).expect("a request"),
    )
    .await
}

#[tokio::test]
async fn asks_an_anonymous_reader_to_sign_in_for_a_package_of_a_repository_only_tokens_read() {
    let answer = request(Method::GET, "/npm/open/js/left-pad", None).await;

    assert_eq!(answer.status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn asks_an_anonymous_publisher_to_sign_in_to_a_repository_only_tokens_read() {
    let answer = request(Method::PUT, "/npm/open/js/left-pad", None).await;

    assert_eq!(answer.status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn asks_an_anonymous_tagger_to_sign_in_to_a_repository_only_tokens_read() {
    let answer = request(
        Method::GET,
        "/npm/open/js/-/package/left-pad/dist-tags",
        None,
    )
    .await;

    assert_eq!(answer.status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn asks_an_anonymous_auditor_to_sign_in_to_a_repository_only_tokens_read() {
    let answer = request(
        Method::POST,
        "/npm/open/js/-/npm/v1/security/advisories/bulk",
        None,
    )
    .await;

    assert_eq!(answer.status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn never_serves_a_tarball_from_a_shorter_repository_than_its_path_names() {
    let answer = request(Method::GET, "/npm/team/js/-/js-1.0.0.tgz", Some(TOKEN)).await;

    assert_eq!(answer.status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn answers_a_repository_the_caller_may_not_read_as_one_nobody_declared() {
    let unreadable = request(Method::GET, "/npm/team/js/left-pad", Some(TOKEN)).await;
    let undeclared = request(Method::GET, "/npm/nobody/js/left-pad", Some(TOKEN)).await;

    assert_eq!(
        (unreadable.status, unreadable.headers, unreadable.body),
        (undeclared.status, undeclared.headers, undeclared.body)
    );
}
