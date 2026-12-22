//! `npm deprecate`, as the npm client sends it: the packument it read, each version carrying the
//! message it is deprecated with, and no tarball.

use std::collections::BTreeMap;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use serde_json::{Value, json};

use crate::support::{Answer, Answering, Packages, TOKEN, declared, send};

/// The packument of `left-pad` npm sends back, `1.0.0` deprecated with `message`.
fn deprecating(message: &str) -> Value {
    json!({
        "_id": "left-pad",
        "name": "left-pad",
        "dist-tags": { "latest": "1.0.0" },
        "versions": {
            "1.0.0": { "name": "left-pad", "version": "1.0.0", "deprecated": message }
        }
    })
}

async fn deprecated(
    answering: Answering,
    path: &str,
    token: Option<&str>,
    document: Value,
) -> (Answer, Packages) {
    let packages = Packages::answering(answering);
    let mut request = Request::put(path).header("content-type", "application/json");
    if let Some(token) = token {
        request = request.header("authorization", format!("Bearer {token}"));
    }
    let answer = send(
        declared(),
        packages.clone(),
        request
            .body(Body::from(serde_json::to_vec(&document).unwrap()))
            .expect("a request"),
    )
    .await;
    (answer, packages)
}

fn versions(deprecated: &[(&str, Option<&str>)]) -> BTreeMap<String, Option<String>> {
    deprecated
        .iter()
        .map(|(version, message)| ((*version).to_owned(), message.map(str::to_owned)))
        .collect()
}

#[tokio::test]
async fn deprecates_a_version_with_the_message_npm_sent() {
    let (answer, packages) = deprecated(
        Answering::Kept,
        "/npm/team/js/left-pad",
        Some(TOKEN),
        deprecating("use right-pad"),
    )
    .await;

    assert_eq!((answer.status, answer.body), (StatusCode::OK, json!({})));
    assert_eq!(
        packages
            .deprecations()
            .into_iter()
            .map(|(repository, deprecation)| (
                repository,
                deprecation.package,
                deprecation.versions
            ))
            .collect::<Vec<_>>(),
        [(
            "team/js".to_owned(),
            "left-pad".to_owned(),
            versions(&[("1.0.0", Some("use right-pad"))])
        )]
    );
}

#[tokio::test]
async fn deprecates_a_version_no_more_with_an_empty_message() {
    let (_, packages) = deprecated(
        Answering::Kept,
        "/npm/team/js/left-pad",
        Some(TOKEN),
        deprecating(""),
    )
    .await;

    assert_eq!(
        packages.deprecations()[0].1.versions,
        versions(&[("1.0.0", None)])
    );
}

#[tokio::test]
async fn leaves_the_dist_tags_as_they_are_whatever_the_deprecation_carries() {
    let mut document = deprecating("use right-pad");
    document["dist-tags"] = json!({ "latest": "1.0.0", "next": "1.0.0" });

    let (_, packages) = deprecated(
        Answering::Kept,
        "/npm/team/js/left-pad",
        Some(TOKEN),
        document,
    )
    .await;

    assert!(packages.tags.lock().unwrap().is_empty());
}

#[tokio::test]
async fn refuses_a_message_longer_than_npm_allows_and_deprecates_nothing() {
    let (answer, packages) = deprecated(
        Answering::Kept,
        "/npm/team/js/left-pad",
        Some(TOKEN),
        deprecating(&"x".repeat(1025)),
    )
    .await;

    assert_eq!(
        (answer.status, packages.deprecations().len()),
        (StatusCode::BAD_REQUEST, 0)
    );
}

#[tokio::test]
async fn refuses_a_caller_who_may_not_write_the_repository() {
    let (answer, _) = deprecated(
        Answering::NotPermitted,
        "/npm/team/js/left-pad",
        Some(TOKEN),
        deprecating("use right-pad"),
    )
    .await;

    assert_eq!(answer.status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn asks_an_anonymous_caller_to_sign_in() {
    let (answer, _) = deprecated(
        Answering::Kept,
        "/npm/open/js/left-pad",
        None,
        deprecating("use right-pad"),
    )
    .await;

    assert_eq!(answer.status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn deprecates_a_package_named_as_npm_no_longer_allows_a_new_one() {
    let mut document = deprecating("use jsonstream-next");
    document["name"] = json!("JSONStream");

    let (answer, packages) = deprecated(
        Answering::Kept,
        "/npm/team/js/JSONStream",
        Some(TOKEN),
        document,
    )
    .await;

    assert_eq!(
        (answer.status, packages.deprecations().len()),
        (StatusCode::OK, 1)
    );
}
