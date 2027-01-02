//! `npm publish`, as the npm client sends it.

use axum::body::Body;
use axum::http::{Request, StatusCode};
use serde_json::{Value, json};
use vauban_ecosystem::infrastructure::http::npm::MAX_PUBLICATION_BYTES;
use vauban_memory_budget::MemoryBudget;

use crate::support::{Answer, Answering, Packages, TOKEN, answered_within, declared, send};

const HELLO_INTEGRITY: &str = "sha512-m3HSJL1i83hdltRq0+o9czGb+8KJDKra4t/3JRlnPKcjI8PZm6XBHXx6zG4UuMXaDEZjR1wuXDre9G9zvN7AQw==";

/// What `npm publish` sends for `left-pad@1.0.0`, whose tarball is `hello`.
fn left_pad() -> Value {
    json!({
        "_id": "left-pad",
        "name": "left-pad",
        "dist-tags": { "latest": "1.0.0" },
        "versions": {
            "1.0.0": {
                "name": "left-pad",
                "version": "1.0.0",
                "dist": {
                    "integrity": HELLO_INTEGRITY,
                    "tarball": "http://localhost/npm/team/js/left-pad/-/left-pad-1.0.0.tgz"
                }
            }
        },
        "_attachments": {
            "left-pad-1.0.0.tgz": {
                "content_type": "application/octet-stream",
                "data": "aGVsbG8=",
                "length": 5
            }
        }
    })
}

async fn put(packages: &Packages, path: &str, token: Option<&str>, body: Vec<u8>) -> Answer {
    let mut request = Request::put(path).header("content-type", "application/json");
    if let Some(token) = token {
        request = request.header("authorization", format!("Bearer {token}"));
    }
    send(
        declared(),
        packages.clone(),
        request.body(Body::from(body)).expect("a request"),
    )
    .await
}

async fn published(answering: Answering, document: Value) -> (Answer, Packages) {
    let packages = Packages::answering(answering);
    let answer = put(
        &packages,
        "/npm/team/js/left-pad",
        Some(TOKEN),
        serde_json::to_vec(&document).unwrap(),
    )
    .await;
    (answer, packages)
}

#[tokio::test]
async fn keeps_the_published_version_in_the_repository_it_was_published_to() {
    let (answer, packages) = published(Answering::Kept, left_pad()).await;

    assert_eq!(answer.status, StatusCode::CREATED);
    let kept: Vec<_> = packages
        .kept()
        .into_iter()
        .map(|(repository, publication)| {
            (
                repository,
                publication.package,
                publication.version,
                publication.tarball,
            )
        })
        .collect();
    assert_eq!(
        kept,
        [(
            "team/js".to_owned(),
            "left-pad".to_owned(),
            "1.0.0".to_owned(),
            b"hello".to_vec()
        )]
    );
}

#[tokio::test]
async fn refuses_a_tarball_its_integrity_does_not_match_and_keeps_nothing() {
    let mut document = left_pad();
    document["_attachments"]["left-pad-1.0.0.tgz"]["data"] = json!("aGVsbG8hIQ==");
    document["_attachments"]["left-pad-1.0.0.tgz"]["length"] = json!(7);

    let (answer, packages) = published(Answering::Kept, document).await;

    assert_eq!(answer.status, StatusCode::BAD_REQUEST);
    assert!(
        answer.body["error"]
            .as_str()
            .is_some_and(|error| error.contains("integrity"))
    );
    assert!(packages.kept().is_empty());
}

#[tokio::test]
async fn refuses_a_publication_sent_to_another_package() {
    let packages = Packages::answering(Answering::Kept);

    let answer = put(
        &packages,
        "/npm/team/js/right-pad",
        Some(TOKEN),
        serde_json::to_vec(&left_pad()).unwrap(),
    )
    .await;

    assert_eq!(answer.status, StatusCode::BAD_REQUEST);
    assert!(packages.kept().is_empty());
}

#[tokio::test]
async fn asks_an_anonymous_client_to_authenticate() {
    let packages = Packages::answering(Answering::Kept);

    let answer = put(
        &packages,
        "/npm/open/js/left-pad",
        None,
        serde_json::to_vec(&left_pad()).unwrap(),
    )
    .await;

    assert_eq!(
        (answer.status, answer.authenticate.as_deref()),
        (StatusCode::UNAUTHORIZED, Some("Bearer"))
    );
}

#[tokio::test]
async fn refuses_a_caller_who_may_not_publish() {
    let (answer, _) = published(Answering::NotPermitted, left_pad()).await;

    assert_eq!(answer.status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn refuses_a_reader_who_may_not_write_before_reading_the_publication() {
    let packages = Packages::answering(Answering::Kept);

    let answer = put(
        &packages,
        "/npm/read/js/left-pad",
        Some(TOKEN),
        vec![b' '; MAX_PUBLICATION_BYTES + 1],
    )
    .await;

    assert_eq!(answer.status, StatusCode::FORBIDDEN);
    assert!(packages.kept().is_empty());
}

#[tokio::test]
async fn asks_an_anonymous_client_to_authenticate_before_reading_the_publication() {
    let packages = Packages::answering(Answering::Kept);

    let answer = put(
        &packages,
        "/npm/open/js/left-pad",
        None,
        vec![b' '; MAX_PUBLICATION_BYTES + 1],
    )
    .await;

    assert_eq!(
        (answer.status, answer.authenticate.as_deref()),
        (StatusCode::UNAUTHORIZED, Some("Bearer"))
    );
    assert!(packages.kept().is_empty());
}

#[tokio::test]
async fn refuses_a_publication_into_a_retired_repository() {
    let (answer, _) = published(Answering::Retired, left_pad()).await;

    assert_eq!(answer.status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn refuses_to_publish_over_a_published_version_as_npm_says_it() {
    let (answer, _) = published(Answering::VersionTaken, left_pad()).await;

    assert_eq!(
        (answer.status, answer.body),
        (
            StatusCode::FORBIDDEN,
            json!({ "error": "You cannot publish over the previously published versions: 1.0.0." })
        )
    );
}

#[tokio::test]
async fn refuses_a_version_past_the_repository_s_quota() {
    let (answer, _) = published(Answering::QuotaExceeded, left_pad()).await;

    assert_eq!(answer.status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn is_unavailable_while_the_packages_are() {
    let (answer, _) = published(Answering::Unavailable, left_pad()).await;

    assert_eq!(answer.status, StatusCode::SERVICE_UNAVAILABLE);
}

#[tokio::test]
async fn refuses_a_publication_larger_than_it_accepts() {
    let packages = Packages::answering(Answering::Kept);

    let answer = put(
        &packages,
        "/npm/team/js/left-pad",
        Some(TOKEN),
        vec![b' '; MAX_PUBLICATION_BYTES + 1],
    )
    .await;

    assert_eq!(answer.status, StatusCode::PAYLOAD_TOO_LARGE);
    assert!(answer.body["error"].is_string());
}

#[tokio::test(start_paused = true)]
async fn refuses_for_now_a_publication_that_finds_no_memory_left() {
    let memory = MemoryBudget::of(1024);
    let _held = memory.share(1024).await.expect("the budget is free");
    let packages = Packages::answering(Answering::Kept);
    let request = Request::put("/npm/team/js/left-pad")
        .header("authorization", format!("Bearer {TOKEN}"))
        .body(Body::from(left_pad().to_string()))
        .expect("a request");

    let answer = answered_within(memory, packages.clone(), request).await;

    assert_eq!(answer.status, StatusCode::SERVICE_UNAVAILABLE);
    assert!(packages.kept().is_empty());
}

/// What `npm publish` sends for `@team/left-pad@1.0.0`, whose tarball is `hello`.
fn scoped_left_pad() -> Value {
    let mut document = left_pad();
    document["_id"] = json!("@team/left-pad");
    document["name"] = json!("@team/left-pad");
    document["versions"]["1.0.0"]["name"] = json!("@team/left-pad");
    document["_attachments"] = json!({
        "@team/left-pad-1.0.0.tgz": document["_attachments"]["left-pad-1.0.0.tgz"].clone()
    });
    document
}

async fn published_at(path: &str, document: Value) -> (Answer, Packages) {
    let packages = Packages::answering(Answering::Kept);
    let answer = put(
        &packages,
        path,
        Some(TOKEN),
        serde_json::to_vec(&document).unwrap(),
    )
    .await;
    (answer, packages)
}

fn kept_packages(packages: &Packages) -> Vec<String> {
    packages
        .kept()
        .into_iter()
        .map(|(_, publication)| publication.package)
        .collect()
}

#[tokio::test]
async fn publishes_a_scoped_package_named_with_its_scope_encoded() {
    let (answer, packages) = published_at("/npm/team/js/@team%2fleft-pad", scoped_left_pad()).await;

    assert_eq!(answer.status, StatusCode::CREATED);
    assert_eq!(kept_packages(&packages), ["@team/left-pad"]);
}

#[tokio::test]
async fn publishes_a_scoped_package_named_with_its_scope_raw() {
    let (answer, packages) = published_at("/npm/team/js/@team/left-pad", scoped_left_pad()).await;

    assert_eq!(answer.status, StatusCode::CREATED);
    assert_eq!(kept_packages(&packages), ["@team/left-pad"]);
}

#[tokio::test]
async fn refuses_to_publish_a_name_npm_no_longer_allows_for_a_new_package() {
    let mut document = left_pad();
    document["name"] = json!("JSONStream");

    let (answer, packages) = published_at("/npm/team/js/JSONStream", document).await;

    assert_eq!(answer.status, StatusCode::BAD_REQUEST);
    assert!(packages.kept().is_empty());
}

const IMMUTABLE: &str = "this registry changes no published package through a revision: \
                         a published version is immutable, and access is granted by \
                         declaration, not by npm owner";

/// `left-pad@1.0.0` kept, then `request` sent by the token holder.
async fn after_publishing(request: Request<Body>) -> (Answer, Packages) {
    let (_, packages) = published(Answering::Kept, left_pad()).await;
    let answer = send(declared(), packages.clone(), request).await;
    (answer, packages)
}

fn unpublishing(method: &str, path: &str, body: Body) -> Request<Body> {
    Request::builder()
        .method(method)
        .uri(path)
        .header("authorization", format!("Bearer {TOKEN}"))
        .header("content-type", "application/json")
        .body(body)
        .expect("a request")
}

#[tokio::test]
async fn refuses_unpublishing_a_whole_package_as_npm_prints_it_and_keeps_its_versions() {
    let (answer, packages) = after_publishing(unpublishing(
        "DELETE",
        "/npm/team/js/left-pad/-rev/1-abc",
        Body::empty(),
    ))
    .await;

    assert_eq!(
        (answer.status, answer.body, packages.kept().len()),
        (
            StatusCode::METHOD_NOT_ALLOWED,
            json!({ "error": IMMUTABLE }),
            1
        )
    );
}

#[tokio::test]
async fn refuses_unpublishing_one_version_by_the_packument_npm_sends_without_it() {
    let mut without = left_pad();
    without["versions"] = json!({});
    without.as_object_mut().unwrap().remove("_attachments");

    let (answer, packages) = after_publishing(unpublishing(
        "PUT",
        "/npm/team/js/left-pad/-rev/1-abc",
        Body::from(serde_json::to_vec(&without).unwrap()),
    ))
    .await;

    assert_eq!(
        (answer.status, answer.body, packages.kept().len()),
        (
            StatusCode::METHOD_NOT_ALLOWED,
            json!({ "error": IMMUTABLE }),
            1
        )
    );
}

#[tokio::test]
async fn refuses_removing_a_published_version_s_tarball() {
    let (answer, packages) = after_publishing(unpublishing(
        "DELETE",
        "/npm/team/js/left-pad/-/left-pad-1.0.0.tgz/-rev/1-abc",
        Body::empty(),
    ))
    .await;

    assert_eq!(
        (answer.status, answer.body, packages.kept().len()),
        (
            StatusCode::METHOD_NOT_ALLOWED,
            json!({ "error": IMMUTABLE }),
            1
        )
    );
}

#[tokio::test]
async fn refuses_unpublishing_a_scoped_package_alike() {
    let (answer, _) = after_publishing(unpublishing(
        "DELETE",
        "/npm/team/js/@acme%2fleft-pad/-rev/1-abc",
        Body::empty(),
    ))
    .await;

    assert_eq!(answer.status, StatusCode::METHOD_NOT_ALLOWED);
}

#[tokio::test]
async fn refuses_npm_owner_with_the_same_message_and_keeps_its_versions() {
    let mut owned = left_pad();
    owned["maintainers"] = json!([{ "name": "sam" }, { "name": "robin" }]);
    owned.as_object_mut().unwrap().remove("_attachments");

    let (answer, packages) = after_publishing(unpublishing(
        "PUT",
        "/npm/team/js/left-pad/-rev/1-abc",
        Body::from(serde_json::to_vec(&owned).unwrap()),
    ))
    .await;

    assert_eq!(
        (answer.status, answer.body, packages.kept().len()),
        (
            StatusCode::METHOD_NOT_ALLOWED,
            json!({ "error": IMMUTABLE }),
            1
        )
    );
}

#[tokio::test]
async fn refuses_the_user_lookup_npm_owner_makes_first_with_the_same_message() {
    for path in [
        "/npm/-/user/org.couchdb.user:someone",
        "/npm/team/js/-/user/org.couchdb.user:someone",
    ] {
        let (answer, _) = after_publishing(unpublishing("GET", path, Body::empty())).await;

        assert_eq!(
            (answer.status, answer.body),
            (
                StatusCode::METHOD_NOT_ALLOWED,
                json!({ "error": IMMUTABLE })
            ),
            "{path}"
        );
    }
}

#[tokio::test]
async fn refuses_the_user_lookup_alike_for_an_anonymous_caller() {
    let packages = Packages::answering(Answering::Kept);

    let answer = send(
        declared(),
        packages,
        Request::get("/npm/-/user/org.couchdb.user:someone")
            .body(Body::empty())
            .expect("a request"),
    )
    .await;

    assert_eq!(answer.status, StatusCode::METHOD_NOT_ALLOWED);
}

#[tokio::test]
async fn answers_npm_login_s_put_to_the_user_path_with_no_owner_refusal() {
    let (answer, _) = after_publishing(unpublishing(
        "PUT",
        "/npm/-/user/org.couchdb.user:someone",
        Body::from(r#"{"name":"someone","password":"x"}"#),
    ))
    .await;

    assert_ne!(answer.status, StatusCode::METHOD_NOT_ALLOWED);
}
