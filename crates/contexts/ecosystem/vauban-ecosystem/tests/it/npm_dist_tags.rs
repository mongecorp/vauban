//! `npm dist-tag ls`, `add` and `rm`, as the npm client sends them.

use axum::body::Body;
use axum::http::{Method, Request, StatusCode};
use serde_json::{Value, json};
use vauban_ecosystem::domain::Publication;

use crate::support::{Answer, Answering, Packages, TOKEN, declared, send};

const HELLO_INTEGRITY: &str = "sha512-m3HSJL1i83hdltRq0+o9czGb+8KJDKra4t/3JRlnPKcjI8PZm6XBHXx6zG4UuMXaDEZjR1wuXDre9G9zvN7AQw==";

/// `package@1.0.0` kept in `team/js`, `latest` pointing at it.
fn holding(package: &str) -> Packages {
    let packages = Packages::answering(Answering::Kept);
    let document = json!({
        "name": package,
        "versions": { "1.0.0": {
            "name": package,
            "version": "1.0.0",
            "dist": { "integrity": HELLO_INTEGRITY }
        }},
        "_attachments": { "tarball.tgz": { "data": "aGVsbG8=", "length": 5 } }
    });
    let publication = Publication::read(package, &serde_json::to_vec(&document).unwrap())
        .expect("a valid publication");
    packages
        .kept
        .lock()
        .unwrap()
        .push(("team/js".to_owned(), publication));
    packages
        .tags
        .lock()
        .unwrap()
        .insert("latest".to_owned(), "1.0.0".to_owned());
    packages
}

async fn request(
    packages: &Packages,
    method: Method,
    path: &str,
    token: Option<&str>,
    body: Option<Value>,
) -> Answer {
    let mut request = Request::builder()
        .method(method)
        .uri(path)
        .header("content-type", "application/json");
    if let Some(token) = token {
        request = request.header("authorization", format!("Bearer {token}"));
    }
    let body = body.map_or(Body::empty(), |body| Body::from(body.to_string()));
    send(
        declared(),
        packages.clone(),
        request.body(body).expect("a request"),
    )
    .await
}

#[tokio::test]
async fn lists_a_package_s_dist_tags() {
    let packages = holding("left-pad");

    let answer = request(
        &packages,
        Method::GET,
        "/npm/team/js/-/package/left-pad/dist-tags",
        Some(TOKEN),
        None,
    )
    .await;

    assert_eq!(
        (answer.status, answer.body),
        (StatusCode::OK, json!({ "latest": "1.0.0" }))
    );
}

#[tokio::test]
async fn lists_a_scoped_package_s_dist_tags_named_encoded_or_raw() {
    for path in [
        "/npm/team/js/-/package/@team%2fleft-pad/dist-tags",
        "/npm/team/js/-/package/@team/left-pad/dist-tags",
    ] {
        let answer = request(
            &holding("@team/left-pad"),
            Method::GET,
            path,
            Some(TOKEN),
            None,
        )
        .await;

        assert_eq!(answer.body, json!({ "latest": "1.0.0" }), "{path}");
    }
}

#[tokio::test]
async fn points_a_dist_tag_at_a_kept_version() {
    let packages = holding("left-pad");

    let answer = request(
        &packages,
        Method::PUT,
        "/npm/team/js/-/package/left-pad/dist-tags/stable",
        Some(TOKEN),
        Some(json!("1.0.0")),
    )
    .await;

    assert_eq!(answer.status, StatusCode::CREATED);
    assert_eq!(
        packages
            .tags
            .lock()
            .unwrap()
            .get("stable")
            .map(String::as_str),
        Some("1.0.0")
    );
}

#[tokio::test]
async fn refuses_a_dist_tag_that_reads_as_a_version_or_range() {
    for tag in ["1.0.0", "%5E1"] {
        let answer = request(
            &holding("left-pad"),
            Method::PUT,
            &format!("/npm/team/js/-/package/left-pad/dist-tags/{tag}"),
            Some(TOKEN),
            Some(json!("1.0.0")),
        )
        .await;

        assert_eq!(answer.status, StatusCode::BAD_REQUEST, "{tag}");
        assert!(
            answer.body["error"]
                .as_str()
                .is_some_and(|error| error.starts_with("Tag name must not be a valid SemVer range")),
            "{tag}: {}",
            answer.body
        );
    }
}

#[tokio::test]
async fn refuses_a_dist_tag_on_a_version_not_kept() {
    let answer = request(
        &holding("left-pad"),
        Method::PUT,
        "/npm/team/js/-/package/left-pad/dist-tags/stable",
        Some(TOKEN),
        Some(json!("9.9.9")),
    )
    .await;

    assert_eq!(answer.status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn asks_an_anonymous_client_to_authenticate_before_tagging() {
    let answer = request(
        &holding("left-pad"),
        Method::PUT,
        "/npm/open/js/-/package/left-pad/dist-tags/stable",
        None,
        Some(json!("1.0.0")),
    )
    .await;

    assert_eq!(answer.status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn removes_a_dist_tag() {
    let packages = holding("left-pad");
    packages
        .tags
        .lock()
        .unwrap()
        .insert("next".to_owned(), "1.0.0".to_owned());

    let answer = request(
        &packages,
        Method::DELETE,
        "/npm/team/js/-/package/left-pad/dist-tags/next",
        Some(TOKEN),
        None,
    )
    .await;

    assert_eq!(answer.status, StatusCode::OK);
    assert!(!packages.tags.lock().unwrap().contains_key("next"));
}

#[tokio::test]
async fn refuses_to_remove_latest_as_npm_does() {
    let packages = holding("left-pad");

    let answer = request(
        &packages,
        Method::DELETE,
        "/npm/team/js/-/package/left-pad/dist-tags/latest",
        Some(TOKEN),
        None,
    )
    .await;

    assert_eq!(answer.status, StatusCode::BAD_REQUEST);
    assert!(packages.tags.lock().unwrap().contains_key("latest"));
}

#[tokio::test]
async fn a_dist_tag_the_package_does_not_have_is_not_found() {
    let answer = request(
        &holding("left-pad"),
        Method::DELETE,
        "/npm/team/js/-/package/left-pad/dist-tags/next",
        Some(TOKEN),
        None,
    )
    .await;

    assert_eq!(answer.status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn the_dist_tags_of_a_package_with_no_version_are_not_found() {
    let answer = request(
        &Packages::answering(Answering::Kept),
        Method::GET,
        "/npm/team/js/-/package/left-pad/dist-tags",
        Some(TOKEN),
        None,
    )
    .await;

    assert_eq!(answer.status, StatusCode::NOT_FOUND);
}
