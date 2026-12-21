//! The pull half of the OCI distribution specification, spoken over HTTP.

use crate::oci;

use axum::http::{Method, StatusCode};
use oci::{OCI_MANIFEST, Registry, blob};

#[tokio::test]
async fn describes_a_manifest_by_digest_without_sending_it() {
    let registry = Registry::start().await;
    let (manifest, digest) = registry.pushed_manifest("v1").await;
    let uri = format!("/v2/{}/manifests/{digest}", registry.name);
    let response = registry.send(Method::HEAD, &uri, &[], Vec::new()).await;
    assert_eq!(response.status, StatusCode::OK);
    assert_eq!(response.header("content-type"), Some(OCI_MANIFEST));
    assert_eq!(
        response.header("docker-content-digest"),
        Some(digest.as_str())
    );
    assert_eq!(
        response.header("content-length"),
        Some(manifest.len().to_string().as_str())
    );
    assert!(response.body.is_empty());
}

#[tokio::test]
async fn describes_a_manifest_by_tag() {
    let registry = Registry::start().await;
    let (_, digest) = registry.pushed_manifest("v1").await;
    let uri = format!("/v2/{}/manifests/v1", registry.name);
    let response = registry.send(Method::HEAD, &uri, &[], Vec::new()).await;
    assert_eq!(response.status, StatusCode::OK);
    assert_eq!(
        response.header("docker-content-digest"),
        Some(digest.as_str())
    );
}

#[tokio::test]
async fn answers_not_found_to_head_for_a_manifest_never_pushed_here() {
    let registry = Registry::start().await;
    let (digest, _) = blob(64);
    let uri = format!("/v2/{}/manifests/{digest}", registry.name);
    let response = registry.send(Method::HEAD, &uri, &[], Vec::new()).await;
    assert_eq!(response.status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn lists_a_repositorys_tags_in_lexical_order() {
    let registry = Registry::start().await;
    for tag in ["v2", "latest", "v1"] {
        registry.pushed_manifest(tag).await;
    }
    let response = registry.tag_list("").await;
    assert_eq!(response.status, StatusCode::OK);
    assert_eq!(response.json()["name"], registry.name.as_str());
    assert_eq!(
        response.json()["tags"],
        serde_json::json!(["latest", "v1", "v2"])
    );
}

#[tokio::test]
async fn lists_no_tags_for_a_repository_with_none() {
    let registry = Registry::start().await;
    let response = registry.tag_list("").await;
    assert_eq!(response.status, StatusCode::OK);
    assert_eq!(response.json()["tags"], serde_json::json!([]));
}

#[tokio::test]
async fn limits_the_tag_list_and_links_to_the_rest() {
    let registry = Registry::start().await;
    for tag in ["a", "b", "c"] {
        registry.pushed_manifest(tag).await;
    }
    let response = registry.tag_list("?n=2").await;
    assert_eq!(response.json()["tags"], serde_json::json!(["a", "b"]));
    assert_eq!(
        response.header("link"),
        Some(format!("</v2/{}/tags/list?n=2&last=b>; rel=\"next\"", registry.name).as_str())
    );
}

#[tokio::test]
async fn starts_the_tag_list_after_the_last_tag_given() {
    let registry = Registry::start().await;
    for tag in ["a", "b", "c"] {
        registry.pushed_manifest(tag).await;
    }
    let response = registry.tag_list("?last=a").await;
    assert_eq!(response.json()["tags"], serde_json::json!(["b", "c"]));
    assert_eq!(response.header("link"), None);
}

#[tokio::test]
async fn refuses_the_tag_list_of_a_repository_nobody_declared() {
    let registry = Registry::start().await;
    let response = registry
        .send(
            Method::GET,
            "/v2/undeclared/name/tags/list",
            &[],
            Vec::new(),
        )
        .await;
    assert_eq!(response.status, StatusCode::NOT_FOUND);
    assert_eq!(response.error_code(), Some("NAME_UNKNOWN".to_owned()));
}

#[tokio::test]
async fn an_npm_repository_is_unknown_to_an_oci_client() {
    let name = format!("npm/{}", uuid::Uuid::now_v7().simple());
    let registry = Registry::declaring_all(&[format!("{name};ecosystem=npm")]).await;
    let uri = format!("/v2/{name}/tags/list");

    let response = registry.send(Method::GET, &uri, &[], Vec::new()).await;

    assert_eq!(response.status, StatusCode::NOT_FOUND);
    assert_eq!(response.error_code(), Some("NAME_UNKNOWN".to_owned()));
}
