//! Retired repositories: no longer declared, kept as they were, read-only.

use crate::oci;

use axum::http::{Method, StatusCode};
use oci::{OCI_MANIFEST, Registry};

async fn retired_holding(tag: &str) -> (Registry, String) {
    let registry = Registry::start().await;
    let (_, digest) = registry.pushed_manifest(tag).await;
    registry.retire().await;
    (registry, digest)
}

#[tokio::test]
async fn refuses_a_manifest_pushed_into_a_retired_repository() {
    let (registry, _) = retired_holding("1.0").await;
    let (manifest, _) = registry.image_manifest().await;
    let uri = format!("/v2/{}/manifests/2.0", registry.name);

    let response = registry
        .send(
            Method::PUT,
            &uri,
            &[("content-type", OCI_MANIFEST)],
            manifest,
        )
        .await;

    assert_eq!(response.status, StatusCode::FORBIDDEN);
    assert_eq!(response.error_code(), Some("DENIED".to_owned()));
}

#[tokio::test]
async fn refuses_a_blob_upload_into_a_retired_repository() {
    let (registry, _) = retired_holding("1.0").await;
    let uri = format!("/v2/{}/blobs/uploads/", registry.name);

    let response = registry.send(Method::POST, &uri, &[], Vec::new()).await;

    assert_eq!(response.status, StatusCode::FORBIDDEN);
    assert_eq!(response.error_code(), Some("DENIED".to_owned()));
}

#[tokio::test]
async fn refuses_to_delete_a_manifest_from_a_retired_repository_and_keeps_it() {
    let (registry, digest) = retired_holding("1.0").await;
    let uri = format!("/v2/{}/manifests/{digest}", registry.name);

    let response = registry.send(Method::DELETE, &uri, &[], Vec::new()).await;

    assert_eq!(response.status, StatusCode::FORBIDDEN);
    assert_eq!(registry.manifest(&digest).await.status, StatusCode::OK);
}

#[tokio::test]
async fn still_serves_a_pull_from_a_retired_repository() {
    let (registry, digest) = retired_holding("1.0").await;

    let pulled = registry.manifest("1.0").await;

    assert_eq!(pulled.status, StatusCode::OK);
    assert_eq!(
        pulled.header("docker-content-digest"),
        Some(digest.as_str())
    );
}
