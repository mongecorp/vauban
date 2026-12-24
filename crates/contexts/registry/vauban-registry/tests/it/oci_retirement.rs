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

/// A retired remote of a registry of two images, tagged as the fields here, holding one of them.
struct RetiredRemote {
    served: oci::Served,
    remote: Registry,
    held: String,
    other: String,
}

impl RetiredRemote {
    async fn start() -> Self {
        let upstream = Registry::start().await;
        let (_, held) = upstream.pushed_manifest("held").await;
        let (_, other) = upstream.pushed_manifest("other").await;
        let served = upstream.serve().await;
        let remote = Registry::mirroring(&served.repository_url(&upstream.name)).await;
        remote.manifest(&held).await;
        remote.retire().await;
        Self {
            served,
            remote,
            held,
            other,
        }
    }
}

#[tokio::test]
async fn still_serves_what_a_retired_remote_holds() {
    let retired = RetiredRemote::start().await;

    let pulled = retired.remote.manifest(&retired.held).await;

    assert_eq!(pulled.status, StatusCode::OK);
}

#[tokio::test]
async fn answers_a_tag_or_an_image_a_retired_remote_never_held_as_unknown_asking_its_upstream_nothing()
 {
    let retired = RetiredRemote::start().await;
    let asked = retired.served.requests();

    let by_tag = retired.remote.manifest("other").await;
    let by_digest = retired.remote.manifest(&retired.other).await;

    assert_eq!(
        (by_tag.status, by_tag.error_code()),
        (StatusCode::NOT_FOUND, Some("MANIFEST_UNKNOWN".to_owned()))
    );
    assert_eq!(by_digest.status, StatusCode::NOT_FOUND);
    assert_eq!(retired.served.requests(), asked);
}

#[tokio::test]
async fn answers_an_image_never_pulled_below_a_retired_remote_as_unknown() {
    let upstream = Registry::start().await;
    upstream.pushed_manifest("v1").await;
    let served = upstream.serve().await;
    let remote = Registry::mirroring(&served.registry_url()).await;
    remote.retire().await;

    let pulled = remote.manifest_below(&upstream.name, "v1").await;

    assert_eq!(
        (pulled.status, pulled.error_code(), served.requests()),
        (
            StatusCode::NOT_FOUND,
            Some("MANIFEST_UNKNOWN".to_owned()),
            0
        )
    );
}

#[tokio::test]
async fn fetches_again_through_a_remote_back_in_service() {
    let retired = RetiredRemote::start().await;
    retired.remote.unretire().await;

    let pulled = retired.remote.manifest("other").await;

    assert_eq!(pulled.status, StatusCode::OK);
}
