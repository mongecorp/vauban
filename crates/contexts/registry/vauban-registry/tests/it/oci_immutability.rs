//! Immutable repositories: a released tag never points at another manifest.

use crate::oci;

use axum::http::{Method, StatusCode};
use oci::{Accounted, OCI_MANIFEST, Registry};

async fn released() -> Registry {
    let name = format!("released/{}", uuid::Uuid::now_v7().simple());
    Registry::declaring_all(&[format!("{name};immutable")]).await
}

async fn push(registry: &Registry, manifest: Vec<u8>, tag: &str) -> oci::Response {
    let uri = format!("/v2/{}/manifests/{tag}", registry.name);
    registry
        .send(
            Method::PUT,
            &uri,
            &[("content-type", OCI_MANIFEST)],
            manifest,
        )
        .await
}

#[tokio::test]
async fn refuses_to_repoint_a_tag_in_an_immutable_repository() {
    let registry = released().await;
    let (_, first) = registry.pushed_manifest("1.0").await;
    let (other, _) = registry.image_manifest().await;
    let response = push(&registry, other, "1.0").await;
    assert_eq!(response.status, StatusCode::FORBIDDEN);
    assert_eq!(response.error_code(), Some("DENIED".to_owned()));
    let tagged = registry.manifest("1.0").await;
    assert_eq!(tagged.header("docker-content-digest"), Some(first.as_str()));
}

#[tokio::test]
async fn accepts_the_same_manifest_pushed_again_under_its_tag() {
    let registry = released().await;
    let (manifest, _) = registry.pushed_manifest("1.0").await;
    let response = push(&registry, manifest, "1.0").await;
    assert_eq!(response.status, StatusCode::CREATED);
}

#[tokio::test]
async fn records_a_refused_tag_move_in_the_audit_trail() {
    let registry = released().await;
    registry.pushed_manifest("1.0").await;
    let (other, digest) = registry.image_manifest().await;
    push(&registry, other, "1.0").await;
    assert_eq!(
        registry.accounted(),
        [Accounted::TagMoveRefused {
            repository: registry.name.clone(),
            digest,
            tag: "1.0".to_owned(),
        }]
    );
}

#[tokio::test]
async fn a_repository_without_the_rule_still_moves_its_tags() {
    let registry = Registry::start().await;
    registry.pushed_manifest("latest").await;
    let (other, digest) = registry.image_manifest().await;
    assert_eq!(
        push(&registry, other, "latest").await.status,
        StatusCode::CREATED
    );
    let tagged = registry.manifest("latest").await;
    assert_eq!(
        tagged.header("docker-content-digest"),
        Some(digest.as_str())
    );
}
