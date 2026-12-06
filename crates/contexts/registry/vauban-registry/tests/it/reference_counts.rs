//! Reference counts kept in the manifest's own transaction (VADR-007, DDD-3).

use crate::oci;

use axum::http::{Method, StatusCode};
use oci::{OCI_INDEX, OCI_MANIFEST, Registry};

#[tokio::test]
async fn counts_a_layer_once_for_each_manifest_that_references_it() {
    let registry = Registry::start().await;
    let (layer, _) = registry.stored_blob(512).await;
    registry.pushed_manifest_over(&layer, "a").await;
    registry.pushed_manifest_over(&layer, "b").await;
    assert_eq!(registry.reference_count(&layer).await, Some(2));
}

#[tokio::test]
async fn counts_a_manifest_pushed_twice_once() {
    let registry = Registry::start().await;
    let (layer, _) = registry.stored_blob(512).await;
    let (manifest, _) = registry.pushed_manifest_over(&layer, "a").await;
    let uri = format!("/v2/{}/manifests/again", registry.name);
    registry
        .send(
            Method::PUT,
            &uri,
            &[("content-type", OCI_MANIFEST)],
            manifest,
        )
        .await;
    assert_eq!(registry.reference_count(&layer).await, Some(1));
}

#[tokio::test]
async fn releases_a_layer_when_the_last_manifest_over_it_is_deleted() {
    let registry = Registry::start().await;
    let (layer, _) = registry.stored_blob(512).await;
    let (_, first) = registry.pushed_manifest_over(&layer, "a").await;
    let (_, second) = registry.pushed_manifest_over(&layer, "b").await;
    registry.deleted_manifest(&first).await;
    assert_eq!(registry.reference_count(&layer).await, Some(1));
    registry.deleted_manifest(&second).await;
    assert_eq!(registry.reference_count(&layer).await, Some(0));
    assert!(registry.is_unreferenced(&layer).await);
}

#[tokio::test]
async fn counts_the_platform_manifests_of_an_index() {
    let registry = Registry::start().await;
    let (amd64, amd64_digest) = registry.pushed_manifest("amd64").await;
    let index = oci::image_index(&[(&amd64, &amd64_digest)]);
    let uri = format!("/v2/{}/manifests/latest", registry.name);
    registry
        .send(Method::PUT, &uri, &[("content-type", OCI_INDEX)], index)
        .await;
    assert_eq!(registry.reference_count(&amd64_digest).await, Some(2));
}

#[tokio::test]
async fn refuses_a_manifest_over_a_blob_being_collected() {
    let registry = Registry::start().await;
    let (layer, _) = registry.stored_blob(512).await;
    registry.mark_being_collected(&layer).await;
    let (config, _) = registry.stored_blob(64).await;
    let manifest = oci::image_manifest(&config, &[&layer]);
    let uri = format!("/v2/{}/manifests/latest", registry.name);
    let response = registry
        .send(
            Method::PUT,
            &uri,
            &[("content-type", OCI_MANIFEST)],
            manifest,
        )
        .await;
    assert_eq!(response.status, StatusCode::BAD_REQUEST);
    assert_eq!(
        response.error_code(),
        Some("MANIFEST_BLOB_UNKNOWN".to_owned())
    );
    assert_eq!(
        registry.reference_count(&config).await,
        Some(0),
        "nothing is counted"
    );
}
