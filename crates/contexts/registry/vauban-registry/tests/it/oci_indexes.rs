//! Image indexes: one digest over per-platform manifests, each addressable on its own (VADR-008).

use crate::oci;

use axum::http::{Method, StatusCode};
use oci::{OCI_INDEX, Registry};

#[tokio::test]
async fn stores_an_index_over_manifests_pushed_here() {
    let registry = Registry::start().await;
    let (amd64, amd64_digest) = registry.pushed_manifest("amd64").await;
    let (arm64, arm64_digest) = registry.pushed_manifest("arm64").await;
    let index = oci::image_index(&[(&amd64, &amd64_digest), (&arm64, &arm64_digest)]);
    let uri = format!("/v2/{}/manifests/latest", registry.name);
    let response = registry
        .send(
            Method::PUT,
            &uri,
            &[("content-type", OCI_INDEX)],
            index.clone(),
        )
        .await;
    assert_eq!(response.status, StatusCode::CREATED);
    let served = registry.send(Method::GET, &uri, &[], Vec::new()).await;
    assert_eq!(served.header("content-type"), Some(OCI_INDEX));
    assert_eq!(served.body, index);
}

#[tokio::test]
async fn serves_each_platform_manifest_of_an_index_on_its_own() {
    let registry = Registry::start().await;
    let (amd64, amd64_digest) = registry.pushed_manifest("amd64").await;
    let index = oci::image_index(&[(&amd64, &amd64_digest)]);
    let uri = format!("/v2/{}/manifests/latest", registry.name);
    registry
        .send(Method::PUT, &uri, &[("content-type", OCI_INDEX)], index)
        .await;
    let platform = format!("/v2/{}/manifests/{amd64_digest}", registry.name);
    let served = registry.send(Method::GET, &platform, &[], Vec::new()).await;
    assert_eq!(served.status, StatusCode::OK);
    assert_eq!(served.body, amd64);
}

#[tokio::test]
async fn refuses_an_index_over_a_blob_that_is_not_a_manifest_here() {
    let registry = Registry::start().await;
    let (layer_digest, layer) = registry.stored_blob(512).await;
    let index = oci::image_index(&[(&layer, &layer_digest)]);
    let uri = format!("/v2/{}/manifests/latest", registry.name);
    let response = registry
        .send(Method::PUT, &uri, &[("content-type", OCI_INDEX)], index)
        .await;
    assert_eq!(response.status, StatusCode::BAD_REQUEST);
    assert_eq!(
        response.error_code(),
        Some("MANIFEST_BLOB_UNKNOWN".to_owned())
    );
}
