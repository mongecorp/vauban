//! Storage quotas: a write past a repository's quota is refused, and leaves nothing behind.

use crate::oci;

use axum::http::{Method, StatusCode};
use oci::{OCI_MANIFEST, Registry, image_manifest};

fn unique_name() -> String {
    format!("quota/{}", uuid::Uuid::now_v7().simple())
}

async fn push_over(registry: &Registry, layer_size: usize, tag: &str) -> (oci::Response, String) {
    let (config, _) = registry.stored_blob(64).await;
    let (layer, _) = registry.stored_blob(layer_size).await;
    let uri = format!("/v2/{}/manifests/{tag}", registry.name);
    let manifest = image_manifest(&config, &[&layer]);
    let response = registry
        .send(
            Method::PUT,
            &uri,
            &[("content-type", OCI_MANIFEST)],
            manifest,
        )
        .await;
    (response, layer)
}

#[tokio::test]
async fn refuses_a_manifest_that_would_take_the_repository_past_its_quota() {
    let registry = Registry::declaring_all(&[format!("{};quota=1KiB", unique_name())]).await;
    let (response, _) = push_over(&registry, 4096, "1.0").await;
    assert_eq!(response.status, StatusCode::FORBIDDEN);
    assert_eq!(response.error_code(), Some("DENIED".to_owned()));
}

#[tokio::test]
async fn a_refused_write_leaves_neither_the_tag_nor_a_reference_behind() {
    let registry = Registry::declaring_all(&[format!("{};quota=1KiB", unique_name())]).await;
    let (_, layer) = push_over(&registry, 4096, "1.0").await;
    assert_eq!(registry.manifest("1.0").await.status, StatusCode::NOT_FOUND);
    assert_eq!(registry.reference_count(&layer).await, Some(0));
}

#[tokio::test]
async fn accepts_what_fits_within_the_quota() {
    let registry = Registry::declaring_all(&[format!("{};quota=1MiB", unique_name())]).await;
    let (response, _) = push_over(&registry, 4096, "1.0").await;
    assert_eq!(response.status, StatusCode::CREATED);
}

#[tokio::test]
async fn refuses_new_uploads_once_the_repository_is_full() {
    let name = unique_name();
    let unbounded = Registry::declaring_all(std::slice::from_ref(&name)).await;
    unbounded.pushed_manifest("1.0").await;
    let full = Registry::declaring_all(&[format!("{name};quota=1")]).await;
    let uri = format!("/v2/{name}/blobs/uploads/");
    let response = full.send(Method::POST, &uri, &[], Vec::new()).await;
    assert_eq!(response.status, StatusCode::FORBIDDEN);
    assert_eq!(response.error_code(), Some("DENIED".to_owned()));
}

async fn appended(registry: &Registry, location: &str, size: usize) -> oci::Response {
    let length = size.to_string();
    registry
        .send(
            Method::PATCH,
            location,
            &[("content-length", length.as_str())],
            vec![7; size],
        )
        .await
}

#[tokio::test]
async fn accepts_an_append_that_brings_the_upload_to_the_quota() {
    let registry = Registry::declaring_all(&[format!("{};quota=1KiB", unique_name())]).await;
    let location = registry.start_upload().await;
    let response = appended(&registry, &location, 1024).await;
    assert_eq!(response.status, StatusCode::ACCEPTED);
}

#[tokio::test]
async fn refuses_an_append_declared_one_byte_past_the_quota() {
    let registry = Registry::declaring_all(&[format!("{};quota=1KiB", unique_name())]).await;
    let location = registry.start_upload().await;
    let response = appended(&registry, &location, 1025).await;
    assert_eq!(response.status, StatusCode::FORBIDDEN);
    assert_eq!(response.error_code(), Some("DENIED".to_owned()));
}

#[tokio::test]
async fn refuses_an_append_past_the_quota_counting_what_the_upload_already_received() {
    let registry = Registry::declaring_all(&[format!("{};quota=1KiB", unique_name())]).await;
    let location = registry.start_upload().await;
    appended(&registry, &location, 1024).await;
    let response = appended(&registry, &location, 1).await;
    assert_eq!(response.status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn refuses_an_append_without_a_declared_length_once_the_upload_holds_the_quota() {
    let registry = Registry::declaring_all(&[format!("{};quota=1KiB", unique_name())]).await;
    let location = registry.start_upload().await;
    appended(&registry, &location, 1024).await;
    let response = registry
        .send_streamed(Method::PATCH, &location, vec![7; 1])
        .await;
    assert_eq!(response.status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn refuses_an_append_past_the_quota_counting_what_the_repository_holds() {
    let name = unique_name();
    let unbounded = Registry::declaring_all(std::slice::from_ref(&name)).await;
    unbounded.pushed_manifest("1.0").await;
    let held = unbounded.usage().await;
    let bounded = Registry::declaring_all(&[format!("{name};quota={}", held + 1024)]).await;
    let location = bounded.start_upload().await;
    let response = appended(&bounded, &location, 1025).await;
    assert_eq!(response.status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn keeps_the_upload_going_after_refusing_an_append_past_the_quota() {
    let registry = Registry::declaring_all(&[format!("{};quota=1KiB", unique_name())]).await;
    let location = registry.start_upload().await;
    appended(&registry, &location, 1000).await;
    appended(&registry, &location, 100).await;
    let response = appended(&registry, &location, 24).await;
    assert_eq!(response.status, StatusCode::ACCEPTED);
    assert_eq!(response.header("range"), Some("0-1023"));
}

#[tokio::test]
async fn refuses_closing_an_upload_with_a_last_chunk_declared_past_the_quota() {
    let registry = Registry::declaring_all(&[format!("{};quota=1KiB", unique_name())]).await;
    let location = registry.start_upload().await;
    let chunk = vec![7; 1025];
    let digest = oci::blob_digest(&chunk);
    let uri = format!("{location}?digest={digest}");
    let response = registry
        .send(Method::PUT, &uri, &[("content-length", "1025")], chunk)
        .await;
    assert_eq!(response.status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn refuses_a_monolithic_upload_declared_past_the_quota() {
    let registry = Registry::declaring_all(&[format!("{};quota=1KiB", unique_name())]).await;
    let blob = vec![7; 1025];
    let uri = format!(
        "/v2/{}/blobs/uploads/?digest={}",
        registry.name,
        oci::blob_digest(&blob)
    );
    let response = registry
        .send(Method::POST, &uri, &[("content-length", "1025")], blob)
        .await;
    assert_eq!(response.status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn refuses_an_append_of_no_declared_length_that_streams_past_the_quota() {
    let registry = Registry::declaring_all(&[format!("{};quota=1KiB", unique_name())]).await;
    let location = registry.start_upload().await;
    appended(&registry, &location, 1000).await;
    let response = registry
        .send_streamed(Method::PATCH, &location, vec![7; 100])
        .await;
    assert_eq!(response.status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn keeps_what_an_upload_received_within_the_quota_when_a_stream_crosses_it() {
    let registry = Registry::declaring_all(&[format!("{};quota=1KiB", unique_name())]).await;
    let location = registry.start_upload().await;
    appended(&registry, &location, 1000).await;
    registry
        .send_streamed(Method::PATCH, &location, vec![7; 100])
        .await;
    assert!(registry.received_by(&location).await <= 1024);
}

/// A remote of a registry of two images, holding the first, its quota leaving no room for the other.
struct FullRemote {
    served: oci::Served,
    remote: Registry,
    held: String,
    other: String,
}

impl FullRemote {
    async fn start() -> Self {
        let (held, other) = (unique_name(), unique_name());
        let origin = Registry::declaring_all(&[held.clone(), other.clone()]).await;
        origin.pushed_manifest_into(&held, "1.0").await;
        origin.pushed_manifest_into(&other, "1.0").await;
        let served = origin.serve().await;
        let declaration = format!("{}={}", unique_name(), served.registry_url());
        let remote = Registry::declaring_all(std::slice::from_ref(&declaration)).await;
        remote.manifest_below(&held, "1.0").await;
        let quota = remote.usage().await + 1;
        Registry::declaring_all(&[format!("{declaration};quota={quota}")]).await;
        Self {
            served,
            remote,
            held,
            other,
        }
    }
}

#[tokio::test]
async fn refuses_an_image_that_would_take_all_a_remote_holds_past_its_quota() {
    let full = FullRemote::start().await;

    let response = full.remote.manifest_below(&full.other, "1.0").await;

    assert_eq!(
        (response.status, response.error_code()),
        (StatusCode::FORBIDDEN, Some("DENIED".to_owned()))
    );
}

#[tokio::test]
async fn serves_what_a_remote_holds_once_its_quota_is_reached() {
    let full = FullRemote::start().await;
    full.remote.manifest_below(&full.other, "1.0").await;

    let response = full.remote.manifest_below(&full.held, "1.0").await;

    assert_eq!(response.status, StatusCode::OK);
}

#[tokio::test]
async fn an_image_below_a_remote_declared_with_a_quota_of_its_own_counts_against_that() {
    let full = FullRemote::start().await;
    full.remote.manifest_below(&full.other, "1.0").await;
    let below = format!("{}/{}", full.remote.name, full.other);
    let upstream = full.served.repository_url(&full.other);
    Registry::declaring_all(&[format!("{below}={upstream};quota=1MiB")]).await;

    let response = full.remote.manifest_below(&full.other, "1.0").await;

    assert_eq!(response.status, StatusCode::OK);
}

#[tokio::test]
async fn an_image_below_a_remote_declared_with_no_quota_is_bounded_by_none() {
    let full = FullRemote::start().await;
    full.remote.manifest_below(&full.other, "1.0").await;
    let below = format!("{}/{}", full.remote.name, full.other);
    let upstream = full.served.repository_url(&full.other);
    Registry::declaring_all(&[format!("{below}={upstream}")]).await;

    let response = full.remote.manifest_below(&full.other, "1.0").await;

    assert_eq!(response.status, StatusCode::OK);
}

#[tokio::test]
async fn a_remote_s_usage_leaves_out_an_image_below_it_with_a_line_of_its_own() {
    let full = FullRemote::start().await;
    let below = format!("{}/{}", full.remote.name, full.held);
    let upstream = full.served.repository_url(&full.held);

    Registry::declaring_all(&[format!("{below}={upstream}")]).await;

    assert_eq!(full.remote.usage().await, 0);
}

#[tokio::test]
async fn a_remote_s_usage_counts_the_images_held_below_it() {
    let full = FullRemote::start().await;

    assert!(full.remote.usage().await > 0);
}
