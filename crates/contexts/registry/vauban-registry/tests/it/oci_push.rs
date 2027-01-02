//! The push half of the OCI distribution specification, spoken over HTTP.

use std::time::Duration;

use crate::oci;

use axum::http::{Method, StatusCode, header};
use oci::{OCI_INDEX, OCI_MANIFEST, Registry, blob};
use vauban_memory_budget::{MIB, MemoryBudget};

#[tokio::test]
async fn answers_the_version_check_to_a_client_holding_a_token() {
    let registry = Registry::start().await;
    let authorization = format!("Bearer {}", registry.holder(&[], &[]).await);
    let response = registry
        .send(
            Method::GET,
            "/v2/",
            &[("authorization", &authorization)],
            Vec::new(),
        )
        .await;
    assert_eq!(response.status, StatusCode::OK);
    assert_eq!(
        response.header("docker-distribution-api-version"),
        Some("registry/2.0")
    );
}

#[tokio::test]
async fn stores_a_blob_pushed_in_one_request() {
    let registry = Registry::start().await;
    let (digest, content) = blob(1024);
    let uri = format!("/v2/{}/blobs/uploads/?digest={digest}", registry.name);
    let response = registry.send(Method::POST, &uri, &[], content).await;
    assert_eq!(response.status, StatusCode::CREATED);
    assert_eq!(
        response.header("location"),
        Some(format!("/v2/{}/blobs/{digest}", registry.name).as_str())
    );
    assert_eq!(
        response.header("docker-content-digest"),
        Some(digest.as_str())
    );
    assert!(registry.holds_blob(&digest).await);
}

#[tokio::test]
async fn stores_a_blob_pushed_in_chunks() {
    let registry = Registry::start().await;
    let (digest, content) = blob(3000);
    let location = registry.start_upload().await;
    let first = registry
        .send(
            Method::PATCH,
            &location,
            &[("content-range", "0-1999")],
            content[..2000].to_vec(),
        )
        .await;
    assert_eq!(first.status, StatusCode::ACCEPTED);
    assert_eq!(first.header("range"), Some("0-1999"));
    let location = first.header("location").expect("a location").to_owned();
    let last = registry
        .send(
            Method::PATCH,
            &location,
            &[("content-range", "2000-2999")],
            content[2000..].to_vec(),
        )
        .await;
    let location = last.header("location").expect("a location").to_owned();
    let closed = registry
        .send(
            Method::PUT,
            &format!("{location}?digest={digest}"),
            &[],
            Vec::new(),
        )
        .await;
    assert_eq!(closed.status, StatusCode::CREATED);
    assert!(registry.holds_blob(&digest).await);
}

#[tokio::test]
async fn stores_a_blob_whose_last_chunk_comes_with_the_digest() {
    let registry = Registry::start().await;
    let (digest, content) = blob(3000);
    let location = registry.start_upload().await;
    registry
        .send(Method::PATCH, &location, &[], content[..1000].to_vec())
        .await;
    let closed = registry
        .send(
            Method::PUT,
            &format!("{location}?digest={digest}"),
            &[],
            content[1000..].to_vec(),
        )
        .await;
    assert_eq!(closed.status, StatusCode::CREATED);
    assert!(registry.holds_blob(&digest).await);
}

#[tokio::test]
async fn refuses_a_chunk_out_of_order() {
    let registry = Registry::start().await;
    let location = registry.start_upload().await;
    let response = registry
        .send(
            Method::PATCH,
            &location,
            &[("content-range", "5-9")],
            vec![0; 5],
        )
        .await;
    assert_eq!(response.status, StatusCode::RANGE_NOT_SATISFIABLE);
}

#[tokio::test]
async fn reports_how_much_of_an_upload_it_holds() {
    let registry = Registry::start().await;
    let location = registry.start_upload().await;
    registry
        .send(Method::PATCH, &location, &[], vec![0; 100])
        .await;
    let response = registry.send(Method::GET, &location, &[], Vec::new()).await;
    assert_eq!(response.status, StatusCode::NO_CONTENT);
    assert_eq!(response.header("range"), Some("0-99"));
}

#[tokio::test]
async fn refuses_a_blob_whose_bytes_do_not_match_its_digest() {
    let registry = Registry::start().await;
    let (digest, _) = blob(1024);
    let (_, other_content) = blob(1024);
    let uri = format!("/v2/{}/blobs/uploads/?digest={digest}", registry.name);
    let response = registry.send(Method::POST, &uri, &[], other_content).await;
    assert_eq!(response.status, StatusCode::BAD_REQUEST);
    assert_eq!(response.error_code(), Some("DIGEST_INVALID".to_owned()));
    assert!(!registry.holds_blob(&digest).await);
}

#[tokio::test]
async fn refuses_a_push_to_a_repository_nobody_declared() {
    let registry = Registry::start().await;
    let response = registry
        .send(
            Method::POST,
            "/v2/undeclared/name/blobs/uploads/",
            &[],
            Vec::new(),
        )
        .await;
    assert_eq!(response.status, StatusCode::NOT_FOUND);
    assert_eq!(response.error_code(), Some("NAME_UNKNOWN".to_owned()));
}

#[tokio::test]
async fn mounts_a_blob_already_stored_without_its_bytes() {
    let registry = Registry::start().await;
    let (digest, _) = registry.stored_blob(1024).await;
    let uri = format!(
        "/v2/{}/blobs/uploads/?mount={digest}&from={}",
        registry.name, registry.name
    );
    let response = registry.send(Method::POST, &uri, &[], Vec::new()).await;
    assert_eq!(response.status, StatusCode::CREATED);
    assert_eq!(
        response.header("docker-content-digest"),
        Some(digest.as_str())
    );
}

#[tokio::test]
async fn starts_an_upload_when_the_blob_to_mount_is_unknown() {
    let registry = Registry::start().await;
    let (digest, _) = blob(1024);
    let uri = format!(
        "/v2/{}/blobs/uploads/?mount={digest}&from=elsewhere",
        registry.name
    );
    let response = registry.send(Method::POST, &uri, &[], Vec::new()).await;
    assert_eq!(response.status, StatusCode::ACCEPTED);
}

#[tokio::test]
async fn tells_whether_it_holds_a_blob() {
    let registry = Registry::start().await;
    let (digest, _) = registry.uploaded_blob(1024).await;
    let (unknown, _) = blob(1024);
    let held = registry
        .send(
            Method::HEAD,
            &format!("/v2/{}/blobs/{digest}", registry.name),
            &[],
            Vec::new(),
        )
        .await;
    assert_eq!(held.status, StatusCode::OK);
    assert_eq!(held.header(header::CONTENT_LENGTH.as_str()), Some("1024"));
    let missing = registry
        .send(
            Method::HEAD,
            &format!("/v2/{}/blobs/{unknown}", registry.name),
            &[],
            Vec::new(),
        )
        .await;
    assert_eq!(missing.status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn stores_a_manifest_under_a_tag() {
    let registry = Registry::start().await;
    let (manifest, digest) = registry.image_manifest().await;
    let uri = format!("/v2/{}/manifests/latest", registry.name);
    let response = registry
        .send(
            Method::PUT,
            &uri,
            &[("content-type", OCI_MANIFEST)],
            manifest,
        )
        .await;
    assert_eq!(response.status, StatusCode::CREATED);
    assert_eq!(
        response.header("location"),
        Some(format!("/v2/{}/manifests/{digest}", registry.name).as_str())
    );
    assert_eq!(
        response.header("docker-content-digest"),
        Some(digest.as_str())
    );
}

#[tokio::test]
async fn stores_a_manifest_by_its_digest() {
    let registry = Registry::start().await;
    let (manifest, digest) = registry.image_manifest().await;
    let uri = format!("/v2/{}/manifests/{digest}", registry.name);
    let response = registry
        .send(
            Method::PUT,
            &uri,
            &[("content-type", OCI_MANIFEST)],
            manifest,
        )
        .await;
    assert_eq!(response.status, StatusCode::CREATED);
}

#[tokio::test]
async fn refuses_a_manifest_that_references_a_blob_it_does_not_hold() {
    let registry = Registry::start().await;
    let (missing, _) = blob(512);
    let (config, _) = registry.stored_blob(64).await;
    let manifest = oci::image_manifest(&config, &[&missing]);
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
}

#[tokio::test]
async fn refuses_a_manifest_whose_digest_is_not_the_one_named() {
    let registry = Registry::start().await;
    let (manifest, _) = registry.image_manifest().await;
    let (other, _) = blob(16);
    let uri = format!("/v2/{}/manifests/{other}", registry.name);
    let response = registry
        .send(
            Method::PUT,
            &uri,
            &[("content-type", OCI_MANIFEST)],
            manifest,
        )
        .await;
    assert_eq!(response.status, StatusCode::BAD_REQUEST);
    assert_eq!(response.error_code(), Some("DIGEST_INVALID".to_owned()));
}

#[tokio::test]
async fn refuses_a_body_that_is_not_a_manifest() {
    let registry = Registry::start().await;
    let uri = format!("/v2/{}/manifests/latest", registry.name);
    let response = registry
        .send(
            Method::PUT,
            &uri,
            &[("content-type", OCI_MANIFEST)],
            b"not json".to_vec(),
        )
        .await;
    assert_eq!(response.status, StatusCode::BAD_REQUEST);
    assert_eq!(response.error_code(), Some("MANIFEST_INVALID".to_owned()));
}

async fn pushed_image_manifest(manifest: serde_json::Value) -> oci::Response {
    let registry = Registry::start().await;
    let uri = format!("/v2/{}/manifests/latest", registry.name);
    registry
        .send(
            Method::PUT,
            &uri,
            &[("content-type", OCI_MANIFEST)],
            manifest.to_string().into_bytes(),
        )
        .await
}

fn descriptor(media_type: &str) -> serde_json::Value {
    let (digest, _) = blob(2);
    serde_json::json!({ "mediaType": media_type, "digest": digest, "size": 2 })
}

fn config() -> serde_json::Value {
    descriptor("application/vnd.oci.image.config.v1+json")
}

fn layer() -> serde_json::Value {
    descriptor("application/vnd.oci.image.layer.v1.tar+gzip")
}

fn without(mut descriptor: serde_json::Value, field: &str) -> serde_json::Value {
    descriptor
        .as_object_mut()
        .expect("a descriptor is an object")
        .remove(field);
    descriptor
}

fn image_manifest(config: serde_json::Value, layers: serde_json::Value) -> serde_json::Value {
    serde_json::json!({ "schemaVersion": 2, "mediaType": OCI_MANIFEST, "config": config, "layers": layers })
}

/// Refused as invalid, the answer naming `field`.
fn refused_for_lacking(response: &oci::Response, field: &str) -> bool {
    response.status == StatusCode::BAD_REQUEST
        && response.error_code().as_deref() == Some("MANIFEST_INVALID")
        && response
            .error_message()
            .is_some_and(|message| message.contains(&format!("`{field}`")))
}

#[tokio::test]
async fn refuses_an_image_manifest_that_names_no_config() {
    let manifest =
        serde_json::json!({ "schemaVersion": 2, "mediaType": OCI_MANIFEST, "layers": [] });
    let response = pushed_image_manifest(manifest).await;
    assert!(refused_for_lacking(&response, "config"));
}

#[tokio::test]
async fn refuses_an_image_manifest_that_lists_no_layers() {
    let manifest =
        serde_json::json!({ "schemaVersion": 2, "mediaType": OCI_MANIFEST, "config": config() });
    let response = pushed_image_manifest(manifest).await;
    assert!(refused_for_lacking(&response, "layers"));
}

#[tokio::test]
async fn refuses_an_image_manifest_whose_config_names_no_media_type() {
    let manifest = image_manifest(without(config(), "mediaType"), serde_json::json!([]));
    let response = pushed_image_manifest(manifest).await;
    assert!(refused_for_lacking(&response, "mediaType"));
}

#[tokio::test]
async fn refuses_an_image_manifest_whose_config_names_no_digest() {
    let manifest = image_manifest(without(config(), "digest"), serde_json::json!([]));
    let response = pushed_image_manifest(manifest).await;
    assert!(refused_for_lacking(&response, "digest"));
}

#[tokio::test]
async fn refuses_an_image_manifest_whose_config_names_no_size() {
    let manifest = image_manifest(without(config(), "size"), serde_json::json!([]));
    let response = pushed_image_manifest(manifest).await;
    assert!(refused_for_lacking(&response, "size"));
}

#[tokio::test]
async fn refuses_an_image_manifest_with_a_layer_that_names_no_media_type() {
    let manifest = image_manifest(config(), serde_json::json!([without(layer(), "mediaType")]));
    let response = pushed_image_manifest(manifest).await;
    assert!(refused_for_lacking(&response, "mediaType"));
}

#[tokio::test]
async fn refuses_an_image_manifest_with_a_layer_that_names_no_digest() {
    let manifest = image_manifest(config(), serde_json::json!([without(layer(), "digest")]));
    let response = pushed_image_manifest(manifest).await;
    assert!(refused_for_lacking(&response, "digest"));
}

#[tokio::test]
async fn refuses_an_image_manifest_with_a_layer_that_names_no_size() {
    let manifest = image_manifest(config(), serde_json::json!([without(layer(), "size")]));
    let response = pushed_image_manifest(manifest).await;
    assert!(refused_for_lacking(&response, "size"));
}

#[tokio::test]
async fn stores_an_image_index_which_names_no_config() {
    let registry = Registry::start().await;
    let uri = format!("/v2/{}/manifests/latest", registry.name);
    let index = serde_json::json!({ "schemaVersion": 2, "mediaType": OCI_INDEX, "manifests": [] });
    let response = registry
        .send(
            Method::PUT,
            &uri,
            &[("content-type", OCI_INDEX)],
            index.to_string().into_bytes(),
        )
        .await;
    assert_eq!(response.status, StatusCode::CREATED);
}

#[tokio::test]
async fn records_a_pushed_artefact_for_analysis() {
    let registry = Registry::start().await;
    let (manifest, digest) = registry.image_manifest().await;
    let uri = format!("/v2/{}/manifests/latest", registry.name);
    registry
        .send(
            Method::PUT,
            &uri,
            &[("content-type", OCI_MANIFEST)],
            manifest,
        )
        .await;
    let events = registry.ingested(&digest).await;
    assert_eq!(events.len(), 1);
    assert_eq!(events[0]["repository"], registry.name.as_str());
    assert_eq!(events[0]["media_type"], OCI_MANIFEST);
}

#[tokio::test]
async fn names_who_pushed_the_artefact_it_records_for_analysis() {
    let registry = Registry::start().await;
    let pusher = registry.holder(&[], &[]).await;
    let (_, digest) = registry
        .pushed_manifest_as(&pusher, &registry.name, "v1")
        .await;
    let events = registry.ingested(&digest).await;
    assert_eq!(
        events[0]["pushed_by"],
        registry.principal_of(&pusher).as_uuid().to_string()
    );
}

#[tokio::test]
async fn records_nothing_for_a_refused_manifest() {
    let registry = Registry::start().await;
    let (missing, _) = blob(512);
    let (config, _) = registry.stored_blob(64).await;
    let manifest = oci::image_manifest(&config, &[&missing]);
    let digest = oci::blob_digest(&manifest);
    let uri = format!("/v2/{}/manifests/latest", registry.name);
    registry
        .send(
            Method::PUT,
            &uri,
            &[("content-type", OCI_MANIFEST)],
            manifest,
        )
        .await;
    assert!(registry.ingested(&digest).await.is_empty());
}

#[tokio::test]
async fn serves_back_a_blob_it_holds() {
    let registry = Registry::start().await;
    let (digest, content) = registry.uploaded_blob(1024).await;
    let response = registry
        .send(
            Method::GET,
            &format!("/v2/{}/blobs/{digest}", registry.name),
            &[],
            Vec::new(),
        )
        .await;
    assert_eq!(response.status, StatusCode::OK);
    assert_eq!(
        response.header("docker-content-digest"),
        Some(digest.as_str())
    );
    assert_eq!(response.body, content);
}

#[tokio::test]
async fn answers_blob_unknown_for_a_blob_it_does_not_hold() {
    let registry = Registry::start().await;
    let (digest, _) = blob(1024);
    let response = registry
        .send(
            Method::GET,
            &format!("/v2/{}/blobs/{digest}", registry.name),
            &[],
            Vec::new(),
        )
        .await;
    assert_eq!(response.status, StatusCode::NOT_FOUND);
    assert_eq!(response.error_code(), Some("BLOB_UNKNOWN".to_owned()));
}

#[tokio::test]
async fn serves_back_a_pushed_manifest_by_its_digest() {
    let registry = Registry::start().await;
    let (manifest, digest) = registry.image_manifest().await;
    let uri = format!("/v2/{}/manifests/{digest}", registry.name);
    registry
        .send(
            Method::PUT,
            &uri,
            &[("content-type", OCI_MANIFEST)],
            manifest.clone(),
        )
        .await;
    let response = registry.send(Method::GET, &uri, &[], Vec::new()).await;
    assert_eq!(response.status, StatusCode::OK);
    assert_eq!(response.header("content-type"), Some(OCI_MANIFEST));
    assert_eq!(
        response.header("docker-content-digest"),
        Some(digest.as_str())
    );
    assert_eq!(response.body, manifest);
}

#[tokio::test]
async fn answers_manifest_unknown_for_a_manifest_never_pushed_here() {
    let registry = Registry::start().await;
    let (digest, _) = blob(64);
    let uri = format!("/v2/{}/manifests/{digest}", registry.name);
    let response = registry.send(Method::GET, &uri, &[], Vec::new()).await;
    assert_eq!(response.status, StatusCode::NOT_FOUND);
    assert_eq!(response.error_code(), Some("MANIFEST_UNKNOWN".to_owned()));
}

#[tokio::test]
async fn serves_back_a_pushed_manifest_by_its_tag() {
    let registry = Registry::start().await;
    let (manifest, digest) = registry.image_manifest().await;
    let uri = format!("/v2/{}/manifests/v1", registry.name);
    registry
        .send(
            Method::PUT,
            &uri,
            &[("content-type", OCI_MANIFEST)],
            manifest.clone(),
        )
        .await;
    let response = registry.send(Method::GET, &uri, &[], Vec::new()).await;
    assert_eq!(response.status, StatusCode::OK);
    assert_eq!(
        response.header("docker-content-digest"),
        Some(digest.as_str())
    );
    assert_eq!(response.body, manifest);
}

#[tokio::test]
async fn answers_manifest_unknown_for_a_tag_never_pushed_here() {
    let registry = Registry::start().await;
    let uri = format!("/v2/{}/manifests/never-pushed", registry.name);
    let response = registry.send(Method::GET, &uri, &[], Vec::new()).await;
    assert_eq!(response.status, StatusCode::NOT_FOUND);
    assert_eq!(response.error_code(), Some("MANIFEST_UNKNOWN".to_owned()));
}

#[tokio::test]
async fn refuses_a_push_to_an_npm_repository_as_to_one_nobody_declared() {
    let name = format!("npm/{}", uuid::Uuid::now_v7().simple());
    let registry = Registry::declaring_all(&[format!("{name};ecosystem=npm")]).await;
    let uri = format!("/v2/{name}/blobs/uploads/");

    let response = registry.send(Method::POST, &uri, &[], Vec::new()).await;

    assert_eq!(response.status, StatusCode::NOT_FOUND);
    assert_eq!(response.error_code(), Some("NAME_UNKNOWN".to_owned()));
}

#[tokio::test]
async fn a_manifest_waits_for_its_share_of_the_memory_others_hold() {
    let memory = MemoryBudget::of(MIB);
    let registry = Registry::start().await.within(memory.clone());
    let held = memory.share(MIB).await.expect("the budget is free");
    let pushing = registry.pushed_manifest("latest");
    tokio::pin!(pushing);

    let early = tokio::time::timeout(Duration::from_millis(500), &mut pushing).await;
    assert!(early.is_err(), "the manifest was read without a share");

    drop(held);
    pushing.await;
}
