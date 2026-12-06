//! Deleting what was pushed: manifests by digest; blobs are left to garbage collection.

use crate::oci;

use axum::http::{Method, StatusCode};
use oci::{Accounted, Registry};

#[tokio::test]
async fn deletes_a_manifest_by_digest_and_the_tags_on_it() {
    let registry = Registry::start().await;
    let (_, digest) = registry.pushed_manifest("v1").await;
    let uri = format!("/v2/{}/manifests/{digest}", registry.name);
    let deleted = registry.send(Method::DELETE, &uri, &[], Vec::new()).await;
    assert_eq!(deleted.status, StatusCode::ACCEPTED);
    let read = registry.send(Method::GET, &uri, &[], Vec::new()).await;
    assert_eq!(read.status, StatusCode::NOT_FOUND);
    assert_eq!(
        registry.tag_list("").await.json()["tags"],
        serde_json::json!([])
    );
}

#[tokio::test]
async fn records_every_deleted_manifest_in_the_audit_trail() {
    let registry = Registry::start().await;
    let (_, digest) = registry.pushed_manifest("v1").await;
    let uri = format!("/v2/{}/manifests/{digest}", registry.name);
    registry.send(Method::DELETE, &uri, &[], Vec::new()).await;
    assert_eq!(
        registry.accounted(),
        [Accounted::ManifestDeleted {
            repository: registry.name.clone(),
            digest
        }]
    );
}

#[tokio::test]
async fn answers_manifest_unknown_when_deleting_a_manifest_never_pushed_here() {
    let registry = Registry::start().await;
    let (digest, _) = oci::blob(64);
    let uri = format!("/v2/{}/manifests/{digest}", registry.name);
    let response = registry.send(Method::DELETE, &uri, &[], Vec::new()).await;
    assert_eq!(response.status, StatusCode::NOT_FOUND);
    assert_eq!(response.error_code(), Some("MANIFEST_UNKNOWN".to_owned()));
}

#[tokio::test]
async fn drops_a_deleted_referrer_from_its_subjects_referrers() {
    let registry = Registry::start().await;
    let (subject, subject_digest) = registry.pushed_manifest("v1").await;
    let (_, referrer) = registry
        .pushed_referrer(&subject, &subject_digest, "application/vnd.example.sbom")
        .await;
    let uri = format!("/v2/{}/manifests/{referrer}", registry.name);
    registry.send(Method::DELETE, &uri, &[], Vec::new()).await;
    let listed = registry.referrers(&subject_digest, "").await.json();
    assert_eq!(listed["manifests"], serde_json::json!([]));
}

#[tokio::test]
async fn leaves_deleting_a_tag_through_the_manifest_url_unsupported() {
    let registry = Registry::start().await;
    registry.pushed_manifest("v1").await;
    let uri = format!("/v2/{}/manifests/v1", registry.name);
    let response = registry.send(Method::DELETE, &uri, &[], Vec::new()).await;
    assert_eq!(response.status, StatusCode::METHOD_NOT_ALLOWED);
    assert_eq!(response.error_code(), Some("UNSUPPORTED".to_owned()));
}

#[tokio::test]
async fn leaves_blobs_to_garbage_collection() {
    let registry = Registry::start().await;
    let (digest, _) = registry.stored_blob(64).await;
    let uri = format!("/v2/{}/blobs/{digest}", registry.name);
    let response = registry.send(Method::DELETE, &uri, &[], Vec::new()).await;
    assert_eq!(response.status, StatusCode::METHOD_NOT_ALLOWED);
    assert!(registry.holds_blob(&digest).await);
}
