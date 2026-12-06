//! The referrers API: what attaches to a subject digest — signatures, SBOMs, attestations.

use crate::oci;

use axum::http::{Method, StatusCode};
use oci::{OCI_INDEX, OCI_MANIFEST, Registry};

const SBOM: &str = "application/vnd.example.sbom";
const SIGNATURE: &str = "application/vnd.example.signature";

#[tokio::test]
async fn lists_what_refers_to_a_subject() {
    let registry = Registry::start().await;
    let (subject, subject_digest) = registry.pushed_manifest("v1").await;
    let (referrer, referrer_digest) = registry
        .pushed_referrer(&subject, &subject_digest, SBOM)
        .await;
    let response = registry.referrers(&subject_digest, "").await;
    assert_eq!(response.status, StatusCode::OK);
    assert_eq!(response.header("content-type"), Some(OCI_INDEX));
    let listed = &response.json()["manifests"];
    assert_eq!(listed.as_array().map(Vec::len), Some(1));
    assert_eq!(listed[0]["digest"], referrer_digest.as_str());
    assert_eq!(listed[0]["mediaType"], OCI_MANIFEST);
    assert_eq!(listed[0]["artifactType"], SBOM);
    assert_eq!(listed[0]["size"], referrer.len());
}

#[tokio::test]
async fn answers_an_empty_index_for_a_subject_nothing_refers_to() {
    let registry = Registry::start().await;
    let (_, subject_digest) = registry.pushed_manifest("v1").await;
    let response = registry.referrers(&subject_digest, "").await;
    assert_eq!(response.status, StatusCode::OK);
    assert_eq!(response.json()["manifests"], serde_json::json!([]));
}

#[tokio::test]
async fn filters_referrers_by_artifact_type() {
    let registry = Registry::start().await;
    let (subject, subject_digest) = registry.pushed_manifest("v1").await;
    registry
        .pushed_referrer(&subject, &subject_digest, SBOM)
        .await;
    let (_, signature) = registry
        .pushed_referrer(&subject, &subject_digest, SIGNATURE)
        .await;
    let response = registry
        .referrers(&subject_digest, &format!("?artifactType={SIGNATURE}"))
        .await;
    let listed = &response.json()["manifests"];
    assert_eq!(listed.as_array().map(Vec::len), Some(1));
    assert_eq!(listed[0]["digest"], signature.as_str());
    assert_eq!(response.header("oci-filters-applied"), Some("artifactType"));
}

#[tokio::test]
async fn names_the_subject_when_it_accepts_a_referrer() {
    let registry = Registry::start().await;
    let (subject, subject_digest) = registry.pushed_manifest("v1").await;
    let referrer = oci::referrer_manifest(
        &subject,
        &subject_digest,
        SBOM,
        &registry.empty_config().await,
    );
    let uri = format!(
        "/v2/{}/manifests/{}",
        registry.name,
        oci::blob_digest(&referrer)
    );
    let response = registry
        .send(
            Method::PUT,
            &uri,
            &[("content-type", OCI_MANIFEST)],
            referrer,
        )
        .await;
    assert_eq!(response.status, StatusCode::CREATED);
    assert_eq!(
        response.header("oci-subject"),
        Some(subject_digest.as_str())
    );
}

#[tokio::test]
async fn keeps_referrers_when_the_subjects_tag_moves() {
    let registry = Registry::start().await;
    let (subject, subject_digest) = registry.pushed_manifest("v1").await;
    let (_, referrer_digest) = registry
        .pushed_referrer(&subject, &subject_digest, SBOM)
        .await;
    registry.pushed_manifest("v1").await;
    let listed = &registry.referrers(&subject_digest, "").await.json()["manifests"];
    assert_eq!(listed[0]["digest"], referrer_digest.as_str());
}
