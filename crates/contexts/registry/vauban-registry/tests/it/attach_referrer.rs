//! Another context attaches a document to an artefact as one of its referrers, exactly as an OCI
//! client pushing it would.

use crate::oci;

use axum::http::{Method, StatusCode};
use oci::{OCI_MANIFEST, Registry};
use vauban_registry::contract::{AttachError, AttachReferrer, ReferrerDocument};
use vauban_storage::contract::Digest;

const CYCLONEDX: &str = "application/vnd.cyclonedx+json";
const SBOM: &[u8] = br#"{"bomFormat":"CycloneDX","specVersion":"1.6"}"#;
const FILE_NAME: &str = "sbom.cdx.json";

fn document(repository: &str, subject: &str) -> ReferrerDocument {
    ReferrerDocument {
        repository: repository.to_owned(),
        subject: subject.parse().expect("a digest"),
        artifact_type: CYCLONEDX.to_owned(),
        media_type: CYCLONEDX.to_owned(),
        content: SBOM.to_vec(),
        file_name: FILE_NAME.to_owned(),
    }
}

async fn attached(registry: &Registry, subject: &str) -> Digest {
    registry
        .attachment()
        .attach(&document(&registry.name, subject))
        .await
        .expect("the subject is held and the quota allows it")
}

#[tokio::test]
async fn an_attached_document_is_listed_among_its_subjects_referrers() {
    let registry = Registry::start().await;
    let (_, subject) = registry.pushed_manifest("v1").await;
    let referrer = attached(&registry, &subject).await;
    let listed = registry.referrers(&subject, "").await.json()["manifests"].clone();
    assert_eq!(
        (
            &listed[0]["digest"],
            &listed[0]["mediaType"],
            &listed[0]["artifactType"]
        ),
        (
            &serde_json::json!(referrer.to_string()),
            &serde_json::json!(OCI_MANIFEST),
            &serde_json::json!(CYCLONEDX)
        )
    );
}

#[tokio::test]
async fn the_referrer_manifest_names_its_subject() {
    let registry = Registry::start().await;
    let (subject_manifest, subject) = registry.pushed_manifest("v1").await;
    let referrer = attached(&registry, &subject).await;
    let pulled = registry.pulled_manifest(&referrer.to_string()).await;
    assert_eq!(
        pulled["subject"],
        serde_json::json!({
            "mediaType": OCI_MANIFEST,
            "digest": subject,
            "size": subject_manifest.len(),
        })
    );
}

#[tokio::test]
async fn the_attached_document_is_pulled_as_the_referrers_layer() {
    let registry = Registry::start().await;
    let (_, subject) = registry.pushed_manifest("v1").await;
    let referrer = attached(&registry, &subject).await;
    let layer = registry.pulled_manifest(&referrer.to_string()).await["layers"][0].clone();
    let uri = format!(
        "/v2/{}/blobs/{}",
        registry.name,
        layer["digest"].as_str().expect("a layer digest")
    );
    let pulled = registry.send(Method::GET, &uri, &[], Vec::new()).await;
    assert_eq!(
        (layer["mediaType"].as_str(), pulled.status, pulled.body),
        (Some(CYCLONEDX), StatusCode::OK, SBOM.to_vec())
    );
}

#[tokio::test]
async fn attaching_the_same_document_again_changes_nothing() {
    let registry = Registry::start().await;
    let (_, subject) = registry.pushed_manifest("v1").await;
    let first = attached(&registry, &subject).await;
    let again = attached(&registry, &subject).await;
    let listed = registry.referrers(&subject, "").await.json()["manifests"].clone();
    assert_eq!((again, listed.as_array().map(Vec::len)), (first, Some(1)));
}

#[tokio::test]
async fn a_referrer_past_the_repositorys_quota_is_refused() {
    let name = format!("quota/{}", uuid::Uuid::now_v7().simple());
    let registry = Registry::declaring_all(&[format!("{name};quota=2KiB")]).await;
    let (_, subject) = registry.pushed_manifest("v1").await;
    let large = ReferrerDocument {
        content: vec![b' '; 4096],
        ..document(&registry.name, &subject)
    };
    let refused = registry.attachment().attach(&large).await;
    assert!(matches!(refused, Err(AttachError::QuotaExceeded)));
}

#[tokio::test]
async fn a_subject_the_repository_does_not_hold_is_refused() {
    let registry = Registry::start().await;
    let unheld = format!("sha256:{}", "0".repeat(64));
    let refused = registry
        .attachment()
        .attach(&document(&registry.name, &unheld))
        .await;
    assert!(matches!(refused, Err(AttachError::SubjectNotHeld(_))));
}

#[tokio::test]
async fn a_subject_deleted_from_its_repository_is_refused_as_no_longer_held() {
    let registry = Registry::start().await;
    let (_, subject) = registry.pushed_manifest("v1").await;
    registry.deleted_manifest(&subject).await;
    let refused = registry
        .attachment()
        .attach(&document(&registry.name, &subject))
        .await;
    assert!(matches!(refused, Err(AttachError::SubjectNotHeld(_))));
}

#[tokio::test]
async fn a_held_subject_whose_manifest_the_store_lost_is_refused_as_incomplete() {
    let registry = Registry::start().await;
    let (_, subject) = registry.pushed_manifest("v1").await;
    registry.lost_blob(&subject).await;
    let refused = registry
        .attachment()
        .attach(&document(&registry.name, &subject))
        .await;
    assert!(matches!(refused, Err(AttachError::SubjectIncomplete(_))));
}

#[tokio::test]
async fn the_attached_documents_layer_carries_its_file_name() {
    let registry = Registry::start().await;
    let (_, subject) = registry.pushed_manifest("v1").await;
    let referrer = attached(&registry, &subject).await;
    let layer = registry.pulled_manifest(&referrer.to_string()).await["layers"][0].clone();
    assert_eq!(
        layer["annotations"]["org.opencontainers.image.title"],
        serde_json::json!(FILE_NAME)
    );
}

/// Pushes `manifest` to the registry's repository by its digest, as any client may; answers it.
async fn pushed_by_digest(registry: &Registry, manifest: Vec<u8>) -> String {
    let digest = oci::blob_digest(&manifest);
    let uri = format!("/v2/{}/manifests/{digest}", registry.name);
    let pushed = registry
        .send(
            Method::PUT,
            &uri,
            &[("content-type", OCI_MANIFEST)],
            manifest,
        )
        .await;
    assert_eq!(pushed.status, StatusCode::CREATED);
    digest
}

#[tokio::test]
async fn a_document_attached_before_it_had_a_file_name_is_kept_as_it_is_when_attached_again() {
    let registry = Registry::start().await;
    let (subject_manifest, subject) = registry.pushed_manifest("v1").await;
    let config = registry.empty_config().await;
    let layer = registry.uploaded_blob_of(SBOM).await;
    // The bytes attaching wrote before a layer carried its file name, keys in the order written.
    let unnamed = format!(
        concat!(
            r#"{{"artifactType":"{cyclonedx}","#,
            r#""config":{{"digest":"{config}","mediaType":"application/vnd.oci.empty.v1+json","size":2}},"#,
            r#""layers":[{{"digest":"{layer}","mediaType":"{cyclonedx}","size":{size}}}],"#,
            r#""mediaType":"{manifest}","schemaVersion":2,"#,
            r#""subject":{{"digest":"{subject}","mediaType":"{manifest}","size":{subject_size}}}}}"#,
        ),
        cyclonedx = CYCLONEDX,
        config = config,
        layer = layer,
        size = SBOM.len(),
        manifest = OCI_MANIFEST,
        subject = subject,
        subject_size = subject_manifest.len(),
    );
    let before = pushed_by_digest(&registry, unnamed.into_bytes()).await;

    let again = attached(&registry, &subject).await;

    let listed = registry.referrers(&subject, "").await.json()["manifests"].clone();
    assert_eq!(
        (again.to_string(), listed.as_array().map(Vec::len)),
        (before, Some(1))
    );
}

#[tokio::test]
async fn a_referrer_another_pushed_with_the_same_first_layer_and_another_is_not_taken_for_vaubans()
{
    let registry = Registry::start().await;
    let (subject_manifest, subject) = registry.pushed_manifest("v1").await;
    let config = registry.empty_config().await;
    let layer = registry.uploaded_blob_of(SBOM).await;
    let other = registry.uploaded_blob_of(b"another document").await;
    let theirs = serde_json::to_vec(&serde_json::json!({
        "schemaVersion": 2,
        "mediaType": OCI_MANIFEST,
        "artifactType": CYCLONEDX,
        "config": { "mediaType": "application/vnd.oci.empty.v1+json", "digest": config, "size": 2 },
        "layers": [
            { "mediaType": CYCLONEDX, "digest": layer, "size": SBOM.len() },
            { "mediaType": CYCLONEDX, "digest": other, "size": 16 },
        ],
        "subject": { "mediaType": OCI_MANIFEST, "digest": subject, "size": subject_manifest.len() },
    }))
    .expect("a manifest serialises");
    let theirs = pushed_by_digest(&registry, theirs).await;

    let ours = attached(&registry, &subject).await;

    let listed = registry.referrers(&subject, "").await.json()["manifests"].clone();
    assert_eq!(
        (ours.to_string() == theirs, listed.as_array().map(Vec::len)),
        (false, Some(2))
    );
}
