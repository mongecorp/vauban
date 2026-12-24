//! Retention: `vauban maintain` expires what no rule keeps, and accounts for each one.

use crate::oci;

use axum::http::StatusCode;
use oci::{Accounted, Registry, image_index};
use tokio::sync::Mutex;

/// Retention runs over every repository, so these tests take turns rather than expire each
/// other's manifests.
pub static ONE_AT_A_TIME: Mutex<()> = Mutex::const_new(());

async fn retaining(rules: &str) -> Registry {
    let name = format!("retained/{}", uuid::Uuid::now_v7().simple());
    Registry::declaring_all(&[format!("{name};{rules}")]).await
}

/// What the trail heard about this registry's own repository.
fn expired_here(registry: &Registry) -> Vec<String> {
    registry
        .accounted()
        .into_iter()
        .filter_map(|accounted| match accounted {
            Accounted::ManifestExpired { repository, digest } if repository == registry.name => {
                Some(digest)
            }
            _ => None,
        })
        .collect()
}

#[tokio::test]
async fn expires_all_but_the_most_recently_pushed_manifests_it_keeps() {
    let _turn = ONE_AT_A_TIME.lock().await;
    let registry = retaining("keep-last=1").await;
    let (_, oldest) = registry.pushed_manifest("1").await;
    let (_, older) = registry.pushed_manifest("2").await;
    let (_, newest) = registry.pushed_manifest("3").await;
    registry.apply_retention().await;
    assert_eq!(
        registry.manifest(&oldest).await.status,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        registry.manifest(&older).await.status,
        StatusCode::NOT_FOUND
    );
    assert_eq!(registry.manifest(&newest).await.status, StatusCode::OK);
}

#[tokio::test]
async fn expires_what_was_pushed_before_the_days_it_keeps() {
    let _turn = ONE_AT_A_TIME.lock().await;
    let registry = retaining("keep-days=30").await;
    let (_, stale) = registry.pushed_manifest("old").await;
    registry.backdate(&stale, 40).await;
    let (_, fresh) = registry.pushed_manifest("new").await;
    registry.apply_retention().await;
    assert_eq!(
        registry.manifest(&stale).await.status,
        StatusCode::NOT_FOUND
    );
    assert_eq!(registry.manifest(&fresh).await.status, StatusCode::OK);
}

#[tokio::test]
async fn accounts_for_every_manifest_it_expires() {
    let _turn = ONE_AT_A_TIME.lock().await;
    let registry = retaining("keep-last=1").await;
    let (_, first) = registry.pushed_manifest("1").await;
    registry.pushed_manifest("2").await;
    registry.apply_retention().await;
    assert_eq!(expired_here(&registry), [first]);
}

#[tokio::test]
async fn leaves_a_repository_without_retention_untouched() {
    let _turn = ONE_AT_A_TIME.lock().await;
    let registry = Registry::start().await;
    let (_, digest) = registry.pushed_manifest("1").await;
    registry.backdate(&digest, 4000).await;
    registry.apply_retention().await;
    assert_eq!(registry.manifest(&digest).await.status, StatusCode::OK);
}

#[tokio::test]
async fn expires_nothing_from_a_retired_repository() {
    let _turn = ONE_AT_A_TIME.lock().await;
    let registry = retaining("keep-last=1").await;
    registry.pushed_manifest("1").await;
    registry.pushed_manifest("2").await;
    registry.retire().await;

    registry.apply_retention().await;

    assert_eq!(expired_here(&registry), Vec::<String>::new());
}

async fn is_held(registry: &Registry, digest: &str) -> bool {
    registry.manifest(digest).await.status == StatusCode::OK
}

/// An image pushed under `tag` with a referrer attached to it, as Vauban attaches its SBOM;
/// answers the image's digest and the referrer's.
async fn image_with_a_referrer(registry: &Registry, tag: &str) -> (String, String) {
    let (image, digest) = registry.pushed_manifest(tag).await;
    let (_, referrer) = registry
        .pushed_referrer(&image, &digest, "application/spdx+json")
        .await;
    (digest, referrer)
}

#[tokio::test]
async fn counts_an_image_and_what_is_attached_to_it_as_one() {
    let _turn = ONE_AT_A_TIME.lock().await;
    let registry = retaining("keep-last=2").await;
    let oldest = image_with_a_referrer(&registry, "1").await;
    let older = image_with_a_referrer(&registry, "2").await;
    let newest = image_with_a_referrer(&registry, "3").await;

    registry.apply_retention().await;

    let held = [
        &oldest.0, &oldest.1, &older.0, &older.1, &newest.0, &newest.1,
    ];
    let mut answers = Vec::new();
    for digest in held {
        answers.push(is_held(&registry, digest).await);
    }
    assert_eq!(answers, [false, false, true, true, true, true]);
}

#[tokio::test]
async fn counts_an_index_and_its_platforms_as_one_image_and_expires_them_together() {
    let _turn = ONE_AT_A_TIME.lock().await;
    let registry = retaining("keep-last=1").await;
    let (amd64, amd64_digest) = registry.pushed_manifest("amd64").await;
    let (arm64, arm64_digest) = registry.pushed_manifest("arm64").await;
    let index = image_index(&[(&amd64, &amd64_digest), (&arm64, &arm64_digest)]);
    registry.pushed_index("multi", &index).await;
    let index_digest = oci::blob_digest(&index);
    let (_, newest) = registry.pushed_manifest("newest").await;

    registry.apply_retention().await;

    let mut answers = Vec::new();
    for digest in [&index_digest, &amd64_digest, &arm64_digest, &newest] {
        answers.push(is_held(&registry, digest).await);
    }
    assert_eq!(answers, [false, false, false, true]);
}

#[tokio::test]
async fn keeps_an_index_of_indexes_whole_while_it_is_kept() {
    let _turn = ONE_AT_A_TIME.lock().await;
    let registry = retaining("keep-last=1").await;
    let (platform, platform_digest) = registry.pushed_manifest("platform").await;
    let inner = image_index(&[(&platform, &platform_digest)]);
    registry.pushed_index("inner", &inner).await;
    let inner_digest = oci::blob_digest(&inner);
    let outer = serde_json::to_vec(&serde_json::json!({
        "schemaVersion": 2,
        "mediaType": "application/vnd.oci.image.index.v1+json",
        "manifests": [{
            "mediaType": "application/vnd.oci.image.index.v1+json",
            "digest": inner_digest,
            "size": inner.len(),
        }],
    }))
    .expect("an index serialises");
    registry.pushed_index("outer", &outer).await;

    registry.apply_retention().await;

    let mut answers = Vec::new();
    for digest in [&oci::blob_digest(&outer), &inner_digest, &platform_digest] {
        answers.push(is_held(&registry, digest).await);
    }
    assert_eq!(answers, [true, true, true]);
}

#[tokio::test]
async fn expires_a_signature_tagged_after_its_image_with_that_image() {
    let _turn = ONE_AT_A_TIME.lock().await;
    let registry = retaining("keep-last=1").await;
    let (_, old) = registry.pushed_manifest("old").await;
    let (_, old_signature) = registry
        .pushed_manifest(&format!("{}.sig", old.replace(':', "-")))
        .await;
    let (_, new) = registry.pushed_manifest("new").await;
    let (_, new_signature) = registry
        .pushed_manifest(&format!("{}.sig", new.replace(':', "-")))
        .await;

    registry.apply_retention().await;

    let mut answers = Vec::new();
    for digest in [&old, &old_signature, &new, &new_signature] {
        answers.push(is_held(&registry, digest).await);
    }
    assert_eq!(answers, [false, false, true, true]);
}

#[tokio::test]
async fn keeps_the_last_image_while_the_platforms_of_one_being_pushed_wait_for_their_index() {
    let _turn = ONE_AT_A_TIME.lock().await;
    let registry = retaining("keep-last=2").await;
    let (_, image) = registry.pushed_manifest("1").await;
    let amd64 = registry.pushed_untagged_manifest().await;
    let arm64 = registry.pushed_untagged_manifest().await;

    registry.apply_retention().await;

    let mut answers = Vec::new();
    for digest in [&image, &amd64, &arm64] {
        answers.push(is_held(&registry, digest).await);
    }
    assert_eq!(answers, [true, true, true]);
}

#[tokio::test]
async fn keeps_a_tagged_image_over_the_platform_of_a_push_that_never_finished() {
    let _turn = ONE_AT_A_TIME.lock().await;
    let registry = retaining("keep-last=1").await;
    let (_, image) = registry.pushed_manifest("1").await;
    registry.backdate(&image, 3).await;
    let abandoned = registry.pushed_untagged_manifest().await;
    registry.backdate(&abandoned, 2).await;

    registry.apply_retention().await;

    assert!(!is_held(&registry, &abandoned).await);
    assert!(is_held(&registry, &image).await);
}
