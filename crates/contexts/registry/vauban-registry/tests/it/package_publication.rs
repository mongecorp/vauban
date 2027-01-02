//! A package version published into the repository that holds it, its tarball by digest.

use crate::oci::{Accounted, Registry};

use serde_json::json;
use sha2::{Digest as _, Sha256};
use vauban_identity_contract::Action;
use vauban_registry::application::PublishRefused;
use vauban_registry::contract::NPM_TARBALL;
use vauban_registry::domain::PublishedVersion;
use vauban_storage::contract::Digest;

const INTEGRITY: &str = "sha512-as-the-client-wrote-it";

fn npm_repository() -> String {
    format!("npm/{}", uuid::Uuid::now_v7().simple())
}

async fn npm_registry() -> Registry {
    Registry::declaring_all(&[format!("{};ecosystem=npm", npm_repository())]).await
}

/// `left-pad` at `version`, whose tarball is `tarball`.
fn left_pad(version: &str, tarball: &[u8]) -> PublishedVersion {
    PublishedVersion {
        package: "left-pad".to_owned(),
        version: version.to_owned(),
        tarball: tarball.to_vec(),
        integrity: format!("{INTEGRITY}-{}", String::from_utf8_lossy(tarball)),
        metadata: json!({ "name": "left-pad", "version": version }),
        tags: Vec::new(),
    }
}

fn digest_of(tarball: &[u8]) -> Digest {
    let hex: String = Sha256::digest(tarball)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    format!("sha256:{hex}").parse().expect("a digest")
}

#[tokio::test]
async fn keeps_the_published_version_its_tarball_by_digest_and_its_integrity_as_published() {
    let registry = npm_registry().await;

    registry
        .published(None, left_pad("1.0.0", b"hello"))
        .await
        .unwrap();

    let kept = registry
        .kept_version("left-pad", "1.0.0")
        .await
        .expect("kept");
    assert_eq!(
        (
            kept.tarball.clone(),
            kept.integrity,
            serde_json::from_slice::<serde_json::Value>(&kept.metadata).expect("JSON")
        ),
        (
            digest_of(b"hello"),
            left_pad("1.0.0", b"hello").integrity,
            left_pad("1.0.0", b"hello").metadata
        )
    );
    assert_eq!(
        registry.stored(&kept.tarball).await,
        Some(b"hello".to_vec())
    );
}

#[tokio::test]
async fn counts_a_reference_on_the_published_tarball() {
    let registry = npm_registry().await;
    let tarball = uuid::Uuid::now_v7().to_string();

    registry
        .published(None, left_pad("1.0.0", tarball.as_bytes()))
        .await
        .unwrap();

    assert_eq!(
        registry
            .reference_count(&digest_of(tarball.as_bytes()).to_string())
            .await,
        Some(1)
    );
}

#[tokio::test]
async fn refuses_a_version_published_again_with_the_same_tarball_like_any_other() {
    let registry = npm_registry().await;
    let tarball = uuid::Uuid::now_v7().to_string();
    registry
        .published(None, left_pad("1.0.0", tarball.as_bytes()))
        .await
        .unwrap();

    let again = registry
        .published(None, left_pad("1.0.0", tarball.as_bytes()))
        .await;

    assert!(
        matches!(again, Err(PublishRefused::VersionTaken { .. })),
        "{again:?}"
    );
    assert_eq!(
        registry
            .reference_count(&digest_of(tarball.as_bytes()).to_string())
            .await,
        Some(1)
    );
}

#[tokio::test]
async fn refuses_another_tarball_under_a_version_already_published() {
    let registry = npm_registry().await;
    registry
        .published(None, left_pad("1.0.0", b"hello"))
        .await
        .unwrap();

    let refused = registry.published(None, left_pad("1.0.0", b"other")).await;

    assert!(matches!(
        refused,
        Err(PublishRefused::VersionTaken { package, version })
            if package == "left-pad" && version == "1.0.0"
    ));
    assert_eq!(
        registry
            .kept_version("left-pad", "1.0.0")
            .await
            .map(|kept| kept.tarball),
        Some(digest_of(b"hello"))
    );
}

#[tokio::test]
async fn refuses_a_version_that_would_take_the_repository_past_its_quota_and_keeps_nothing() {
    let registry =
        Registry::declaring_all(&[format!("{};ecosystem=npm;quota=4", npm_repository())]).await;

    let refused = registry.published(None, left_pad("1.0.0", b"hello")).await;

    assert!(
        matches!(refused, Err(PublishRefused::QuotaExceeded)),
        "{refused:?}"
    );
    assert_eq!(registry.kept_version("left-pad", "1.0.0").await, None);
}

#[tokio::test]
async fn refuses_a_caller_who_may_only_read_the_repository() {
    let name = npm_repository();
    let registry = Registry::guarded(&[format!("{name};ecosystem=npm")], &[]).await;
    let reader = registry.holder(&[Action::Read], &[&name]).await;

    let refused = registry
        .published(Some(&reader), left_pad("1.0.0", b"hello"))
        .await;

    assert!(
        matches!(refused, Err(PublishRefused::NotPermitted(_))),
        "{refused:?}"
    );
    assert_eq!(registry.kept_version("left-pad", "1.0.0").await, None);
}

#[tokio::test]
async fn publishes_for_a_caller_who_may_write_the_repository() {
    let name = npm_repository();
    let registry = Registry::guarded(&[format!("{name};ecosystem=npm")], &[]).await;
    let writer = registry.holder(&[Action::Write], &[&name]).await;

    let published = registry
        .published(Some(&writer), left_pad("1.0.0", b"hello"))
        .await;

    assert!(published.is_ok(), "{published:?}");
}

#[tokio::test]
async fn refuses_a_version_published_into_a_retired_repository() {
    let registry = npm_registry().await;
    registry.retire().await;

    let refused = registry.published(None, left_pad("1.0.0", b"hello")).await;

    assert!(
        matches!(refused, Err(PublishRefused::Retired(_))),
        "{refused:?}"
    );
}

#[tokio::test]
async fn refuses_a_version_published_into_a_repository_nobody_declared() {
    let registry = npm_registry().await;
    let undeclared = npm_repository().parse().unwrap();

    let refused = registry
        .published_into(&undeclared, None, left_pad("1.0.0", b"hello"))
        .await;

    assert!(
        matches!(refused, Err(PublishRefused::UnknownRepository(_))),
        "{refused:?}"
    );
}

#[tokio::test]
async fn refuses_to_hold_a_tarball_being_collected_and_keeps_nothing() {
    let registry = npm_registry().await;
    let tarball = uuid::Uuid::now_v7().to_string();
    registry.stored_blob_of(tarball.as_bytes()).await;
    registry
        .mark_being_collected(&digest_of(tarball.as_bytes()).to_string())
        .await;

    let refused = registry
        .published(None, left_pad("1.0.0", tarball.as_bytes()))
        .await;

    assert!(
        matches!(refused, Err(PublishRefused::Unavailable(_))),
        "{refused:?}"
    );
    assert_eq!(registry.kept_version("left-pad", "1.0.0").await, None);
}

#[tokio::test]
async fn refuses_a_version_published_again_without_storing_its_tarball() {
    let registry = npm_registry().await;
    registry
        .published(None, left_pad("1.0.0", b"hello"))
        .await
        .unwrap();
    let other = uuid::Uuid::now_v7().to_string();

    let refused = registry
        .published(None, left_pad("1.0.0", other.as_bytes()))
        .await;

    assert!(matches!(refused, Err(PublishRefused::VersionTaken { .. })));
    assert_eq!(registry.stored(&digest_of(other.as_bytes())).await, None);
}

#[tokio::test]
async fn accounts_for_a_version_published_again_against_its_publisher() {
    let registry = npm_registry().await;
    let kept = uuid::Uuid::now_v7().to_string();
    registry
        .published(None, left_pad("1.0.0", kept.as_bytes()))
        .await
        .unwrap();

    let _ = registry
        .published(None, left_pad("1.0.0", b"another tarball"))
        .await;

    assert_eq!(
        registry.accounted(),
        [Accounted::PackageRepublishRefused {
            repository: registry.name.clone(),
            package: "left-pad".to_owned(),
            tarball: digest_of(kept.as_bytes()).to_string(),
        }]
    );
}

#[tokio::test]
async fn accounts_for_a_version_another_publisher_held_first_with_the_tarball_it_kept() {
    let registry = npm_registry().await;
    let kept = uuid::Uuid::now_v7().to_string();
    registry
        .published(None, left_pad("1.0.0", kept.as_bytes()))
        .await
        .unwrap();

    let refused = registry
        .published_in_a_race(None, left_pad("1.0.0", b"the tarball that lost the race"))
        .await;

    assert!(matches!(refused, Err(PublishRefused::VersionTaken { .. })));
    assert_eq!(
        registry.accounted(),
        [Accounted::PackageRepublishRefused {
            repository: registry.name.clone(),
            package: "left-pad".to_owned(),
            tarball: digest_of(kept.as_bytes()).to_string(),
        }]
    );
}

#[tokio::test]
async fn ingests_a_published_version_s_tarball_as_an_npm_tarball() {
    let registry = npm_registry().await;
    let tarball = uuid::Uuid::now_v7().to_string();

    registry
        .published(None, left_pad("1.0.0", tarball.as_bytes()))
        .await
        .unwrap();

    let ingested = registry
        .ingested(&digest_of(tarball.as_bytes()).to_string())
        .await;
    assert_eq!(
        ingested
            .iter()
            .map(|event| (event["repository"].clone(), event["media_type"].clone()))
            .collect::<Vec<_>>(),
        [(json!(registry.name), json!(NPM_TARBALL))]
    );
}

#[tokio::test]
async fn ingests_a_published_version_as_the_package_it_is_published_under() {
    let registry = npm_registry().await;
    let tarball = uuid::Uuid::now_v7().to_string();

    registry
        .published(None, left_pad("1.0.0", tarball.as_bytes()))
        .await
        .unwrap();

    let ingested = registry
        .ingested(&digest_of(tarball.as_bytes()).to_string())
        .await;
    assert_eq!(
        ingested
            .iter()
            .map(|event| event["held_as"].clone())
            .collect::<Vec<_>>(),
        [json!({ "ecosystem": "npm", "namespace": null, "name": "left-pad", "version": "1.0.0" })]
    );
}

#[tokio::test]
async fn ingests_nothing_more_for_a_version_published_again() {
    let registry = npm_registry().await;
    let tarball = uuid::Uuid::now_v7().to_string();
    registry
        .published(None, left_pad("1.0.0", tarball.as_bytes()))
        .await
        .unwrap();

    let _ = registry
        .published(None, left_pad("1.0.0", tarball.as_bytes()))
        .await;

    assert_eq!(
        registry
            .ingested(&digest_of(tarball.as_bytes()).to_string())
            .await
            .len(),
        1
    );
}
