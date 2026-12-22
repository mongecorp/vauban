//! The versions of a package a repository holds, read as far as the caller may read them.

use crate::oci::Registry;

use serde_json::json;
use vauban_identity_contract::Action;
use vauban_registry::application::PackageReadingUnavailable;
use vauban_registry::domain::PublishedVersion;

fn npm_repository() -> String {
    format!("npm/{}", uuid::Uuid::now_v7().simple())
}

fn left_pad(version: &str) -> PublishedVersion {
    PublishedVersion {
        package: "left-pad".to_owned(),
        version: version.to_owned(),
        tarball: format!("left-pad {version} {}", uuid::Uuid::now_v7()).into_bytes(),
        integrity: format!("sha512-of-{version}"),
        metadata: json!({ "name": "left-pad", "version": version }),
        tags: Vec::new(),
    }
}

#[tokio::test]
async fn reads_every_version_of_a_package_in_the_order_they_were_published() {
    let registry = Registry::declaring_all(&[format!("{};ecosystem=npm", npm_repository())]).await;
    for version in ["1.0.0", "2.0.0", "1.1.0"] {
        registry.published(None, left_pad(version)).await.unwrap();
    }

    let read = registry.read_versions(None, "left-pad").await;

    let versions: Vec<_> = read.iter().map(|kept| kept.version.as_str()).collect();
    assert_eq!(versions, ["1.0.0", "2.0.0", "1.1.0"]);
    assert_eq!(read[0].integrity, "sha512-of-1.0.0");
}

#[tokio::test]
async fn reads_nothing_of_a_package_never_published() {
    let registry = Registry::declaring_all(&[format!("{};ecosystem=npm", npm_repository())]).await;
    registry.published(None, left_pad("1.0.0")).await.unwrap();

    assert!(registry.read_versions(None, "right-pad").await.is_empty());
}

#[tokio::test]
async fn reads_nothing_for_a_caller_who_may_not_read_the_repository() {
    let name = npm_repository();
    let registry = Registry::guarded(&[format!("{name};ecosystem=npm")], &[]).await;
    let writer = registry.holder(&[Action::Write], &[&name]).await;
    registry
        .published(Some(&writer), left_pad("1.0.0"))
        .await
        .unwrap();
    let stranger = registry.holder(&[], &[]).await;

    assert!(
        registry
            .read_versions(Some(&stranger), "left-pad")
            .await
            .is_empty()
    );
}

#[tokio::test]
async fn reads_the_versions_for_a_caller_who_may_read_the_repository() {
    let name = npm_repository();
    let registry = Registry::guarded(&[format!("{name};ecosystem=npm")], &[]).await;
    let writer = registry.holder(&[Action::Write], &[&name]).await;
    registry
        .published(Some(&writer), left_pad("1.0.0"))
        .await
        .unwrap();
    let reader = registry.holder(&[Action::Read], &[&name]).await;

    assert_eq!(
        registry
            .read_versions(Some(&reader), "left-pad")
            .await
            .len(),
        1
    );
}

#[tokio::test]
async fn reads_no_version_when_authorisation_cannot_answer_as_no_pull_is_served() {
    let open = Registry::declaring_all(&[format!("{};ecosystem=npm", npm_repository())]).await;
    open.published(None, left_pad("1.0.0")).await.unwrap();
    let undecided = open.deciding(crate::oci::Readable::Undecidable);

    let read = undecided
        .reading()
        .versions(
            &undecided.caller(None).await,
            &undecided.repository(),
            "left-pad",
        )
        .await;

    assert!(matches!(
        read,
        Err(PackageReadingUnavailable::Unavailable(_))
    ));
}
