//! A package's tags: set by a publication or by hand, listed, removed, each change accounted for.

use std::collections::BTreeMap;

use crate::oci::{Accounted, Registry};

use serde_json::json;
use sha2::{Digest as _, Sha256};
use vauban_identity_contract::Action;
use vauban_registry::application::TaggingRefused;
use vauban_registry::domain::PublishedVersion;

fn npm_repository() -> String {
    format!("npm/{}", uuid::Uuid::now_v7().simple())
}

fn tarball_of(version: &str) -> Vec<u8> {
    format!("left-pad {version} {}", uuid::Uuid::now_v7()).into_bytes()
}

fn digest_of(tarball: &[u8]) -> String {
    let hex: String = Sha256::digest(tarball)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    format!("sha256:{hex}")
}

/// `left-pad` at `version`, its publication pointing `tags` at it.
fn left_pad(version: &str, tarball: &[u8], tags: &[&str]) -> PublishedVersion {
    PublishedVersion {
        package: "left-pad".to_owned(),
        version: version.to_owned(),
        tarball: tarball.to_vec(),
        integrity: format!("sha512-of-{version}"),
        metadata: json!({ "name": "left-pad", "version": version }),
        tags: tags.iter().map(|tag| (*tag).to_owned()).collect(),
    }
}

fn tags(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
    pairs
        .iter()
        .map(|(tag, version)| ((*tag).to_owned(), (*version).to_owned()))
        .collect()
}

async fn npm_registry() -> Registry {
    Registry::declaring_all(&[format!("{};ecosystem=npm", npm_repository())]).await
}

async fn tags_of(registry: &Registry) -> BTreeMap<String, String> {
    registry
        .tagging()
        .tags(
            &registry.caller(None).await,
            &registry.repository(),
            "left-pad",
        )
        .await
        .expect("the tags are read")
}

#[tokio::test]
async fn a_publication_points_the_tags_it_names_at_its_version() {
    let registry = npm_registry().await;
    registry
        .published(None, left_pad("1.0.0", &tarball_of("1.0.0"), &["latest"]))
        .await
        .unwrap();
    registry
        .published(
            None,
            left_pad("2.0.0-rc.1", &tarball_of("2.0.0-rc.1"), &["next"]),
        )
        .await
        .unwrap();

    assert_eq!(
        tags_of(&registry).await,
        tags(&[("latest", "1.0.0"), ("next", "2.0.0-rc.1")])
    );
}

#[tokio::test]
async fn a_publication_accounts_for_each_tag_it_points() {
    let registry = npm_registry().await;
    let tarball = tarball_of("1.0.0");

    registry
        .published(None, left_pad("1.0.0", &tarball, &["latest"]))
        .await
        .unwrap();

    assert_eq!(
        registry.accounted(),
        [Accounted::PackageTagSet {
            repository: registry.name.clone(),
            package: "left-pad".to_owned(),
            tag: "latest".to_owned(),
            tarball: digest_of(&tarball),
        }]
    );
}

#[tokio::test]
async fn points_a_tag_at_a_version_the_repository_holds_and_accounts_for_it() {
    let registry = npm_registry().await;
    let tarball = tarball_of("1.0.0");
    registry
        .published(None, left_pad("1.0.0", &tarball, &[]))
        .await
        .unwrap();
    let caller = registry.caller(None).await;

    registry
        .tagging()
        .set(
            &caller,
            &registry.repository(),
            "left-pad",
            "stable",
            "1.0.0",
        )
        .await
        .unwrap();

    assert_eq!(tags_of(&registry).await, tags(&[("stable", "1.0.0")]));
    assert_eq!(
        registry.accounted(),
        [Accounted::PackageTagSet {
            repository: registry.name.clone(),
            package: "left-pad".to_owned(),
            tag: "stable".to_owned(),
            tarball: digest_of(&tarball),
        }]
    );
}

#[tokio::test]
async fn moves_a_tag_to_another_version() {
    let registry = npm_registry().await;
    registry
        .published(None, left_pad("1.0.0", &tarball_of("1.0.0"), &["latest"]))
        .await
        .unwrap();
    registry
        .published(None, left_pad("1.1.0", &tarball_of("1.1.0"), &[]))
        .await
        .unwrap();

    registry
        .tagging()
        .set(
            &registry.caller(None).await,
            &registry.repository(),
            "left-pad",
            "latest",
            "1.1.0",
        )
        .await
        .unwrap();

    assert_eq!(tags_of(&registry).await, tags(&[("latest", "1.1.0")]));
}

#[tokio::test]
async fn refuses_a_tag_on_a_version_the_repository_does_not_hold() {
    let registry = npm_registry().await;

    let refused = registry
        .tagging()
        .set(
            &registry.caller(None).await,
            &registry.repository(),
            "left-pad",
            "latest",
            "9.9.9",
        )
        .await;

    assert!(
        matches!(refused, Err(TaggingRefused::VersionNotKept)),
        "{refused:?}"
    );
}

#[tokio::test]
async fn removes_a_tag_and_accounts_for_the_version_it_pointed_at() {
    let registry = npm_registry().await;
    let tarball = tarball_of("2.0.0-rc.1");
    registry
        .published(None, left_pad("2.0.0-rc.1", &tarball, &["next"]))
        .await
        .unwrap();

    registry
        .tagging()
        .remove(
            &registry.caller(None).await,
            &registry.repository(),
            "left-pad",
            "next",
        )
        .await
        .unwrap();

    assert_eq!(tags_of(&registry).await, tags(&[]));
    assert_eq!(
        registry.accounted().last(),
        Some(&Accounted::PackageTagRemoved {
            repository: registry.name.clone(),
            package: "left-pad".to_owned(),
            tag: "next".to_owned(),
            tarball: digest_of(&tarball),
        })
    );
}

#[tokio::test]
async fn refuses_to_remove_a_tag_the_package_does_not_have() {
    let registry = npm_registry().await;

    let refused = registry
        .tagging()
        .remove(
            &registry.caller(None).await,
            &registry.repository(),
            "left-pad",
            "next",
        )
        .await;

    assert!(
        matches!(refused, Err(TaggingRefused::TagNotKept)),
        "{refused:?}"
    );
}

#[tokio::test]
async fn refuses_a_caller_who_may_only_read_the_repository() {
    let name = npm_repository();
    let registry = Registry::guarded(&[format!("{name};ecosystem=npm")], &[]).await;
    let writer = registry.holder(&[Action::Write], &[&name]).await;
    registry
        .published(Some(&writer), left_pad("1.0.0", &tarball_of("1.0.0"), &[]))
        .await
        .unwrap();
    let reader = registry.holder(&[Action::Read], &[&name]).await;

    let refused = registry
        .tagging()
        .set(
            &registry.caller(Some(&reader)).await,
            &registry.repository(),
            "left-pad",
            "latest",
            "1.0.0",
        )
        .await;

    assert!(
        matches!(refused, Err(TaggingRefused::NotPermitted(_))),
        "{refused:?}"
    );
}

#[tokio::test]
async fn lists_no_tags_to_a_caller_who_may_not_read_the_repository() {
    let name = npm_repository();
    let registry = Registry::guarded(&[format!("{name};ecosystem=npm")], &[]).await;
    let writer = registry.holder(&[Action::Write], &[&name]).await;
    registry
        .published(
            Some(&writer),
            left_pad("1.0.0", &tarball_of("1.0.0"), &["latest"]),
        )
        .await
        .unwrap();
    let stranger = registry.holder(&[], &[]).await;

    let listed = registry
        .tagging()
        .tags(
            &registry.caller(Some(&stranger)).await,
            &registry.repository(),
            "left-pad",
        )
        .await
        .unwrap();

    assert!(listed.is_empty());
}
