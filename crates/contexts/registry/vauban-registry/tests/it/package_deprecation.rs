//! A package's versions deprecated with a message, or no more, each change accounted for.

use std::collections::BTreeMap;

use crate::oci::{Accounted, Registry};

use serde_json::json;
use sha2::{Digest as _, Sha256};
use vauban_identity_contract::Action;
use vauban_registry::application::DeprecationRefused;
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

fn left_pad(version: &str, tarball: &[u8]) -> PublishedVersion {
    PublishedVersion {
        package: "left-pad".to_owned(),
        version: version.to_owned(),
        tarball: tarball.to_vec(),
        integrity: format!("sha512-of-{version}"),
        metadata: json!({ "name": "left-pad", "version": version }),
        tags: Vec::new(),
    }
}

fn messages(deprecated: &[(&str, Option<&str>)]) -> BTreeMap<String, Option<String>> {
    deprecated
        .iter()
        .map(|(version, message)| ((*version).to_owned(), message.map(str::to_owned)))
        .collect()
}

/// A registry holding `left-pad@1.0.0`, and that version's tarball.
async fn holding_left_pad() -> (Registry, Vec<u8>) {
    let registry = Registry::declaring_all(&[format!("{};ecosystem=npm", npm_repository())]).await;
    let tarball = tarball_of("1.0.0");
    registry
        .published(None, left_pad("1.0.0", &tarball))
        .await
        .unwrap();
    (registry, tarball)
}

async fn deprecated(
    registry: &Registry,
    versions: &[(&str, Option<&str>)],
) -> Result<(), DeprecationRefused> {
    registry
        .deprecation()
        .deprecate(
            &registry.caller(None).await,
            &registry.repository(),
            "left-pad",
            &messages(versions),
        )
        .await
}

async fn message_of(registry: &Registry, version: &str) -> Option<String> {
    registry
        .kept_version("left-pad", version)
        .await
        .expect("the version is kept")
        .deprecated
}

#[tokio::test]
async fn deprecates_a_kept_version_with_its_message() {
    let (registry, _) = holding_left_pad().await;

    deprecated(&registry, &[("1.0.0", Some("use right-pad"))])
        .await
        .unwrap();

    assert_eq!(
        message_of(&registry, "1.0.0").await,
        Some("use right-pad".to_owned())
    );
}

#[tokio::test]
async fn deprecates_a_version_no_more_without_a_message() {
    let (registry, _) = holding_left_pad().await;
    deprecated(&registry, &[("1.0.0", Some("use right-pad"))])
        .await
        .unwrap();

    deprecated(&registry, &[("1.0.0", None)]).await.unwrap();

    assert_eq!(message_of(&registry, "1.0.0").await, None);
}

#[tokio::test]
async fn keeps_a_deprecated_version_s_tarball_and_integrity() {
    let (registry, tarball) = holding_left_pad().await;

    deprecated(&registry, &[("1.0.0", Some("use right-pad"))])
        .await
        .unwrap();

    let kept = registry.kept_version("left-pad", "1.0.0").await.unwrap();
    assert_eq!(
        (kept.tarball.to_string(), kept.integrity),
        (digest_of(&tarball), "sha512-of-1.0.0".to_owned())
    );
}

#[tokio::test]
async fn ignores_a_version_the_repository_does_not_keep() {
    let (registry, _) = holding_left_pad().await;

    let deprecated = deprecated(&registry, &[("9.9.9", Some("never published"))]).await;

    assert!(deprecated.is_ok(), "{deprecated:?}");
    assert_eq!(registry.accounted(), []);
}

#[tokio::test]
async fn accounts_for_a_deprecation_with_the_package_the_version_and_its_tarball() {
    let (registry, tarball) = holding_left_pad().await;

    deprecated(&registry, &[("1.0.0", Some("use right-pad"))])
        .await
        .unwrap();

    assert_eq!(
        registry.accounted(),
        [Accounted::PackageDeprecated {
            repository: registry.name.clone(),
            package: "left-pad".to_owned(),
            version: "1.0.0".to_owned(),
            tarball: digest_of(&tarball),
        }]
    );
}

#[tokio::test]
async fn accounts_for_a_version_deprecated_no_more() {
    let (registry, tarball) = holding_left_pad().await;
    deprecated(&registry, &[("1.0.0", Some("use right-pad"))])
        .await
        .unwrap();

    deprecated(&registry, &[("1.0.0", None)]).await.unwrap();

    assert_eq!(
        registry.accounted().last(),
        Some(&Accounted::PackageUndeprecated {
            repository: registry.name.clone(),
            package: "left-pad".to_owned(),
            version: "1.0.0".to_owned(),
            tarball: digest_of(&tarball),
        })
    );
}

#[tokio::test]
async fn a_deprecation_replayed_changes_nothing_and_accounts_for_nothing_more() {
    let (registry, _) = holding_left_pad().await;
    deprecated(&registry, &[("1.0.0", Some("use right-pad"))])
        .await
        .unwrap();

    deprecated(&registry, &[("1.0.0", Some("use right-pad"))])
        .await
        .unwrap();

    assert_eq!(registry.accounted().len(), 1);
}

#[tokio::test]
async fn a_version_never_deprecated_sent_without_a_message_accounts_for_nothing() {
    let (registry, _) = holding_left_pad().await;

    deprecated(&registry, &[("1.0.0", None)]).await.unwrap();

    assert_eq!(registry.accounted(), []);
}

#[tokio::test]
async fn refuses_a_caller_who_may_only_read_the_repository() {
    let name = npm_repository();
    let registry = Registry::guarded(&[format!("{name};ecosystem=npm")], &[]).await;
    let writer = registry.holder(&[Action::Write], &[&name]).await;
    registry
        .published(Some(&writer), left_pad("1.0.0", &tarball_of("1.0.0")))
        .await
        .unwrap();
    let reader = registry.holder(&[Action::Read], &[&name]).await;

    let refused = registry
        .deprecation()
        .deprecate(
            &registry.caller(Some(&reader)).await,
            &registry.repository(),
            "left-pad",
            &messages(&[("1.0.0", Some("use right-pad"))]),
        )
        .await;

    assert!(
        matches!(refused, Err(DeprecationRefused::NotPermitted(_))),
        "{refused:?}"
    );
    assert_eq!(message_of(&registry, "1.0.0").await, None);
}
