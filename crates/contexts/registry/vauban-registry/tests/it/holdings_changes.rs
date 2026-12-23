//! What the registry publishes when the artefacts a repository holds change.

use crate::oci::{AskedGate, Registry};

use axum::http::Method;
use sha2::{Digest as _, Sha256};
use vauban_policy_contract::PromotionDecision;
use vauban_registry::domain::{MavenChecksum, MavenCoordinates, PublishedVersion};

fn digest_of(bytes: &[u8]) -> String {
    let hash = Sha256::digest(bytes);
    let hex: String = hash.iter().map(|byte| format!("{byte:02x}")).collect();
    format!("sha256:{hex}")
}

async fn registry_of(ecosystem: &str) -> Registry {
    let name = format!("{ecosystem}/{}", uuid::Uuid::now_v7().simple());
    Registry::declaring_all(&[format!("{name};ecosystem={ecosystem}")]).await
}

fn release_file(extension: &str) -> MavenCoordinates {
    MavenCoordinates {
        group: "com.acme".to_owned(),
        artifact: "app".to_owned(),
        version: "1.0".to_owned(),
        classifier: None,
        extension: extension.to_owned(),
    }
}

/// Deploys a release's file into `registry`, and answers its digest.
async fn deployed(registry: &Registry, extension: &str) -> String {
    let bytes = format!("a {extension} {}", uuid::Uuid::now_v7()).into_bytes();
    registry
        .deployed(None, release_file(extension), &bytes)
        .await
        .expect("the file is deployed");
    digest_of(&bytes)
}

#[tokio::test]
async fn pushing_a_manifest_publishes_that_its_holdings_changed() {
    let registry = Registry::start().await;
    let (_, digest) = registry.pushed_manifest("v1").await;
    assert_eq!(registry.published_holdings_changes(&digest).await, 1);
}

#[tokio::test]
async fn pushing_a_manifest_the_repository_already_holds_publishes_no_change() {
    let registry = Registry::start().await;
    let (_, digest) = registry.pushed_manifest("v1").await;
    registry.pushed_manifest("v1").await;
    assert_eq!(registry.published_holdings_changes(&digest).await, 1);
}

#[tokio::test]
async fn deleting_a_manifest_publishes_that_its_holdings_changed() {
    let registry = Registry::start().await;
    let (_, digest) = registry.pushed_manifest("v1").await;
    let uri = format!("/v2/{}/manifests/{digest}", registry.name);
    registry.send(Method::DELETE, &uri, &[], Vec::new()).await;
    assert_eq!(registry.published_holdings_changes(&digest).await, 2);
}

#[tokio::test]
async fn promoting_an_artefact_publishes_that_its_holdings_changed() {
    let id = uuid::Uuid::now_v7().simple();
    let target = format!("releases/{id}");
    let registry = Registry::declaring_all(&[format!("built/{id}"), target.clone()])
        .await
        .promoting(AskedGate::deciding(PromotionDecision::Promote));
    let (_, digest) = registry.pushed_manifest("1.0").await;
    registry.promote(&target, &digest, "1.0", None).await;
    assert_eq!(registry.published_holdings_changes(&digest).await, 2);
}

#[tokio::test]
async fn publishing_an_npm_version_publishes_that_its_holdings_changed() {
    let registry = registry_of("npm").await;
    let tarball = format!("left-pad {}", uuid::Uuid::now_v7()).into_bytes();
    let version = PublishedVersion {
        package: "left-pad".to_owned(),
        version: "1.0.0".to_owned(),
        tarball: tarball.clone(),
        integrity: "sha512-of-1.0.0".to_owned(),
        metadata: serde_json::json!({ "name": "left-pad", "version": "1.0.0" }),
        tags: vec![],
    };

    let publishing = registry.published(None, version).await;

    publishing.expect("the version is published");
    let digest = digest_of(&tarball);
    assert_eq!(registry.published_holdings_changes(&digest).await, 1);
}

#[tokio::test]
async fn deploying_a_maven_release_publishes_that_the_holdings_of_its_main_jar_changed() {
    let registry = registry_of("maven").await;

    let jar = deployed(&registry, "jar").await;

    assert_eq!(registry.published_holdings_changes(&jar).await, 1);
}

#[tokio::test]
async fn deploying_a_pom_publishes_no_change() {
    let registry = registry_of("maven").await;

    let pom = deployed(&registry, "pom").await;

    assert_eq!(registry.published_holdings_changes(&pom).await, 0);
}

#[tokio::test]
async fn withdrawing_a_maven_release_s_main_jar_publishes_that_its_holdings_changed() {
    let registry = registry_of("maven").await;
    let jar = deployed(&registry, "jar").await;

    let wrong = registry
        .verified(
            None,
            &release_file("jar"),
            MavenChecksum::Sha1,
            Some("wrong"),
        )
        .await;

    assert!(wrong.is_err());
    assert_eq!(registry.published_holdings_changes(&jar).await, 2);
}
