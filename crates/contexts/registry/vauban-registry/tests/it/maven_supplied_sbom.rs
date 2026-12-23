//! A CycloneDX SBOM deployed beside a release's main archive is announced as supplied for it, in
//! whichever order Maven deploys the two.

use crate::oci::Registry;

use sha2::{Digest as _, Sha256};
use vauban_registry::domain::MavenCoordinates;

fn file(classifier: Option<&str>, extension: &str) -> MavenCoordinates {
    MavenCoordinates {
        group: "com.acme".to_owned(),
        artifact: "app".to_owned(),
        version: "1.0".to_owned(),
        classifier: classifier.map(str::to_owned),
        extension: extension.to_owned(),
    }
}

fn jar() -> MavenCoordinates {
    file(None, "jar")
}

fn sbom() -> MavenCoordinates {
    file(Some("cyclonedx"), "json")
}

fn digest_of(bytes: &[u8]) -> String {
    let hex: String = Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    format!("sha256:{hex}")
}

fn bytes_of_a(file: &str) -> Vec<u8> {
    format!("a {file} {}", uuid::Uuid::now_v7()).into_bytes()
}

async fn maven_registry() -> Registry {
    let name = format!("java/{}", uuid::Uuid::now_v7().simple());
    Registry::declaring_all(&[format!("{name};ecosystem=maven")]).await
}

/// The (subject, sbom) pairs announced as supplied in the registry's repository.
async fn supplied(registry: &Registry) -> Vec<(String, String)> {
    sqlx::query_as(
        "SELECT payload->>'subject', payload->>'sbom' FROM outbox
          WHERE topic = 'maven.sbom_supplied' AND payload->>'repository' = $1",
    )
    .bind(&registry.name)
    .fetch_all(&registry.pool())
    .await
    .expect("the outbox is readable")
}

/// Deploys `files` in order, each with bytes of its own: their digests.
async fn deployed_in_order(registry: &Registry, files: &[MavenCoordinates]) -> Vec<String> {
    let mut digests = Vec::new();
    for coordinates in files {
        let bytes = bytes_of_a(&coordinates.extension);
        registry
            .deployed(None, coordinates.clone(), &bytes)
            .await
            .expect("the file is deployed");
        digests.push(digest_of(&bytes));
    }
    digests
}

#[tokio::test]
async fn announces_an_sbom_deployed_after_its_release_s_main_archive_as_supplied_for_it() {
    let registry = maven_registry().await;

    let digests = deployed_in_order(&registry, &[jar(), sbom()]).await;

    assert_eq!(
        supplied(&registry).await,
        [(digests[0].clone(), digests[1].clone())]
    );
}

#[tokio::test]
async fn announces_an_sbom_deployed_before_its_release_s_main_archive_as_supplied_for_it() {
    let registry = maven_registry().await;

    let digests = deployed_in_order(&registry, &[sbom(), jar()]).await;

    assert_eq!(
        supplied(&registry).await,
        [(digests[1].clone(), digests[0].clone())]
    );
}

#[tokio::test]
async fn announces_nothing_for_a_release_without_an_sbom() {
    let registry = maven_registry().await;

    deployed_in_order(&registry, &[jar(), file(None, "pom")]).await;

    assert_eq!(supplied(&registry).await, Vec::new());
}

#[tokio::test]
async fn announces_nothing_for_an_sbom_beside_several_main_archives() {
    let registry = maven_registry().await;

    deployed_in_order(&registry, &[jar(), file(None, "war"), sbom()]).await;

    assert_eq!(supplied(&registry).await, Vec::new());
}
