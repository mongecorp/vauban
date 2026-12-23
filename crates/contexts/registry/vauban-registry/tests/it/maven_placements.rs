//! Where a Maven release's main archive is held, as the artefact list and page read it.

use crate::oci::Registry;

use sha2::{Digest as _, Sha256};
use vauban_ecosystem::contract::Ecosystem;
use vauban_registry::application::port::{ArtefactQuery, ListCursor, ListedPlacement, Placements};
use vauban_registry::contract::{HeldPackage, MAVEN_JAR, MAVEN_POM};
use vauban_registry::domain::{MavenChecksum, MavenCoordinates};
use vauban_storage::contract::Digest;

async fn maven_registry() -> Registry {
    let name = format!("java/{}", uuid::Uuid::now_v7().simple());
    Registry::declaring_all(&[format!("{name};ecosystem=maven")]).await
}

fn file(version: &str, classifier: Option<&str>, extension: &str) -> MavenCoordinates {
    MavenCoordinates {
        group: "com.acme".to_owned(),
        artifact: "billing-core".to_owned(),
        version: version.to_owned(),
        classifier: classifier.map(str::to_owned),
        extension: extension.to_owned(),
    }
}

/// Deploys bytes of this spec's own as `coordinates`, and answers their digest.
async fn deployed(registry: &Registry, coordinates: MavenCoordinates) -> Digest {
    let bytes = format!("a file {}", uuid::Uuid::now_v7()).into_bytes();
    registry
        .deployed(None, coordinates, &bytes)
        .await
        .expect("the file is deployed");
    let hex: String = Sha256::digest(&bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    format!("sha256:{hex}").parse().expect("a digest")
}

fn billing_core_at(version: &str) -> Option<HeldPackage> {
    Some(HeldPackage {
        name: "com.acme:billing-core".to_owned(),
        version: version.to_owned(),
    })
}

async fn authority(registry: &Registry) -> uuid::Uuid {
    registry
        .kept(&registry.name)
        .await
        .expect("the registry declares its repository")
        .authority()
        .as_uuid()
}

async fn listed(
    registry: &Registry,
    query: &ArtefactQuery,
    after: Option<&ListCursor>,
    limit: u32,
) -> Vec<ListedPlacement> {
    registry
        .placements()
        .listed(&[authority(registry).await], query, after, limit)
        .await
        .expect("the placements read")
}

fn digests(page: Vec<ListedPlacement>) -> Vec<Digest> {
    page.into_iter().map(|listed| listed.digest).collect()
}

#[tokio::test]
async fn a_release_s_main_jar_is_placed_in_its_repository_by_its_coordinates() {
    let registry = maven_registry().await;
    let jar = deployed(&registry, file("2.4.0", None, "jar")).await;

    let placements = registry.placements().of(&jar).await.expect("readable");

    assert_eq!(
        placements
            .into_iter()
            .map(|held| (held.repository, held.media_type, held.package, held.tags))
            .collect::<Vec<_>>(),
        [(
            registry.name.clone(),
            MAVEN_JAR.to_owned(),
            billing_core_at("2.4.0"),
            Vec::new()
        )]
    );
}

#[tokio::test]
async fn a_jar_is_placed_as_pushed_when_it_was_deployed() {
    let registry = maven_registry().await;
    let jar = deployed(&registry, file("2.4.0", None, "jar")).await;

    let placements = registry.placements().of(&jar).await.expect("readable");

    assert_eq!(
        Some(placements[0].pushed_at),
        registry.deployed_at(&file("2.4.0", None, "jar")).await
    );
}

#[tokio::test]
async fn a_release_s_pom_and_classified_jar_are_placed_nowhere() {
    let registry = maven_registry().await;
    let pom = deployed(&registry, file("2.4.0", None, "pom")).await;
    let sources = deployed(&registry, file("2.4.0", Some("sources"), "jar")).await;

    let placements = registry.placements();

    assert_eq!(
        (
            placements.of(&pom).await.expect("readable").len(),
            placements.of(&sources).await.expect("readable").len()
        ),
        (0, 0)
    );
}

#[tokio::test]
async fn lists_a_release_once_by_its_main_jar() {
    let registry = maven_registry().await;
    let jar = deployed(&registry, file("2.4.0", None, "jar")).await;
    deployed(&registry, file("2.4.0", None, "pom")).await;
    deployed(&registry, file("2.4.0", Some("sources"), "jar")).await;

    let page = listed(&registry, &ArtefactQuery::default(), None, 50).await;

    assert_eq!(
        page.into_iter()
            .map(|listed| (listed.digest, listed.ecosystem, listed.placement.package))
            .collect::<Vec<_>>(),
        [(jar, Ecosystem::Maven, billing_core_at("2.4.0"))]
    );
}

#[tokio::test]
async fn lists_a_release_that_holds_only_a_pom_by_its_pom() {
    let registry = maven_registry().await;
    let pom = deployed(&registry, file("3", None, "pom")).await;

    let page = listed(&registry, &ArtefactQuery::default(), None, 50).await;

    assert_eq!(
        page.into_iter()
            .map(|listed| (
                listed.digest,
                listed.placement.media_type,
                listed.placement.package
            ))
            .collect::<Vec<_>>(),
        [(pom, MAVEN_POM.to_owned(), billing_core_at("3"))]
    );
}

#[tokio::test]
async fn lists_a_release_of_a_signed_pom_and_its_module_metadata_once_by_its_pom() {
    let registry = maven_registry().await;
    let pom = deployed(&registry, file("3", None, "pom")).await;
    deployed(&registry, file("3", None, "pom.asc")).await;
    deployed(&registry, file("3", None, "module")).await;

    let page = listed(&registry, &ArtefactQuery::default(), None, 50).await;

    assert_eq!(digests(page), [pom]);
}

#[tokio::test]
async fn lists_a_release_by_its_jar_alone_once_one_joins_its_pom() {
    let registry = maven_registry().await;
    deployed(&registry, file("2.4.0", None, "pom")).await;
    let jar = deployed(&registry, file("2.4.0", None, "jar")).await;

    let page = listed(&registry, &ArtefactQuery::default(), None, 50).await;

    assert_eq!(digests(page), [jar]);
}

#[tokio::test]
async fn lists_no_release_of_a_pom_and_a_classified_jar_which_holds_code_yet_no_main_archive() {
    let registry = maven_registry().await;
    deployed(&registry, file("2.4.0", None, "pom")).await;
    deployed(&registry, file("2.4.0", Some("linux"), "jar")).await;

    let page = listed(&registry, &ArtefactQuery::default(), None, 50).await;

    assert_eq!(digests(page), []);
}

#[tokio::test]
async fn lists_a_release_by_its_pom_again_once_its_jar_is_withdrawn() {
    let registry = maven_registry().await;
    let pom = deployed(&registry, file("2.4.0", None, "pom")).await;
    let jar = file("2.4.0", None, "jar");
    deployed(&registry, jar.clone()).await;
    let wrong = "0".repeat(40);
    registry
        .verified(None, &jar, MavenChecksum::Sha1, Some(&wrong))
        .await
        .expect_err("a wrong checksum withdraws the jar");

    let page = listed(&registry, &ArtefactQuery::default(), None, 50).await;

    assert_eq!(digests(page), [pom]);
}

#[tokio::test]
async fn places_a_release_that_holds_only_a_pom_by_its_pom_and_no_other() {
    let registry = maven_registry().await;
    let alone = deployed(&registry, file("3", None, "pom")).await;
    let beside_a_jar = deployed(&registry, file("2.4.0", None, "pom")).await;
    deployed(&registry, file("2.4.0", None, "jar")).await;
    let placements = registry.placements();

    let placed = placements.placed_by_pom(&alone).await.expect("readable");
    let beside = placements
        .placed_by_pom(&beside_a_jar)
        .await
        .expect("readable");

    assert_eq!(
        (
            placed.into_iter().map(|held| held.package).collect(),
            beside.len()
        ),
        (vec![billing_core_at("3")], 0)
    );
}

#[tokio::test]
async fn places_and_lists_a_release_whose_main_archive_is_a_war() {
    let registry = maven_registry().await;
    let war = deployed(&registry, file("2.4.0", None, "war")).await;

    let placed = registry.placements().of(&war).await.expect("readable");
    let page = listed(&registry, &ArtefactQuery::default(), None, 50).await;

    assert_eq!(
        (
            placed.into_iter().map(|held| held.package).collect(),
            digests(page)
        ),
        (vec![billing_core_at("2.4.0")], vec![war])
    );
}

#[tokio::test]
async fn lists_no_release_to_a_reader_of_another_maven_repository_alone() {
    let registry = maven_registry().await;
    deployed(&registry, file("2.4.0", None, "jar")).await;
    let another = maven_registry().await;

    let page = registry
        .placements()
        .listed(
            &[authority(&another).await],
            &ArtefactQuery::default(),
            None,
            50,
        )
        .await
        .expect("the placements read");

    assert_eq!(digests(page), []);
}

#[tokio::test]
async fn finds_a_release_by_part_of_its_coordinates() {
    let registry = maven_registry().await;
    deployed(&registry, file("2.4.0", None, "jar")).await;
    let wanted = deployed(&registry, file("2.5.0", None, "jar")).await;
    let query = ArtefactQuery {
        text: Some("ACME:billing-core:2.5".to_owned()),
        ..ArtefactQuery::default()
    };

    let page = listed(&registry, &query, None, 50).await;

    assert_eq!(digests(page), [wanted]);
}

#[tokio::test]
async fn reads_the_release_deployed_before_on_the_next_page() {
    let registry = maven_registry().await;
    let older = deployed(&registry, file("2.4.0", None, "jar")).await;
    let newer = deployed(&registry, file("2.5.0", None, "jar")).await;
    let first = listed(&registry, &ArtefactQuery::default(), None, 1).await;
    let after = ListCursor::after(&first[0]);

    let next = listed(&registry, &ArtefactQuery::default(), Some(&after), 50).await;

    assert_eq!((digests(first), digests(next)), (vec![newer], vec![older]));
}
