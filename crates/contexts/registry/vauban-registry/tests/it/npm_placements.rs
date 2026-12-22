//! Where an npm version's tarball is held, as every artefact page reads it to decide who may see it.

use crate::oci::Registry;

use serde_json::json;
use sha2::{Digest as _, Sha256};
use vauban_registry::application::port::{ArtefactQuery, ListCursor, Placements};
use vauban_registry::contract::{HeldMediaTypes, HeldPackage, NPM_TARBALL};
use vauban_registry::domain::{PublishedVersion, RepositoryName};
use vauban_registry::infrastructure::postgres::PostgresPlacements;
use vauban_storage::contract::Digest;

fn digest_of(tarball: &[u8]) -> Digest {
    let hex: String = Sha256::digest(tarball)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    format!("sha256:{hex}").parse().expect("a digest")
}

fn left_pad(version: &str, tarball: &[u8]) -> PublishedVersion {
    PublishedVersion {
        package: "left-pad".to_owned(),
        version: version.to_owned(),
        tarball: tarball.to_vec(),
        integrity: format!("sha512-of-{version}"),
        metadata: json!({ "name": "left-pad", "version": version }),
        tags: vec!["latest".to_owned()],
    }
}

fn a_tarball() -> Vec<u8> {
    format!("left-pad {}", uuid::Uuid::now_v7()).into_bytes()
}

/// A registry declaring an OCI repository, and an npm one it names second.
async fn holding_images_and_packages() -> (Registry, RepositoryName) {
    let images = format!("team/{}", uuid::Uuid::now_v7().simple());
    let packages = format!("npm/{}", uuid::Uuid::now_v7().simple());
    let registry = Registry::declaring_all(&[images, format!("{packages};ecosystem=npm")]).await;
    (registry, packages.parse().expect("a repository name"))
}

/// The repositories `registry` declares: its images' and `packages`.
async fn authorities(registry: &Registry, packages: &RepositoryName) -> Vec<uuid::Uuid> {
    sqlx::query_scalar("SELECT id FROM repository WHERE name = ANY($1)")
        .bind([registry.name.clone(), packages.to_string()])
        .fetch_all(&registry.pool())
        .await
        .expect("the repositories are readable")
}

/// The digest, repository, package and tags of each placement listed under the repositories the
/// registry declares.
async fn listed(
    registry: &Registry,
    packages: &RepositoryName,
    query: &ArtefactQuery,
    after: Option<&ListCursor>,
    limit: u32,
) -> Vec<(String, String, Option<HeldPackage>, Vec<String>)> {
    let authorities = authorities(registry, packages).await;
    registry
        .placements()
        .listed(&authorities, query, after, limit)
        .await
        .expect("the placements read")
        .into_iter()
        .map(|listed| {
            (
                listed.digest.to_string(),
                listed.placement.repository,
                listed.placement.package,
                listed.placement.tags,
            )
        })
        .collect()
}

fn left_pad_at(version: &str) -> Option<HeldPackage> {
    Some(HeldPackage {
        name: "left-pad".to_owned(),
        version: version.to_owned(),
    })
}

#[tokio::test]
async fn a_tarball_held_as_an_npm_version_is_placed_in_its_repository_with_its_dist_tags() {
    let name = format!("npm/{}", uuid::Uuid::now_v7().simple());
    let registry = Registry::declaring_all(&[format!("{name};ecosystem=npm")]).await;
    let tarball = format!("left-pad {}", uuid::Uuid::now_v7()).into_bytes();
    registry
        .published(
            None,
            PublishedVersion {
                package: "left-pad".to_owned(),
                version: "1.0.0".to_owned(),
                tarball: tarball.clone(),
                integrity: "sha512-of-1.0.0".to_owned(),
                metadata: json!({ "name": "left-pad", "version": "1.0.0" }),
                tags: vec!["latest".to_owned()],
            },
        )
        .await
        .unwrap();

    let placements = registry
        .placements()
        .of(&digest_of(&tarball))
        .await
        .expect("the placements read");

    assert_eq!(
        placements
            .iter()
            .map(|placement| (
                placement.repository.as_str(),
                placement.media_type.as_str(),
                placement.tags.clone(),
                placement.is_released
            ))
            .collect::<Vec<_>>(),
        [(name.as_str(), NPM_TARBALL, vec!["latest".to_owned()], false)]
    );
}

#[tokio::test]
async fn a_tarball_held_as_an_npm_version_names_its_package_and_version() {
    let name = format!("npm/{}", uuid::Uuid::now_v7().simple());
    let registry = Registry::declaring_all(&[format!("{name};ecosystem=npm")]).await;
    let tarball = a_tarball();
    registry
        .published(None, left_pad("1.0.0", &tarball))
        .await
        .unwrap();

    let placements = registry
        .placements()
        .of(&digest_of(&tarball))
        .await
        .expect("the placements read");

    assert_eq!(placements[0].package, left_pad_at("1.0.0"));
}

#[tokio::test]
async fn an_image_names_no_package() {
    let registry = Registry::start().await;
    let (_, digest) = registry.pushed_manifest("1.0.0").await;

    let placements = registry
        .placements()
        .of(&digest.parse().expect("a digest"))
        .await
        .expect("the placements read");

    assert_eq!(placements[0].package, None);
}

#[tokio::test]
async fn lists_an_npm_version_with_its_package_and_dist_tags_among_the_images() {
    let (registry, packages) = holding_images_and_packages().await;
    let (_, image) = registry.pushed_manifest("1.0.0").await;
    let tarball = a_tarball();
    registry
        .published_into(&packages, None, left_pad("1.0.0", &tarball))
        .await
        .unwrap();

    let page = listed(&registry, &packages, &ArtefactQuery::default(), None, 50).await;

    assert_eq!(
        page,
        [
            (
                digest_of(&tarball).to_string(),
                packages.to_string(),
                left_pad_at("1.0.0"),
                vec!["latest".to_owned()]
            ),
            (image, registry.name.clone(), None, vec!["1.0.0".to_owned()]),
        ]
    );
}

#[tokio::test]
async fn finds_an_npm_version_by_its_package_at_its_version() {
    let (registry, packages) = holding_images_and_packages().await;
    registry
        .published_into(&packages, None, left_pad("1.0.0", &a_tarball()))
        .await
        .unwrap();
    let wanted = a_tarball();
    registry
        .published_into(&packages, None, left_pad("1.1.0", &wanted))
        .await
        .unwrap();
    let query = ArtefactQuery {
        text: Some("LEFT-PAD@1.1".to_owned()),
        ..ArtefactQuery::default()
    };

    let page = listed(&registry, &packages, &query, None, 50).await;

    assert_eq!(
        page.into_iter().map(|row| row.0).collect::<Vec<_>>(),
        [digest_of(&wanted).to_string()]
    );
}

#[tokio::test]
async fn reads_the_image_on_the_page_after_an_npm_version() {
    let (registry, packages) = holding_images_and_packages().await;
    let (_, image) = registry.pushed_manifest("1.0.0").await;
    registry
        .published_into(&packages, None, left_pad("1.0.0", &a_tarball()))
        .await
        .unwrap();
    let authorities = authorities(&registry, &packages).await;
    let first = registry
        .placements()
        .listed(&authorities, &ArtefactQuery::default(), None, 1)
        .await
        .expect("the placements read");

    let next = listed(
        &registry,
        &packages,
        &ArtefactQuery::default(),
        Some(&ListCursor::after(&first[0])),
        50,
    )
    .await;

    assert_eq!(
        next.into_iter().map(|row| row.0).collect::<Vec<_>>(),
        [image]
    );
}

#[tokio::test]
async fn a_tarball_is_held_as_npm_s_media_type_and_one_nobody_holds_as_none() {
    let (registry, packages) = holding_images_and_packages().await;
    let tarball = a_tarball();
    registry
        .published_into(&packages, None, left_pad("1.0.0", &tarball))
        .await
        .expect("the version is published");
    let placements = PostgresPlacements::new(registry.pool());

    let held = placements.media_types_of(&digest_of(&tarball)).await;
    let unheld = placements.media_types_of(&digest_of(b"held nowhere")).await;

    assert_eq!(
        (held.expect("readable"), unheld.expect("readable")),
        (vec![NPM_TARBALL.to_owned()], Vec::<String>::new())
    );
}
