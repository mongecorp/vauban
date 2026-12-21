//! Which repositories hold an npm version's tarball, as another context reads the registry's
//! holdings to count what it finds in them.

use crate::oci::Registry;

use serde_json::json;
use sha2::{Digest as _, Sha256};
use vauban_registry::contract::{
    ArtefactHoldings, HeldArtefacts, Holding, HoldingCursor, HoldingsByRepository,
    RepositoryHoldings,
};
use vauban_registry::domain::PublishedVersion;
use vauban_storage::contract::Digest;

fn digest_of(tarball: &[u8]) -> Digest {
    let hex: String = Sha256::digest(tarball)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    format!("sha256:{hex}").parse().expect("a digest")
}

/// A registry declaring one npm repository.
async fn an_npm_registry() -> Registry {
    let name = format!("npm/{}", uuid::Uuid::now_v7().simple());
    Registry::declaring_all(&[format!("{name};ecosystem=npm")]).await
}

/// Publishes `left-pad@version` from a tarball of its own; returns the tarball's digest.
async fn published(registry: &Registry, version: &str) -> Digest {
    let tarball = format!("left-pad {version} {}", uuid::Uuid::now_v7()).into_bytes();
    registry
        .published(
            None,
            PublishedVersion {
                package: "left-pad".to_owned(),
                version: version.to_owned(),
                tarball: tarball.clone(),
                integrity: format!("sha512-of-{version}"),
                metadata: json!({ "name": "left-pad", "version": version }),
                tags: vec!["latest".to_owned()],
            },
        )
        .await
        .expect("the version is published");
    digest_of(&tarball)
}

fn by_repository(held: Vec<Holding>) -> Vec<(String, String)> {
    let mut held: Vec<_> = held
        .into_iter()
        .map(|holding| (holding.repository, holding.digest.to_string()))
        .collect();
    held.sort();
    held
}

#[tokio::test]
async fn a_tarball_held_as_an_npm_version_is_held_by_its_repository() {
    let registry = an_npm_registry().await;
    let tarball = published(&registry, "1.0.0").await;

    let held = registry
        .holdings()
        .held(std::slice::from_ref(&tarball))
        .await
        .expect("the holdings are readable");

    assert_eq!(
        by_repository(held),
        [(registry.name.clone(), tarball.to_string())]
    );
}

#[tokio::test]
async fn a_declared_npm_repository_holds_the_versions_published_into_it() {
    let registry = an_npm_registry().await;
    let tarball = published(&registry, "1.0.0").await;

    let held = registry
        .holdings()
        .held_under(&registry.name)
        .await
        .expect("the holdings are readable");

    assert_eq!(
        by_repository(held),
        [(registry.name.clone(), tarball.to_string())]
    );
}

#[tokio::test]
async fn what_an_npm_repository_holds_is_read_a_page_at_a_time_each_once() {
    let registry = an_npm_registry().await;
    let mut tarballs = Vec::new();
    for version in ["1.0.0", "2.0.0", "3.0.0"] {
        tarballs.push(published(&registry, version).await.to_string());
    }
    tarballs.sort();
    let holdings = registry.holdings();

    let first = holdings
        .held_in(&registry.name, None, 2)
        .await
        .expect("the holdings are readable");
    let last = first.last().expect("a full page").digest.to_string();
    let next = holdings
        .held_in(&registry.name, Some(&last), 2)
        .await
        .expect("the holdings are readable");

    let mut read: Vec<String> = [first, next]
        .concat()
        .into_iter()
        .map(|holding| holding.digest.to_string())
        .collect();
    read.sort();
    assert_eq!(read, tarballs);
}

#[tokio::test]
async fn the_npm_versions_declared_repositories_hold_are_read_a_page_at_a_time_each_once() {
    let registry = an_npm_registry().await;
    let mut tarballs = Vec::new();
    for version in ["1.0.0", "2.0.0", "3.0.0"] {
        tarballs.push(published(&registry, version).await.to_string());
    }
    tarballs.sort();
    let holdings = registry.holdings();
    let just_before = HoldingCursor {
        repository: registry.name[..registry.name.len() - 1].to_owned(),
        digest: String::new(),
    };

    let first = holdings
        .held_after(Some(&just_before), 2)
        .await
        .expect("the holdings are readable");
    let last = first.last().expect("a full page");
    let after = HoldingCursor {
        repository: last.repository.clone(),
        digest: last.digest.to_string(),
    };
    let next = holdings
        .held_after(Some(&after), 1)
        .await
        .expect("the holdings are readable");

    let read: Vec<(String, String)> = by_repository([first, next].concat())
        .into_iter()
        .filter(|(repository, _)| *repository == registry.name)
        .collect();
    let expected: Vec<(String, String)> = tarballs
        .into_iter()
        .map(|tarball| (registry.name.clone(), tarball))
        .collect();
    assert_eq!(read, expected);
}

#[tokio::test]
async fn a_published_npm_version_is_counted_among_the_held_artefacts() {
    let registry = an_npm_registry().await;
    let before = registry
        .holdings()
        .held_artefacts()
        .await
        .expect("the held artefacts are readable");

    published(&registry, "1.0.0").await;

    let after = registry
        .holdings()
        .held_artefacts()
        .await
        .expect("the held artefacts are readable");
    assert!(after > before, "{after} after, {before} before");
}

#[tokio::test]
async fn a_tarball_held_as_an_npm_version_is_not_unheld() {
    let registry = an_npm_registry().await;
    let tarball = published(&registry, "1.0.0").await;

    let unheld = registry
        .holdings()
        .unheld()
        .await
        .expect("the unheld artefacts are readable");

    assert!(!unheld.contains(&tarball.to_string()));
}

#[tokio::test]
async fn the_page_after_an_image_reads_on_into_the_npm_versions_of_the_next_repository() {
    let images = format!("crossing/{}", uuid::Uuid::now_v7().simple());
    let packages = format!("{images}-npm");
    let registry =
        Registry::declaring_all(&[images.clone(), format!("{packages};ecosystem=npm")]).await;
    let (_, image) = registry.pushed_manifest("1.0").await;
    let packages_name = packages.parse().expect("a repository name");
    let tarball = format!("left-pad {}", uuid::Uuid::now_v7()).into_bytes();
    registry
        .published_into(
            &packages_name,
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
        .expect("the version is published");
    let on_the_image = HoldingCursor {
        repository: images.clone(),
        digest: image,
    };

    let next = registry
        .holdings()
        .held_after(Some(&on_the_image), 1)
        .await
        .expect("the holdings are readable");

    assert_eq!(
        by_repository(next),
        [(packages, digest_of(&tarball).to_string())]
    );
}
