//! Where an npm version's tarball is held, as every artefact page reads it to decide who may see it.

use crate::oci::Registry;

use serde_json::json;
use sha2::{Digest as _, Sha256};
use vauban_registry::application::port::Placements;
use vauban_registry::contract::NPM_TARBALL;
use vauban_registry::domain::PublishedVersion;
use vauban_storage::contract::Digest;

fn digest_of(tarball: &[u8]) -> Digest {
    let hex: String = Sha256::digest(tarball)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    format!("sha256:{hex}").parse().expect("a digest")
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
