//! Which artefacts composition will record, asked of one it has recorded nothing of yet.

use std::sync::Arc;

use vauban_composition::contract::{AwaitedCompositions, ReadModelError};
use vauban_composition::infrastructure::{StoredAwaitedCompositions, StoredImageManifests};
use vauban_registry::contract::{HeldMediaTypes, NPM_TARBALL, PlacementsError};
use vauban_storage::contract::Digest;

use crate::support::{IMAGE_INDEX, IMAGE_MANIFEST, MemoryStore, image_manifest, manifest};

/// Holds every artefact as one media type, as none, or cannot be read.
enum Held {
    As(&'static str),
    Nowhere,
    Unreadable,
}

impl HeldMediaTypes for Held {
    async fn media_types_of(&self, _: &Digest) -> Result<Vec<String>, PlacementsError> {
        match self {
            Held::As(media_type) => Ok(vec![(*media_type).to_owned()]),
            Held::Nowhere => Ok(Vec::new()),
            Held::Unreadable => Err(PlacementsError("down".into())),
        }
    }
}

/// Whether the artefact stored as `bytes` and held so is awaited.
async fn awaited(held: Held, bytes: Vec<u8>) -> Result<bool, ReadModelError> {
    let store = MemoryStore::default();
    let digest = store.hold_manifest(bytes);
    StoredAwaitedCompositions::new(held, StoredImageManifests::new(Arc::new(store)))
        .is_awaited(&digest)
        .await
}

#[tokio::test]
async fn an_image_is_awaited() {
    let image = awaited(Held::As(IMAGE_MANIFEST), image_manifest(&[])).await;
    assert!(image.expect("readable"));
}

#[tokio::test]
async fn an_npm_tarball_is_awaited_without_reading_it() {
    let tarball = awaited(Held::As(NPM_TARBALL), b"no manifest at all".to_vec()).await;
    assert!(tarball.expect("readable"));
}

#[tokio::test]
async fn an_image_index_is_not_awaited() {
    let index = br#"{"schemaVersion":2,"manifests":[]}"#.to_vec();
    let index = awaited(Held::As(IMAGE_INDEX), index).await;
    assert!(!index.expect("readable"));
}

#[tokio::test]
async fn an_artefact_that_is_not_an_image_is_not_awaited() {
    let chart = manifest("application/vnd.cncf.helm.config.v1+json", &[]);
    let chart = awaited(Held::As(IMAGE_MANIFEST), chart).await;
    assert!(!chart.expect("readable"));
}

#[tokio::test]
async fn an_sbom_attached_to_an_image_is_not_awaited() {
    let sbom = format!(
        r#"{{"schemaVersion":2,"artifactType":"application/vnd.cyclonedx+json",
             "config":{{"mediaType":"application/vnd.oci.image.config.v1+json","digest":"{0}"}},
             "layers":[{{"mediaType":"application/vnd.cyclonedx+json","digest":"{0}"}}],
             "subject":{{"digest":"{0}"}}}}"#,
        crate::support::position_digest(0)
    );
    let store = MemoryStore::of(&[b"{}".to_vec()]).0;
    let digest = store.hold_manifest(sbom.into_bytes());
    let manifests = StoredImageManifests::new(Arc::new(store));
    let sbom = StoredAwaitedCompositions::new(Held::As(IMAGE_MANIFEST), manifests)
        .is_awaited(&digest)
        .await;
    assert!(!sbom.expect("readable"));
}

#[tokio::test]
async fn an_artefact_no_repository_holds_is_not_awaited() {
    let gone = awaited(Held::Nowhere, image_manifest(&[])).await;
    assert!(!gone.expect("readable"));
}

#[tokio::test]
async fn what_an_artefact_is_held_as_must_be_read_to_say() {
    let unread = awaited(Held::Unreadable, image_manifest(&[])).await;
    assert!(unread.is_err());
}

#[tokio::test]
async fn an_image_whose_manifest_is_not_stored_cannot_be_said() {
    let manifests = StoredImageManifests::new(Arc::new(MemoryStore::default()));
    let missing = StoredAwaitedCompositions::new(Held::As(IMAGE_MANIFEST), manifests)
        .is_awaited(&crate::support::position_digest(0))
        .await;
    assert!(missing.is_err());
}
