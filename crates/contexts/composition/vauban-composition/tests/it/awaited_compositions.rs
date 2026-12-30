//! Which artefacts composition will record, asked of one it has recorded nothing of yet.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use vauban_composition::application::port::{
    GivenUpCompositions, LearntComposability, RecordsError,
};
use vauban_composition::contract::{AwaitedCompositions, ReadModelError, Uncomposed};
use vauban_composition::infrastructure::{StoredAwaitedCompositions, StoredImageManifests};
use vauban_registry::contract::{CARGO_CRATE, MAVEN_JAR, NPM_TARBALL};
use vauban_storage::contract::Digest;

use crate::support::{
    Held, IMAGE_INDEX, IMAGE_MANIFEST, MemoryStore, NO_ROOT_FILESYSTEM, image_manifest,
    manifest_with_config,
};

/// Whether composing every artefact was given up on.
struct GivenUp(bool);

impl GivenUpCompositions for GivenUp {
    async fn is_given_up(&self, _: &Digest) -> Result<bool, ReadModelError> {
        Ok(self.0)
    }
}

/// Nothing learnt yet of whether anything composes an artefact.
impl LearntComposability for GivenUp {
    async fn is_composable(&self, _: &Digest, _: &str) -> Result<Option<bool>, ReadModelError> {
        Ok(None)
    }

    async fn learn(&self, _: &Digest, _: &str, _: bool) -> Result<(), RecordsError> {
        Ok(())
    }
}

/// Composing every artefact first learnt whether anything composes it; none given up.
struct Learnt(bool);

impl GivenUpCompositions for Learnt {
    async fn is_given_up(&self, _: &Digest) -> Result<bool, ReadModelError> {
        Ok(false)
    }
}

impl LearntComposability for Learnt {
    async fn is_composable(&self, _: &Digest, _: &str) -> Result<Option<bool>, ReadModelError> {
        Ok(Some(self.0))
    }

    async fn learn(&self, _: &Digest, _: &str, _: bool) -> Result<(), RecordsError> {
        Ok(())
    }
}

/// What was learnt of each artefact, kept as it is told; none given up.
#[derive(Default)]
struct Kept(Mutex<HashMap<(Digest, String), bool>>);

impl GivenUpCompositions for Kept {
    async fn is_given_up(&self, _: &Digest) -> Result<bool, ReadModelError> {
        Ok(false)
    }
}

impl LearntComposability for Kept {
    async fn is_composable(
        &self,
        digest: &Digest,
        media_type: &str,
    ) -> Result<Option<bool>, ReadModelError> {
        let kept = self.0.lock().expect("unpoisoned");
        Ok(kept.get(&(digest.clone(), media_type.to_owned())).copied())
    }

    async fn learn(
        &self,
        digest: &Digest,
        media_type: &str,
        is_composable: bool,
    ) -> Result<(), RecordsError> {
        let mut kept = self.0.lock().expect("unpoisoned");
        kept.insert((digest.clone(), media_type.to_owned()), is_composable);
        Ok(())
    }
}

#[tokio::test]
async fn an_image_held_after_its_bytes_were_learnt_composed_by_nothing_as_another_type_is_awaited()
{
    let store = MemoryStore::default();
    let digest = store.hold_manifest(image_manifest(&[]));
    let kept = Kept::default();
    kept.learn(
        &digest,
        "application/vnd.oci.artifact.manifest.v1+json",
        false,
    )
    .await
    .expect("kept");
    let manifests = StoredImageManifests::new(Arc::new(store));
    let awaited = StoredAwaitedCompositions::new(Held::As(IMAGE_MANIFEST), manifests, kept);

    let image = awaited.why_uncomposed(&digest).await;

    assert_eq!(image.expect("readable"), Uncomposed::Awaited);
}

#[tokio::test]
async fn an_artefact_with_nothing_learnt_has_its_manifest_read_the_first_time_it_is_asked_only() {
    let store = Arc::new(MemoryStore::default());
    let config = store.hold_manifest(NO_ROOT_FILESYSTEM.to_vec());
    let chart = manifest_with_config("application/vnd.cncf.helm.config.v1+json", &config, &[]);
    let digest = store.hold_manifest(chart);
    let manifests = StoredImageManifests::new(store.clone());
    let awaited =
        StoredAwaitedCompositions::new(Held::As(IMAGE_MANIFEST), manifests, Kept::default());
    let first = awaited.why_uncomposed(&digest).await.expect("readable");
    let read_first = store.reads();

    let again = awaited.why_uncomposed(&digest).await.expect("readable");

    assert_eq!(
        (first, again, store.reads() - read_first),
        (Uncomposed::Never, Uncomposed::Never, 0)
    );
}

/// Why an artefact whose manifest is not stored, held as an image, is not composed, as `learnt`.
async fn uncomposed_unread(learnt: Learnt) -> Result<Uncomposed, ReadModelError> {
    let manifests = StoredImageManifests::new(Arc::new(MemoryStore::default()));
    StoredAwaitedCompositions::new(Held::As(IMAGE_MANIFEST), manifests, learnt)
        .why_uncomposed(&crate::support::position_digest(0))
        .await
}

#[tokio::test]
async fn an_artefact_learnt_to_be_composed_by_nothing_is_not_awaited_without_its_manifest_read() {
    let never = uncomposed_unread(Learnt(false)).await;
    assert_eq!(never.expect("readable"), Uncomposed::Never);
}

#[tokio::test]
async fn an_artefact_learnt_to_be_composed_is_awaited_without_its_manifest_read() {
    let awaited = uncomposed_unread(Learnt(true)).await;
    assert_eq!(awaited.expect("readable"), Uncomposed::Awaited);
}

/// Why the artefact stored as `bytes` and held so is not composed, its composing `given_up` or not.
async fn uncomposed(
    held: Held,
    bytes: Vec<u8>,
    given_up: GivenUp,
) -> Result<Uncomposed, ReadModelError> {
    let store = MemoryStore::default();
    let digest = store.hold_manifest(bytes);
    StoredAwaitedCompositions::new(held, StoredImageManifests::new(Arc::new(store)), given_up)
        .why_uncomposed(&digest)
        .await
}

async fn awaited(held: Held, bytes: Vec<u8>) -> Result<Uncomposed, ReadModelError> {
    uncomposed(held, bytes, GivenUp(false)).await
}

#[tokio::test]
async fn an_image_nothing_will_compose_is_given_up() {
    let image = uncomposed(Held::As(IMAGE_MANIFEST), image_manifest(&[]), GivenUp(true)).await;
    assert_eq!(image.expect("readable"), Uncomposed::GivenUp);
}

#[tokio::test]
async fn an_image_index_lists_what_is_composed_rather_than_being_given_up() {
    let index = br#"{"schemaVersion":2,"manifests":[]}"#.to_vec();
    let index = uncomposed(Held::As(IMAGE_INDEX), index, GivenUp(true)).await;
    assert_eq!(index.expect("readable"), Uncomposed::Listing);
}

#[tokio::test]
async fn an_image_is_awaited() {
    let image = awaited(Held::As(IMAGE_MANIFEST), image_manifest(&[])).await;
    assert_eq!(image.expect("readable"), Uncomposed::Awaited);
}

#[tokio::test]
async fn an_npm_tarball_is_awaited_without_reading_it() {
    let tarball = awaited(Held::As(NPM_TARBALL), b"no manifest at all".to_vec()).await;
    assert_eq!(tarball.expect("readable"), Uncomposed::Awaited);
}

#[tokio::test]
async fn a_deployed_jar_is_awaited_without_reading_it() {
    let jar = awaited(Held::As(MAVEN_JAR), b"not read yet".to_vec()).await;
    assert_eq!(jar.expect("readable"), Uncomposed::Awaited);
}

#[tokio::test]
async fn a_crate_is_awaited_without_reading_it() {
    let held = awaited(Held::As(CARGO_CRATE), b"not read yet".to_vec()).await;
    assert_eq!(held.expect("readable"), Uncomposed::Awaited);
}

#[tokio::test]
async fn an_image_index_is_not_awaited_but_lists_what_is() {
    let index = br#"{"schemaVersion":2,"manifests":[]}"#.to_vec();
    let index = awaited(Held::As(IMAGE_INDEX), index).await;
    assert_eq!(index.expect("readable"), Uncomposed::Listing);
}

#[tokio::test]
async fn an_artefact_that_is_not_an_image_is_not_awaited() {
    let chart = awaited_with_config(
        "application/vnd.cncf.helm.config.v1+json",
        NO_ROOT_FILESYSTEM,
    );
    assert_eq!(chart.await, Uncomposed::Never);
}

#[tokio::test]
async fn an_sbom_attached_to_an_image_is_not_awaited() {
    let sbom = format!(
        r#"{{"schemaVersion":2,"artifactType":"application/vnd.cyclonedx+json",
             "config":{{"mediaType":"application/vnd.oci.empty.v1+json","digest":"{0}","size":2}},
             "layers":[{{"mediaType":"application/vnd.cyclonedx+json","digest":"{1}","size":1}}],
             "subject":{{"digest":"{0}"}}}}"#,
        crate::support::position_digest(0),
        crate::support::position_digest(1)
    );
    let document = br#"{"bomFormat":"CycloneDX","specVersion":"1.6"}"#.to_vec();
    let store = MemoryStore::of(&[b"{}".to_vec(), document]).0;
    let digest = store.hold_manifest(sbom.into_bytes());
    let manifests = StoredImageManifests::new(Arc::new(store));
    let sbom = StoredAwaitedCompositions::new(Held::As(IMAGE_MANIFEST), manifests, GivenUp(false))
        .why_uncomposed(&digest)
        .await;
    assert_eq!(sbom.expect("readable"), Uncomposed::Never);
}

#[tokio::test]
async fn an_artefact_no_repository_holds_is_not_awaited() {
    let gone = awaited(Held::Nowhere, image_manifest(&[])).await;
    assert_eq!(gone.expect("readable"), Uncomposed::Never);
}

#[tokio::test]
async fn what_an_artefact_is_held_as_must_be_read_to_say() {
    let unread = awaited(Held::Unreadable, image_manifest(&[])).await;
    assert!(unread.is_err());
}

#[tokio::test]
async fn an_image_whose_manifest_is_not_stored_cannot_be_said() {
    let manifests = StoredImageManifests::new(Arc::new(MemoryStore::default()));
    let missing =
        StoredAwaitedCompositions::new(Held::As(IMAGE_MANIFEST), manifests, GivenUp(false))
            .why_uncomposed(&crate::support::position_digest(0))
            .await;
    assert!(missing.is_err());
}

const ROOT_FILESYSTEM: &[u8] =
    br#"{"architecture":"amd64","os":"linux","rootfs":{"type":"layers","diff_ids":[]}}"#;

async fn awaited_with_config(config_media_type: &str, config: &[u8]) -> Uncomposed {
    let store = MemoryStore::default();
    let config = store.hold_manifest(config.to_vec());
    let manifest = manifest_with_config(config_media_type, &config, &[]);
    let digest = store.hold_manifest(manifest);
    StoredAwaitedCompositions::new(
        Held::As(IMAGE_MANIFEST),
        StoredImageManifests::new(Arc::new(store)),
        GivenUp(false),
    )
    .why_uncomposed(&digest)
    .await
    .expect("readable")
}

#[tokio::test]
async fn an_image_is_awaited_whatever_its_config_declares() {
    let image = awaited_with_config("application/vnd.example.settings+json", ROOT_FILESYSTEM).await;
    assert_eq!(image, Uncomposed::Awaited);
}

#[tokio::test]
async fn an_artefact_whose_config_names_no_root_filesystem_is_not_awaited() {
    let empty = awaited_with_config("application/vnd.oci.empty.v1+json", b"{}").await;
    assert_eq!(empty, Uncomposed::Never);
}

#[tokio::test]
async fn an_artefact_whose_config_is_not_json_is_awaited_as_an_image() {
    let opaque = awaited_with_config("application/octet-stream", b"\x00\x01 not json").await;
    assert_eq!(opaque, Uncomposed::Awaited);
}

#[tokio::test]
async fn an_artefact_whose_config_names_its_root_filesystem_twice_is_awaited_as_an_image() {
    let twice = br#"{"rootfs":{"type":"layers","diff_ids":[]},"rootfs":null}"#;
    let twice = awaited_with_config("application/vnd.example.settings+json", twice).await;
    assert_eq!(twice, Uncomposed::Awaited);
}

#[tokio::test]
async fn an_artefact_whose_config_names_an_unusual_root_filesystem_is_awaited_as_an_image() {
    let unusual = br#"{"rootfs":{"type":"other"}}"#;
    let unusual = awaited_with_config("application/vnd.example.settings+json", unusual).await;
    assert_eq!(unusual, Uncomposed::Awaited);
}

#[tokio::test]
async fn an_image_whose_config_cannot_be_read_is_awaited_as_declared() {
    let broken = awaited_with_config("application/vnd.oci.image.config.v1+json", b"{ broken").await;
    assert_eq!(broken, Uncomposed::Awaited);
}

#[tokio::test]
async fn an_artefact_whose_config_is_too_large_to_read_is_awaited_as_an_image() {
    let large = vec![b' '; 4 * 1024 * 1024 + 1];
    let large = awaited_with_config("application/vnd.example.settings+json", &large).await;
    assert_eq!(large, Uncomposed::Awaited);
}

#[tokio::test]
async fn an_artefact_whose_config_names_its_root_filesystem_in_other_letters_is_awaited_as_an_image()
 {
    for config in [
        r#"{"RootFS":{"type":"layers","diff_ids":[]}}"#,
        r#"{"ROOTFS":{}}"#,
        "{\"rootf\u{17f}\":{}}",
    ] {
        let config =
            awaited_with_config("application/vnd.example.settings+json", config.as_bytes());
        assert_eq!(config.await, Uncomposed::Awaited);
    }
}

#[tokio::test]
async fn an_artefact_whose_config_repeats_its_root_filesystem_in_other_letters_is_awaited_as_an_image()
 {
    let twice = br#"{"rootfs":null,"RootFS":{"type":"layers","diff_ids":[]}}"#;
    let twice = awaited_with_config("application/vnd.example.settings+json", twice).await;
    assert_eq!(twice, Uncomposed::Awaited);
}

#[tokio::test]
async fn an_artefact_whose_config_is_not_utf_8_is_awaited_as_an_image() {
    let invalid = b"{\"name\":\"\xff\xfe\"}";
    let invalid = awaited_with_config("application/vnd.example.settings+json", invalid).await;
    assert_eq!(invalid, Uncomposed::Awaited);
}

#[tokio::test]
async fn an_artefact_whose_config_is_not_an_object_is_awaited_as_an_image() {
    let listed = awaited_with_config("application/vnd.example.settings+json", b"[]").await;
    assert_eq!(listed, Uncomposed::Awaited);
}

#[tokio::test]
async fn an_image_manifest_that_names_no_config_is_awaited_as_an_image() {
    let configless = br#"{"schemaVersion":2,"layers":[]}"#.to_vec();
    let image = awaited(Held::As(IMAGE_MANIFEST), configless).await;
    assert_eq!(image.expect("readable"), Uncomposed::Awaited);
}

#[tokio::test]
async fn an_image_manifest_that_cannot_be_read_is_awaited_as_an_image() {
    let unreadable = br#"{"schemaVersion":2,"config":{}}"#.to_vec();
    let image = awaited(Held::As(IMAGE_MANIFEST), unreadable).await;
    assert_eq!(image.expect("readable"), Uncomposed::Awaited);
}
