//! How an SBOM pushed as a referrer is recognised by what it holds, within a bound, and recognised
//! once.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use vauban_composition::application::port::{
    ImageManifests, Recognised, RecognisedSboms, RecordsError,
};
use vauban_composition::contract::{ReadModelError, SuppliedSbomSubjects};
use vauban_composition::infrastructure::{
    LARGEST_SUPPLIED_SBOM_READ, RememberedSbomSubjects, StoredImageManifests,
};
use vauban_storage::contract::Digest;

use crate::support::{IMAGE_MANIFEST, MemoryStore, position_digest};

const CYCLONEDX: &str = "application/vnd.cyclonedx+json";

/// A CycloneDX document of `size` bytes or a little more.
fn cyclonedx_of(size: usize) -> Vec<u8> {
    format!(
        r#"{{"bomFormat":"CycloneDX","specVersion":"1.6","padding":"{}"}}"#,
        "a".repeat(size)
    )
    .into_bytes()
}

/// An SBOM referrer of the image at position 0 whose layers hold `documents`, its config empty.
fn sbom_referrer(store: &MemoryStore, documents: Vec<Vec<u8>>) -> Digest {
    let config = store.hold_manifest(b"{}".to_vec());
    let layers: Vec<serde_json::Value> = documents
        .into_iter()
        .map(|document| {
            let size = document.len();
            let digest = store.hold_manifest(document);
            serde_json::json!({ "mediaType": CYCLONEDX, "digest": digest.to_string(), "size": size })
        })
        .collect();
    store.hold_manifest(
        serde_json::to_vec(&serde_json::json!({
            "schemaVersion": 2, "mediaType": IMAGE_MANIFEST, "artifactType": CYCLONEDX,
            "config": { "mediaType": "application/vnd.oci.empty.v1+json", "digest": config.to_string(), "size": 2 },
            "layers": layers,
            "subject": { "mediaType": IMAGE_MANIFEST, "digest": position_digest(0).to_string(), "size": 1 },
        }))
        .expect("a JSON manifest"),
    )
}

async fn is_an_sbom(store: MemoryStore, referrer: &Digest) -> bool {
    StoredImageManifests::new(Arc::new(store))
        .is_supplied_sbom(referrer, IMAGE_MANIFEST)
        .await
        .expect("the store is readable")
}

#[tokio::test]
async fn an_sbom_referrer_of_one_document_is_recognised() {
    let store = MemoryStore::default();
    let referrer = sbom_referrer(&store, vec![cyclonedx_of(0)]);
    assert!(is_an_sbom(store, &referrer).await);
}

#[tokio::test]
async fn a_referrer_of_more_layers_than_an_sbom_holds_is_no_sbom() {
    let store = MemoryStore::default();
    let referrer = sbom_referrer(&store, vec![cyclonedx_of(0); 65]);
    assert!(!is_an_sbom(store, &referrer).await);
}

#[tokio::test]
async fn a_referrer_whose_documents_together_pass_the_largest_read_is_no_sbom() {
    let store = MemoryStore::default();
    let half = usize::try_from(LARGEST_SUPPLIED_SBOM_READ / 2).expect("a size");
    let referrer = sbom_referrer(&store, vec![cyclonedx_of(half), cyclonedx_of(half)]);
    assert!(!is_an_sbom(store, &referrer).await);
}

/// What was recognised of each manifest, kept as it is told.
#[derive(Default)]
struct Kept(Mutex<HashMap<Digest, Recognised>>);

impl RecognisedSboms for Kept {
    async fn recognised(&self, manifest: &Digest) -> Result<Option<Recognised>, ReadModelError> {
        Ok(self.0.lock().expect("unpoisoned").get(manifest).cloned())
    }

    async fn recognise(
        &self,
        manifest: &Digest,
        recognised: &Recognised,
    ) -> Result<(), RecordsError> {
        let mut kept = self.0.lock().expect("unpoisoned");
        kept.insert(manifest.clone(), recognised.clone());
        Ok(())
    }
}

#[tokio::test]
async fn an_sbom_referrer_asked_twice_has_its_documents_read_the_first_time_only() {
    let store = Arc::new(MemoryStore::default());
    let referrer = sbom_referrer(&store, vec![cyclonedx_of(0)]);
    let subjects =
        RememberedSbomSubjects::new(StoredImageManifests::new(store.clone()), Kept::default());
    let first = subjects.subject_of(&referrer).await.expect("readable");
    let read_first = store.reads();

    let again = subjects.subject_of(&referrer).await.expect("readable");

    assert_eq!(
        (first, again, store.reads() - read_first),
        (Some(position_digest(0)), Some(position_digest(0)), 0)
    );
}

/// What was recognised, shared with the test that reads it.
struct Shared(Arc<Kept>);

impl RecognisedSboms for Shared {
    async fn recognised(&self, manifest: &Digest) -> Result<Option<Recognised>, ReadModelError> {
        self.0.recognised(manifest).await
    }

    async fn recognise(
        &self,
        manifest: &Digest,
        recognised: &Recognised,
    ) -> Result<(), RecordsError> {
        self.0.recognise(manifest, recognised).await
    }
}

#[tokio::test]
async fn a_manifest_not_stored_is_no_sbom_and_is_not_recognised_as_anything() {
    let kept = Arc::new(Kept::default());
    let manifests = StoredImageManifests::new(Arc::new(MemoryStore::default()));
    let subjects = RememberedSbomSubjects::new(manifests, Shared(kept.clone()));

    let subject = subjects
        .subject_of(&position_digest(7))
        .await
        .expect("readable");

    assert_eq!(
        (subject, kept.0.lock().expect("unpoisoned").len()),
        (None, 0)
    );
}
