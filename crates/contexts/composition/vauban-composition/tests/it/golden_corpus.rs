//! Each golden image's composition equals the set its distribution's own tooling reports
//! (`golden/expected.sh`), exactly — nothing missing, nothing invented (SAD §10.4).
//! Run by `just golden-corpus`, which fetches the images `golden/corpus.lock` pins.

use crate::support;

use std::sync::Arc;

use std::collections::BTreeSet;
use std::path::PathBuf;

use support::MemoryStore;
use vauban_composition::application::port::ExtractComposition;
use vauban_composition::contract::{CompositionQuality, UnknownReason};
use vauban_composition::domain::{Composition, Extractor, TraversalLimits};
use vauban_composition::infrastructure::{StoredLayerTraversal, TemporaryRpmSqlite};

fn corpus_directory() -> PathBuf {
    std::env::var_os("EXTRACTION_CORPUS")
        .map(PathBuf::from)
        .expect("EXTRACTION_CORPUS names the fetched corpus: run `just golden-corpus`")
}

async fn extract_image(name: &str) -> Composition {
    let image = corpus_directory().join(name);
    let manifest: serde_json::Value = serde_json::from_slice(
        &std::fs::read(image.join("manifest.json")).expect("the image was fetched"),
    )
    .expect("a JSON manifest");
    let layers: Vec<Vec<u8>> = manifest["layers"]
        .as_array()
        .expect("a manifest lists its layers")
        .iter()
        .map(|layer| {
            let digest = layer["digest"].as_str().expect("a layer has a digest");
            std::fs::read(
                image
                    .join("blobs")
                    .join(digest.trim_start_matches("sha256:")),
            )
            .expect("the layer was fetched")
        })
        .collect();
    let (store, digests) = MemoryStore::of(&layers);
    let traversal = StoredLayerTraversal::new(Arc::new(store), TraversalLimits::default());
    Extractor::new(traversal, TemporaryRpmSqlite)
        .extract(&digests)
        .await
        .expect("the layers are in the store")
}

/// `type, name, version, architecture`; `-` where the oracle does not state an architecture.
fn expected(name: &str) -> BTreeSet<[String; 4]> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/golden/expected")
        .join(format!("{name}.tsv"));
    std::fs::read_to_string(path)
        .expect("expected.sh wrote the oracle")
        .lines()
        .map(|line| {
            let fields: Vec<&str> = line.split('\t').collect();
            [fields[0], fields[1], fields[2], fields[3]].map(str::to_owned)
        })
        .collect()
}

fn found(composition: &Composition, is_architecture_known: bool) -> BTreeSet<[String; 4]> {
    composition
        .occurrences
        .iter()
        .map(|occurrence| {
            let component = &occurrence.component;
            let architecture = match is_architecture_known {
                true => component
                    .architecture
                    .clone()
                    .unwrap_or_else(|| "(none)".to_owned()),
                false => "-".to_owned(),
            };
            [
                component.package_type.as_str().to_owned(),
                component.name.clone(),
                component.version.clone(),
                architecture,
            ]
        })
        .collect()
}

async fn assert_matches_the_oracle(name: &str) {
    let composition = extract_image(name).await;
    let expected = expected(name);
    let is_architecture_known = expected
        .iter()
        .all(|[_, _, _, architecture]| architecture != "-");
    let found = found(&composition, is_architecture_known);
    let missing: Vec<_> = expected.difference(&found).collect();
    let invented: Vec<_> = found.difference(&expected).collect();
    assert_eq!(composition.quality, CompositionQuality::Complete, "{name}");
    assert!(
        missing.is_empty() && invented.is_empty(),
        "{name}: missing {missing:?}, invented {invented:?}"
    );
}

#[tokio::test]
#[ignore = "needs the fetched corpus: just golden-corpus"]
async fn debian_matches_dpkg() {
    assert_matches_the_oracle("debian-trixie").await;
}

#[tokio::test]
#[ignore = "needs the fetched corpus: just golden-corpus"]
async fn ubuntu_matches_dpkg() {
    assert_matches_the_oracle("ubuntu-noble").await;
}

#[tokio::test]
#[ignore = "needs the fetched corpus: just golden-corpus"]
async fn distroless_status_directory_matches_dpkg() {
    assert_matches_the_oracle("distroless").await;
}

#[tokio::test]
#[ignore = "needs the fetched corpus: just golden-corpus"]
async fn alpine_matches_its_attested_sbom() {
    assert_matches_the_oracle("alpine").await;
}

#[tokio::test]
#[ignore = "needs the fetched corpus: just golden-corpus"]
async fn wolfi_matches_its_attested_sbom() {
    assert_matches_the_oracle("wolfi").await;
}

#[tokio::test]
#[ignore = "needs the fetched corpus: just golden-corpus"]
async fn fedora_rpmdb_sqlite_matches_rpm() {
    assert_matches_the_oracle("fedora-sqlite").await;
}

#[tokio::test]
#[ignore = "needs the fetched corpus: just golden-corpus"]
async fn opensuse_ndb_matches_rpm() {
    assert_matches_the_oracle("opensuse-ndb").await;
}

#[tokio::test]
#[ignore = "needs the fetched corpus: just golden-corpus"]
async fn a_scratch_image_is_unknown_for_want_of_a_package_database() {
    assert_eq!(
        extract_image("scratch").await.quality,
        CompositionQuality::Unknown {
            reason: UnknownReason::NoPackageDatabase
        }
    );
}
