//! SAD §10.4 proofs 2 and 3: each golden image's composition equals the set its distribution's
//! own tooling reports (`expected.sh`), exactly — nothing missing, nothing invented.

use std::collections::BTreeSet;
use std::path::PathBuf;

use extraction_spike::composition::{Composition, Quality};
use extraction_spike::extract::{Limits, extract};

fn corpus_directory() -> PathBuf {
    std::env::var_os("EXTRACTION_CORPUS")
        .map(PathBuf::from)
        .expect("EXTRACTION_CORPUS names the fetched corpus — run `just spike-extraction`")
}

fn extract_image(name: &str) -> Composition {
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
    extract(layers.iter().map(Vec::as_slice), &Limits::default())
}

/// `ecosystem, name, version, architecture`; `-` where the oracle does not state an architecture.
fn expected(name: &str) -> BTreeSet<[String; 4]> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("expected")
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
        .components
        .iter()
        .map(|component| {
            let architecture = match is_architecture_known {
                true => component
                    .architecture
                    .clone()
                    .unwrap_or_else(|| "(none)".to_owned()),
                false => "-".to_owned(),
            };
            [
                component.ecosystem.to_owned(),
                component.name.clone(),
                component.version.clone(),
                architecture,
            ]
        })
        .collect()
}

fn assert_matches_the_oracle(name: &str) {
    let composition = extract_image(name);
    let expected = expected(name);
    let is_architecture_known = expected
        .iter()
        .all(|[_, _, _, architecture]| architecture != "-");
    let found = found(&composition, is_architecture_known);
    let missing: Vec<_> = expected.difference(&found).collect();
    let invented: Vec<_> = found.difference(&expected).collect();
    assert_eq!(composition.quality, Quality::Complete, "{name}");
    assert!(
        missing.is_empty() && invented.is_empty(),
        "{name}: missing {missing:?}, invented {invented:?}"
    );
}

#[test]
fn debian_matches_dpkg() {
    assert_matches_the_oracle("debian-trixie");
}

#[test]
fn ubuntu_matches_dpkg() {
    assert_matches_the_oracle("ubuntu-noble");
}

#[test]
fn distroless_status_directory_matches_dpkg() {
    assert_matches_the_oracle("distroless");
}

#[test]
fn alpine_matches_its_attested_sbom() {
    assert_matches_the_oracle("alpine");
}

#[test]
fn wolfi_matches_its_attested_sbom() {
    assert_matches_the_oracle("wolfi");
}

#[test]
fn fedora_rpmdb_sqlite_matches_rpm() {
    assert_matches_the_oracle("fedora-sqlite");
}

#[test]
fn opensuse_ndb_matches_rpm() {
    assert_matches_the_oracle("opensuse-ndb");
}

#[test]
fn a_scratch_image_is_unknown_never_empty() {
    assert!(matches!(
        extract_image("scratch").quality,
        Quality::Unknown { .. }
    ));
}
