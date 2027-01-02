//! The findings of an image holding a Rust binary: its crates read from what `cargo auditable`
//! embedded, matched against the crates.io advisories `maintain` imports once the image is held.

use std::io::Write;

use flate2::Compression;
use flate2::write::ZlibEncoder;
use serde_json::json;

use crate::components_not_compared::{APP, judged};
use crate::served_registry::ServedRegistry;

const IMAGE: &str = "application/vnd.oci.image.manifest.v1+json";
const CRATES: &str = r#"{"packages":[
  {"name":"server","version":"0.3.0","source":"local","root":true,"dependencies":[1,2]},
  {"name":"tokio","version":"1.9.0","source":"crates.io","dependencies":[]},
  {"name":"serde","version":"1.0.200","source":"crates.io","dependencies":[]}
]}"#;

/// An ELF executable whose `.dep-v0` section holds `crates`, as `cargo auditable` embeds them.
fn auditable_binary(crates: &str) -> Vec<u8> {
    const NAMES: &[u8] = b"\0.dep-v0\0.shstrtab\0";
    let mut encoder = ZlibEncoder::new(Vec::new(), Compression::best());
    encoder
        .write_all(crates.as_bytes())
        .expect("writing to memory");
    let embedded = encoder.finish().expect("finishing the zlib stream");
    let names_at = 64 + embedded.len() as u64;
    let sections_at = names_at + NAMES.len() as u64;
    let mut binary = b"\x7fELF\x02\x01\x01\0\0\0\0\0\0\0\0\0\x02\0\x3e\0\x01\0\0\0".to_vec();
    binary.extend([0; 16]);
    binary.extend(sections_at.to_le_bytes());
    binary.extend([0; 4]);
    for half in [64u16, 0, 0, 64, 3, 2] {
        binary.extend(half.to_le_bytes());
    }
    binary.extend(&embedded);
    binary.extend(NAMES);
    binary.extend([0; 64]);
    for (name, kind, offset, size) in [
        (1u32, 1u32, 64, embedded.len() as u64),
        (9, 3, names_at, NAMES.len() as u64),
    ] {
        binary.extend(name.to_le_bytes());
        binary.extend(kind.to_le_bytes());
        binary.extend([0; 16]);
        binary.extend(offset.to_le_bytes());
        binary.extend(size.to_le_bytes());
        binary.extend([0; 24]);
    }
    binary
}

/// The registry holding an image of one Rust binary, composed before any advisory is known, and
/// the image's digest.
async fn holding_a_rust_image() -> (ServedRegistry, String) {
    let registry = ServedRegistry::holding(&[APP]).await;
    let binary = auditable_binary(CRATES);
    let mut archive = tar::Builder::new(Vec::new());
    let mut header = tar::Header::new_gnu();
    header.set_size(binary.len() as u64);
    header.set_mode(0o755);
    archive
        .append_data(&mut header, "usr/bin/server", binary.as_slice())
        .expect("a file is archived");
    let layer = archive.into_inner().expect("a layer");
    let config =
        br#"{"architecture":"amd64","os":"linux","rootfs":{"type":"layers","diff_ids":[]}}"#;
    let manifest = json!({
        "schemaVersion": 2, "mediaType": IMAGE,
        "config": {
            "mediaType": "application/vnd.oci.image.config.v1+json",
            "digest": registry.uploads(APP, config), "size": config.len(),
        },
        "layers": [{
            "mediaType": "application/vnd.oci.image.layer.v1.tar",
            "digest": registry.uploads(APP, &layer), "size": layer.len(),
        }],
    });
    let image = registry.pushes(APP, IMAGE, &manifest.to_string());
    judged(&registry, &image).await;
    registry
        .database
        .as_superuser("UPDATE vauban.findings_rebuild SET rebuilt_at = now()")
        .await;
    (registry, image)
}

/// `maintain` importing a crates.io feed whose advisories are fixed in tokio 1.10.0 and in serde
/// 1.0.200, then matching them: what it printed.
fn maintained(registry: &ServedRegistry) -> String {
    let bundle = tempfile::tempdir().expect("a temporary directory");
    std::fs::create_dir(bundle.path().join("crates.io")).expect("a feed directory");
    let file = std::fs::File::create(bundle.path().join("crates.io/all.zip"));
    let mut archive = zip::ZipWriter::new(file.expect("an archive"));
    for (id, name, fixed) in [
        ("RUSTSEC-2026-0001", "tokio", "1.10.0"),
        ("RUSTSEC-2026-0002", "serde", "1.0.200"),
    ] {
        archive
            .start_file(
                format!("{id}.json"),
                zip::write::SimpleFileOptions::default(),
            )
            .expect("an entry");
        let record = json!({
            "id": id, "modified": "2026-11-30T10:00:00Z",
            "affected": [{
                "package": { "ecosystem": "crates.io", "name": name },
                "ranges": [{ "type": "SEMVER", "events": [{ "introduced": "0.0.0-0" }, { "fixed": fixed }] }],
            }],
        });
        archive
            .write_all(record.to_string().as_bytes())
            .expect("a record");
    }
    archive.finish().expect("a finished archive");
    let maintained = registry
        .database
        .vauban("maintain")
        .env("VAUBAN_ADVISORY_FEEDS", "crates.io")
        .env("VAUBAN_ADVISORY_MIRROR", bundle.path())
        .output()
        .expect("vauban maintain runs");
    assert!(maintained.status.success(), "{maintained:?}");
    String::from_utf8_lossy(&maintained.stdout).into_owned()
}

/// The (advisory, component) pairs found in `image`, sorted.
async fn findings_of(registry: &ServedRegistry, image: &str) -> Vec<(String, String)> {
    sqlx::query_as(
        "SELECT advisory_id, component_purl FROM finding WHERE artefact_digest = $1
         ORDER BY advisory_id, component_purl",
    )
    .bind(image)
    .fetch_all(&registry.database.pool().await)
    .await
    .expect("findings are readable")
}

fn the_tokio_finding() -> Vec<(String, String)> {
    vec![(
        "RUSTSEC-2026-0001".to_owned(),
        "pkg:cargo/tokio@1.9.0".to_owned(),
    )]
}

#[tokio::test]
async fn an_image_already_held_gains_the_findings_of_its_rust_binary_s_crates() {
    let (registry, image) = holding_a_rust_image().await;

    maintained(&registry);

    assert_eq!(findings_of(&registry, &image).await, the_tokio_finding());
}

#[tokio::test]
async fn a_rebuild_finds_in_a_rust_binary_what_the_incremental_match_found() {
    let (registry, image) = holding_a_rust_image().await;
    maintained(&registry);
    registry
        .database
        .as_superuser("INSERT INTO vauban.findings_rebuild DEFAULT VALUES")
        .await;

    let rebuilding = maintained(&registry);

    assert!(
        rebuilding.contains("vauban maintain: findings rebuilt"),
        "{rebuilding}"
    );
    assert_eq!(findings_of(&registry, &image).await, the_tokio_finding());
}
