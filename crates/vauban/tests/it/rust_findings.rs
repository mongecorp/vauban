//! The findings of an image holding a Rust binary: its crates read from what `cargo auditable`
//! embedded, matched against the crates.io advisories `maintain` imports once the image is held.

use std::io::Write;

use flate2::Compression;
use flate2::write::ZlibEncoder;
use serde_json::{Value, json};
use time::OffsetDateTime;
use vauban_policy::application::port::Policies;
use vauban_policy::domain::{AuthoredRule, Policy, Rule, Severity};
use vauban_policy::infrastructure::postgres::PostgresPolicies;

use crate::components_not_compared::{APP, judged};
use crate::served_registry::ServedRegistry;

const IMAGE: &str = "application/vnd.oci.image.manifest.v1+json";
const CRATES: &str = r#"{"packages":[
  {"name":"server","version":"0.3.0","source":"local","root":true,"dependencies":[1,2,3,4]},
  {"name":"tokio","version":"1.9.0","source":"crates.io","dependencies":[]},
  {"name":"serde","version":"1.0.200","source":"crates.io","dependencies":[]},
  {"name":"chrono","version":"0.4.45","source":"crates.io","dependencies":[]},
  {"name":"rsa","version":"0.9.10","source":"crates.io","dependencies":[]}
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

/// Pushes an image of one Rust binary into [`APP`], and answers its digest.
fn rust_image(registry: &ServedRegistry) -> String {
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
    registry.pushes(APP, IMAGE, &manifest.to_string())
}

/// The registry holding a Rust image composed before any advisory is known, and its digest.
async fn holding_a_rust_image() -> (ServedRegistry, String) {
    let registry = ServedRegistry::holding(&[APP]).await;
    let image = rust_image(&registry);
    judged(&registry, &image).await;
    registry
        .database
        .as_superuser("UPDATE vauban.findings_rebuild SET rebuilt_at = now()")
        .await;
    (registry, image)
}

/// The crates.io record `id` on `package`, affecting every version below `fixed`, with `rest` of its
/// fields.
pub fn advisory(id: &str, package: &str, fixed: &str, rest: Value) -> Value {
    let mut record = json!({
        "id": id, "modified": "2026-11-30T10:00:00Z",
        "affected": [{
            "package": { "ecosystem": "crates.io", "name": package },
            "ranges": [{ "type": "SEMVER", "events": [{ "introduced": "0.0.0-0" }, { "fixed": fixed }] }],
        }],
    });
    for (field, value) in rest.as_object().expect("fields") {
        record[field] = value.clone();
    }
    record
}

/// Advisories fixed in tokio 1.10.0 and in serde 1.0.200.
fn on_tokio_and_serde() -> [Value; 2] {
    [
        advisory("RUSTSEC-2026-0001", "tokio", "1.10.0", json!({})),
        advisory("RUSTSEC-2026-0002", "serde", "1.0.200", json!({})),
    ]
}

/// `maintain` importing `records` as the crates.io feed, then matching them: what it printed.
pub fn maintained(registry: &ServedRegistry, records: &[Value]) -> String {
    let bundle = tempfile::tempdir().expect("a temporary directory");
    std::fs::create_dir(bundle.path().join("crates.io")).expect("a feed directory");
    let file = std::fs::File::create(bundle.path().join("crates.io/all.zip"));
    let mut archive = zip::ZipWriter::new(file.expect("an archive"));
    for (index, record) in records.iter().enumerate() {
        archive
            .start_file(
                format!("record-{index}.json"),
                zip::write::SimpleFileOptions::default(),
            )
            .expect("an entry");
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
pub async fn findings_of(registry: &ServedRegistry, image: &str) -> Vec<(String, String)> {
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

    maintained(&registry, &on_tokio_and_serde());

    assert_eq!(findings_of(&registry, &image).await, the_tokio_finding());
}

#[tokio::test]
async fn a_rebuild_finds_in_a_rust_binary_what_the_incremental_match_found() {
    let (registry, image) = holding_a_rust_image().await;
    maintained(&registry, &on_tokio_and_serde());
    registry
        .database
        .as_superuser("INSERT INTO vauban.findings_rebuild DEFAULT VALUES")
        .await;

    let rebuilding = maintained(&registry, &on_tokio_and_serde());

    assert!(
        rebuilding.contains("vauban maintain: findings rebuilt"),
        "{rebuilding}"
    );
    assert_eq!(findings_of(&registry, &image).await, the_tokio_finding());
}

/// Refuses a finding of high severity or above.
pub async fn refusing_from_high(registry: &ServedRegistry) {
    let policies = PostgresPolicies::new(registry.database.pool().await);
    let (version, _) = policies.current().await.expect("a policy is in force");
    let policy = Policy::new(vec![AuthoredRule {
        id: "nothing-high".to_owned(),
        author: "alice".to_owned(),
        modified_at: OffsetDateTime::now_utc(),
        disabled_for: vec![],
        rule: Rule::SeverityThreshold {
            minimum: Severity::High,
        },
    }])
    .expect("one rule");
    policies
        .supersede(version, &policy)
        .await
        .expect("the policy is in force");
}

#[tokio::test]
async fn an_unmaintained_crate_and_a_moderate_one_filed_twice_are_shown_and_refuse_nothing() {
    let registry = ServedRegistry::holding(&[APP]).await;
    refusing_from_high(&registry).await;
    let mut unmaintained = advisory("RUSTSEC-2026-0543", "chrono", "1.0.0", json!({}));
    unmaintained["affected"][0]["database_specific"] = json!({ "informational": "unmaintained" });
    let by_rustsec = json!({ "aliases": ["GHSA-c38w-74pg-36hr"] });
    let by_github = json!({
        "aliases": ["RUSTSEC-2023-0071"], "database_specific": { "severity": "MODERATE" },
    });
    maintained(
        &registry,
        &[
            unmaintained,
            advisory("RUSTSEC-2023-0071", "rsa", "1.0.0", by_rustsec),
            advisory("GHSA-c38w-74pg-36hr", "rsa", "1.0.0", by_github),
        ],
    );

    let image = rust_image(&registry);

    let verdict = judged(&registry, &image).await;
    let shown = registry
        .reads_signed_in(&format!("/api/artefacts/{image}/findings"))
        .json();
    assert_eq!(
        (
            &verdict["verdict"],
            &shown["findings"][0]["advisory"],
            &shown["findings"][1]["advisory"],
            &shown["findings"][2]
        ),
        (
            &json!("compliant"),
            &json!("RUSTSEC-2026-0543"),
            &json!("GHSA-c38w-74pg-36hr"),
            &Value::Null
        )
    );
}
