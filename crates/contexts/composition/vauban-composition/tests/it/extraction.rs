//! An image's composition read from its package databases: each component as a purl, with its
//! path and layer, and `unknown` or `partial` honest when the databases cannot account for it.

use crate::support;

use std::sync::Arc;

use support::{DPKG_STATUS, Entry, MemoryStore, layer, position_digest};
use vauban_composition::application::port::{ExtractComposition, ExtractionError};
use vauban_composition::contract::{CompositionQuality, Limit, PartialReason, UnknownReason};
use vauban_composition::domain::{Composition, Extractor, TraversalLimits};
use vauban_composition::infrastructure::{StoredLayerTraversal, TemporaryRpmSqlite};

const TWO_PACKAGES: &str = "\
Package: base-files
Status: install ok installed
Architecture: amd64
Version: 13.8+deb13u1

Package: zlib1g
Status: install ok installed
Architecture: amd64
Version: 1:1.3.1-1
";

const TRIXIE: &[u8] =
    b"PRETTY_NAME=\"Debian GNU/Linux 13 (trixie)\"\nID=debian\nVERSION_ID=\"13\"\n";

async fn extract(layers: &[Vec<u8>]) -> Result<Composition, ExtractionError> {
    extract_under(layers, TraversalLimits::default()).await
}

async fn extract_under(
    layers: &[Vec<u8>],
    limits: TraversalLimits,
) -> Result<Composition, ExtractionError> {
    let (store, digests) = MemoryStore::of(layers);
    let traversal = StoredLayerTraversal::new(Arc::new(store), limits);
    Extractor::new(traversal, TemporaryRpmSqlite::default())
        .extract(&digests)
        .await
}

async fn composition_of(layers: &[Vec<u8>]) -> Composition {
    extract(layers).await.expect("the layers are in the store")
}

fn purls(composition: &Composition) -> Vec<String> {
    composition
        .occurrences
        .iter()
        .map(|occurrence| occurrence.component.purl())
        .collect()
}

fn unknown_reason(composition: &Composition) -> &UnknownReason {
    match &composition.quality {
        CompositionQuality::Unknown { reason } => reason,
        other => panic!("expected an unknown composition, got {other:?}"),
    }
}

#[tokio::test]
async fn a_readable_database_is_complete() {
    let composition =
        composition_of(&[layer(&[Entry::File(DPKG_STATUS, TWO_PACKAGES.as_bytes())])]).await;
    assert_eq!(composition.quality, CompositionQuality::Complete);
    assert_eq!(composition.occurrences.len(), 2);
}

#[tokio::test]
async fn a_debian_package_is_a_deb_purl_named_by_its_distribution() {
    let composition = composition_of(&[layer(&[
        Entry::File("usr/lib/os-release", TRIXIE),
        Entry::File(DPKG_STATUS, TWO_PACKAGES.as_bytes()),
    ])])
    .await;
    assert_eq!(
        purls(&composition),
        [
            "pkg:deb/debian/base-files@13.8%2Bdeb13u1?arch=amd64&distro=debian-13",
            "pkg:deb/debian/zlib1g@1:1.3.1-1?arch=amd64&distro=debian-13",
        ]
    );
}

#[tokio::test]
async fn an_image_without_an_os_release_has_purls_without_a_namespace() {
    let composition = composition_of(&[layer(&[Entry::File(
        "lib/apk/db/installed",
        b"P:musl\nV:1.2.5-r10\nA:x86_64\n",
    )])])
    .await;
    assert_eq!(purls(&composition), ["pkg:apk/musl@1.2.5-r10?arch=x86_64"]);
}

#[tokio::test]
async fn each_component_carries_its_path_and_the_layer_that_wrote_it() {
    let layers = [
        layer(&[Entry::File(
            "var/lib/dpkg/status.d/zlib1g",
            b"Package: zlib1g\nVersion: 1.3\n",
        )]),
        layer(&[Entry::File(
            "var/lib/dpkg/status.d/libc6",
            b"Package: libc6\nVersion: 2.41\n",
        )]),
    ];
    let composition = composition_of(&layers).await;
    let found: Vec<(&str, String)> = composition
        .occurrences
        .iter()
        .map(|occurrence| (occurrence.path.as_str(), occurrence.layer.to_string()))
        .collect();
    assert_eq!(
        found,
        [
            (
                "var/lib/dpkg/status.d/libc6",
                position_digest(1).to_string()
            ),
            (
                "var/lib/dpkg/status.d/zlib1g",
                position_digest(0).to_string()
            ),
        ]
    );
}

#[tokio::test]
async fn an_image_without_a_package_database_is_unknown_for_that_reason() {
    let composition = composition_of(&[layer(&[Entry::File("hello", b"\x7fELF")])]).await;
    assert_eq!(
        unknown_reason(&composition),
        &UnknownReason::NoPackageDatabase
    );
}

#[tokio::test]
async fn a_stanza_without_a_version_makes_the_composition_partial_and_keeps_the_rest() {
    let corrupt = format!(
        "{TWO_PACKAGES}\nPackage: libc6\nStatus: install ok installed\nArchitecture: amd64\n"
    );
    let composition =
        composition_of(&[layer(&[Entry::File(DPKG_STATUS, corrupt.as_bytes())])]).await;
    assert_eq!(composition.occurrences.len(), 2);
}

#[tokio::test]
async fn a_partial_composition_names_each_unreadable_record_and_its_path() {
    let corrupt = format!(
        "{TWO_PACKAGES}\nPackage: libc6\nStatus: install ok installed\nArchitecture: amd64\n"
    );
    let composition =
        composition_of(&[layer(&[Entry::File(DPKG_STATUS, corrupt.as_bytes())])]).await;
    assert_eq!(
        composition.quality,
        CompositionQuality::Partial {
            reasons: vec![PartialReason {
                path: DPKG_STATUS.to_owned(),
                detail: "stanza 2: no Version field".to_owned()
            }]
        }
    );
}

#[tokio::test]
async fn a_package_that_is_not_installed_is_not_a_component() {
    let status = "Package: removed\nStatus: deinstall ok config-files\nVersion: 1.0\n";
    let composition =
        composition_of(&[layer(&[Entry::File(DPKG_STATUS, status.as_bytes())])]).await;
    assert_eq!(composition.quality, CompositionQuality::Complete);
    assert!(composition.occurrences.is_empty());
}

#[tokio::test]
async fn a_database_of_garbage_is_unknown_as_an_unreadable_database() {
    let garbage: Vec<u8> = (0..4096u32)
        .map(|index| (index.wrapping_mul(2_654_435_761) >> 24) as u8)
        .collect();
    let composition = composition_of(&[layer(&[Entry::File(DPKG_STATUS, &garbage)])]).await;
    assert!(matches!(
        unknown_reason(&composition),
        UnknownReason::UnreadableDatabase { path, .. } if path == DPKG_STATUS
    ));
}

#[tokio::test]
async fn a_truncated_layer_is_unknown_as_an_unreadable_layer_named_by_its_digest() {
    let mut truncated = layer(&[Entry::File(DPKG_STATUS, TWO_PACKAGES.as_bytes())]);
    truncated.truncate(truncated.len() / 2);
    let composition = composition_of(&[truncated]).await;
    assert!(matches!(
        unknown_reason(&composition),
        UnknownReason::UnreadableLayer { layer, .. } if *layer == position_digest(0).to_string()
    ));
}

#[tokio::test]
async fn a_crossed_limit_is_unknown_and_names_the_limit() {
    let limits = TraversalLimits {
        path_depth: 4,
        ..TraversalLimits::default()
    };
    let layers = [layer(&[Entry::File("a/b/c/d/e/file", b"")])];
    let composition = extract_under(&layers, limits)
        .await
        .expect("the layers are in the store");
    assert_eq!(
        unknown_reason(&composition),
        &UnknownReason::LimitCrossed {
            layer: position_digest(0).to_string(),
            limit: Limit::PathDepth
        }
    );
}

#[tokio::test]
async fn a_corrupt_rpm_sqlite_database_is_unknown_as_an_unreadable_database() {
    let composition = composition_of(&[layer(&[Entry::File(
        "usr/lib/sysimage/rpm/rpmdb.sqlite",
        b"SQLite format 3\0this is not a database",
    )])])
    .await;
    assert!(matches!(
        unknown_reason(&composition),
        UnknownReason::UnreadableDatabase { .. }
    ));
}

#[tokio::test]
async fn a_corrupt_ndb_database_is_unknown_as_an_unreadable_database() {
    let composition = composition_of(&[layer(&[Entry::File(
        "usr/lib/sysimage/rpm/Packages.db",
        b"RpmP\0\0\0\0garbage",
    )])])
    .await;
    assert!(matches!(
        unknown_reason(&composition),
        UnknownReason::UnreadableDatabase { .. }
    ));
}

#[tokio::test]
async fn a_berkeley_db_rpm_database_is_unknown_as_declared_debt() {
    let composition =
        composition_of(&[layer(&[Entry::File("var/lib/rpm/Packages", &[0u8; 4096])])]).await;
    assert_eq!(
        unknown_reason(&composition),
        &UnknownReason::UnsupportedDatabase {
            path: "var/lib/rpm/Packages".to_owned()
        }
    );
}

#[tokio::test]
async fn an_apk_record_without_a_version_makes_the_composition_partial() {
    let installed = "P:musl\nV:1.2.5-r10\nA:x86_64\n\nP:busybox\nA:x86_64\n\n";
    let composition = composition_of(&[layer(&[Entry::File(
        "lib/apk/db/installed",
        installed.as_bytes(),
    )])])
    .await;
    assert!(matches!(
        composition.quality,
        CompositionQuality::Partial { .. }
    ));
    assert_eq!(composition.occurrences.len(), 1);
}

#[tokio::test]
async fn a_layer_missing_from_the_store_fails_the_extraction_rather_than_recording_it() {
    let (store, _) = MemoryStore::of(&[]);
    let traversal = StoredLayerTraversal::new(Arc::new(store), TraversalLimits::default());
    let extracted = Extractor::new(traversal, TemporaryRpmSqlite::default())
        .extract(&[position_digest(3)])
        .await;
    assert!(extracted.is_err());
}

/// More records than a composition holds, each as short as an apk database allows.
const PAST_THE_LARGEST_COMPOSITION: usize = 300_000;

fn past_the_largest_composition() -> UnknownReason {
    UnknownReason::LimitCrossed {
        layer: position_digest(0).to_string(),
        limit: Limit::CompositionBytes,
    }
}

#[tokio::test]
async fn a_database_of_more_packages_than_a_composition_holds_is_unknown() {
    let packages = "P:a\nV:1\n\n".repeat(PAST_THE_LARGEST_COMPOSITION);
    let composition = composition_of(&[layer(&[Entry::File(
        "lib/apk/db/installed",
        packages.as_bytes(),
    )])])
    .await;
    assert_eq!(
        unknown_reason(&composition),
        &past_the_largest_composition()
    );
}

#[tokio::test]
async fn a_database_of_more_unreadable_records_than_a_composition_holds_is_unknown() {
    let records = "x\n\n".repeat(PAST_THE_LARGEST_COMPOSITION);
    let composition = composition_of(&[layer(&[Entry::File(
        "lib/apk/db/installed",
        records.as_bytes(),
    )])])
    .await;
    assert_eq!(
        unknown_reason(&composition),
        &past_the_largest_composition()
    );
}

#[tokio::test]
async fn databases_that_together_hold_more_than_a_composition_does_are_unknown() {
    let half = PAST_THE_LARGEST_COMPOSITION / 2;
    let apk = "P:a\nV:1\n\n".repeat(half);
    let dpkg = "Package: a\nStatus: install ok installed\nVersion: 1\n\n".repeat(half);
    let composition = composition_of(&[layer(&[
        Entry::File("lib/apk/db/installed", apk.as_bytes()),
        Entry::File(DPKG_STATUS, dpkg.as_bytes()),
    ])])
    .await;
    assert_eq!(
        unknown_reason(&composition),
        &past_the_largest_composition()
    );
}

#[tokio::test]
async fn an_ndb_database_whose_slots_share_a_blob_past_its_size_is_unknown() {
    let database = ndb_sharing_one_blob(100, 1 << 10);
    let composition = composition_of(&[layer(&[Entry::File(
        "usr/lib/sysimage/rpm/Packages.db",
        &database,
    )])])
    .await;
    assert_eq!(
        unknown_reason(&composition),
        &UnknownReason::UnreadableDatabase {
            path: "usr/lib/sysimage/rpm/Packages.db".to_owned(),
            detail: "its packages hold more than the database does".to_owned(),
        }
    );
}

/// An ndb database of one slot page, whose first `slots` slots name the same blob of `length`.
fn ndb_sharing_one_blob(slots: usize, length: u32) -> Vec<u8> {
    let mut database = vec![0u8; 4096];
    database[..4].copy_from_slice(b"RpmP");
    database[12..16].copy_from_slice(&1u32.to_le_bytes());
    for (index, slot) in database.chunks_mut(16).enumerate().skip(2) {
        slot[..4].copy_from_slice(b"Slot");
        if index - 2 < slots {
            slot[4..8].copy_from_slice(&1u32.to_le_bytes());
            slot[8..12].copy_from_slice(&256u32.to_le_bytes());
        }
    }
    database.extend(b"BlbS");
    database.extend(1u32.to_le_bytes());
    database.extend([0; 4]);
    database.extend(length.to_le_bytes());
    database.resize(database.len() + length as usize, 0);
    database
}
