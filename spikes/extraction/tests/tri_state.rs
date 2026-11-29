//! SAD §10.4 proof 1, built before any parser is finished: `unknown` and `partial` are
//! reachable and correct against deliberately corrupt package databases.

mod support;

use extraction_spike::composition::Quality;
use extraction_spike::extract::{Limits, extract};
use support::{DPKG_STATUS, Entry, layer};

const TWO_PACKAGES: &str = "\
Package: base-files
Status: install ok installed
Architecture: amd64
Version: 13.8

Package: zlib1g
Status: install ok installed
Architecture: amd64
Version: 1:1.3.1-1
";

fn composition_of(layers: Vec<Vec<u8>>) -> extraction_spike::composition::Composition {
    extract(
        layers.iter().map(|layer| layer.as_slice()),
        &Limits::default(),
    )
}

#[test]
fn an_image_without_a_package_database_is_unknown_never_empty() {
    let composition = composition_of(vec![layer(&[Entry::File("hello", b"\x7fELF")])]);
    assert!(matches!(composition.quality, Quality::Unknown { .. }));
}

#[test]
fn a_readable_database_is_complete() {
    let composition = composition_of(vec![layer(&[Entry::File(
        DPKG_STATUS,
        TWO_PACKAGES.as_bytes(),
    )])]);
    assert_eq!(composition.quality, Quality::Complete);
    assert_eq!(composition.components.len(), 2);
}

#[test]
fn a_stanza_without_a_version_makes_the_composition_partial_and_keeps_the_rest() {
    let corrupt = format!(
        "{TWO_PACKAGES}\nPackage: libc6\nStatus: install ok installed\nArchitecture: amd64\n"
    );
    let composition = composition_of(vec![layer(&[Entry::File(DPKG_STATUS, corrupt.as_bytes())])]);
    assert!(matches!(composition.quality, Quality::Partial { .. }));
    assert_eq!(composition.components.len(), 2);
}

#[test]
fn a_database_of_garbage_is_unknown() {
    let garbage: Vec<u8> = (0..4096u32)
        .map(|index| ((index * 2_654_435_761) >> 24) as u8)
        .collect();
    let composition = composition_of(vec![layer(&[Entry::File(DPKG_STATUS, &garbage)])]);
    assert!(matches!(composition.quality, Quality::Unknown { .. }));
}

#[test]
fn a_truncated_layer_is_unknown() {
    let mut truncated = layer(&[Entry::File(DPKG_STATUS, TWO_PACKAGES.as_bytes())]);
    truncated.truncate(truncated.len() / 2);
    assert!(matches!(
        composition_of(vec![truncated]).quality,
        Quality::Unknown { .. }
    ));
}

#[test]
fn a_corrupt_rpm_sqlite_database_is_unknown() {
    let composition = composition_of(vec![layer(&[Entry::File(
        "usr/lib/sysimage/rpm/rpmdb.sqlite",
        b"SQLite format 3\0this is not a database",
    )])]);
    assert!(matches!(composition.quality, Quality::Unknown { .. }));
}

#[test]
fn a_corrupt_ndb_database_is_unknown() {
    let composition = composition_of(vec![layer(&[Entry::File(
        "usr/lib/sysimage/rpm/Packages.db",
        b"RpmP\0\0\0\0garbage",
    )])]);
    assert!(matches!(composition.quality, Quality::Unknown { .. }));
}

#[test]
fn a_berkeley_db_rpm_database_is_unknown_as_declared_debt() {
    let composition = composition_of(vec![layer(&[Entry::File(
        "var/lib/rpm/Packages",
        &[0u8; 4096],
    )])]);
    assert!(
        matches!(composition.quality, Quality::Unknown { reason } if reason.contains("BerkeleyDB"))
    );
}

#[test]
fn an_apk_record_without_a_version_makes_the_composition_partial() {
    let installed = "P:musl\nV:1.2.5-r10\nA:x86_64\n\nP:busybox\nA:x86_64\n\n";
    let composition = composition_of(vec![layer(&[Entry::File(
        "lib/apk/db/installed",
        installed.as_bytes(),
    )])]);
    assert!(matches!(composition.quality, Quality::Partial { .. }));
    assert_eq!(composition.components.len(), 1);
}
