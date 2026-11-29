//! SAD §10.4 proof 4: layers apply in order with their whiteouts, and §8.3 T1's limits hold
//! against a decompression bomb, a path-traversal archive and pathological nesting.

mod support;

use std::time::{Duration, Instant};

use extraction_spike::composition::{Composition, Quality};
use extraction_spike::extract::{Limits, extract};
use support::{DPKG_STATUS, Entry, bomb, layer};

const ONE_PACKAGE: &[u8] = b"Package: zlib1g\nStatus: install ok installed\nVersion: 1.3\n";
const OTHER_PACKAGE: &[u8] = b"Package: libc6\nStatus: install ok installed\nVersion: 2.41\n";

fn composition_of(layers: &[Vec<u8>], limits: &Limits) -> Composition {
    extract(layers.iter().map(Vec::as_slice), limits)
}

fn names(composition: &Composition) -> Vec<&str> {
    composition
        .components
        .iter()
        .map(|component| component.name.as_str())
        .collect()
}

fn unknown_reason(composition: &Composition) -> &str {
    match &composition.quality {
        Quality::Unknown { reason } => reason,
        other => panic!("expected an unknown composition, got {other:?}"),
    }
}

#[test]
fn an_upper_layer_replaces_the_database_of_a_lower_one() {
    let layers = [
        layer(&[Entry::File(DPKG_STATUS, ONE_PACKAGE)]),
        layer(&[Entry::File(DPKG_STATUS, OTHER_PACKAGE)]),
    ];
    assert_eq!(
        names(&composition_of(&layers, &Limits::default())),
        ["libc6"]
    );
}

#[test]
fn a_whiteout_deletes_the_database_beneath_it() {
    let layers = [
        layer(&[Entry::File(DPKG_STATUS, ONE_PACKAGE)]),
        layer(&[Entry::File("var/lib/dpkg/.wh.status", b"")]),
    ];
    assert!(matches!(
        composition_of(&layers, &Limits::default()).quality,
        Quality::Unknown { .. }
    ));
}

#[test]
fn an_opaque_directory_hides_what_lower_layers_put_in_it() {
    let layers = [
        layer(&[
            Entry::File("var/lib/dpkg/status.d/zlib1g", ONE_PACKAGE),
            Entry::File("var/lib/dpkg/status.d/libc6", OTHER_PACKAGE),
        ]),
        layer(&[
            Entry::File("var/lib/dpkg/status.d/.wh..wh..opq", b""),
            Entry::File("var/lib/dpkg/status.d/zlib1g", ONE_PACKAGE),
        ]),
    ];
    assert_eq!(
        names(&composition_of(&layers, &Limits::default())),
        ["zlib1g"]
    );
}

#[test]
fn a_directory_entry_in_an_upper_layer_keeps_the_files_beneath_it() {
    let layers = [
        layer(&[Entry::File("var/lib/dpkg/status.d/zlib1g", ONE_PACKAGE)]),
        layer(&[Entry::File("var/lib/dpkg/status.d/libc6", OTHER_PACKAGE)]),
    ];
    assert_eq!(
        names(&composition_of(&layers, &Limits::default())),
        ["libc6", "zlib1g"]
    );
}

#[test]
fn a_decompression_bomb_is_stopped_at_the_inflated_size_limit() {
    let limits = Limits {
        inflated_bytes: 16 << 20,
        ..Limits::default()
    };
    let layers = [bomb(1 << 30)];
    let started = Instant::now();
    let composition = composition_of(&layers, &limits);
    assert!(unknown_reason(&composition).contains("inflated size"));
    assert!(started.elapsed() < Duration::from_millis(500));
}

#[test]
fn an_entry_that_climbs_out_of_the_root_makes_the_composition_unknown() {
    let layers = [layer(&[Entry::File(
        "var/lib/../../../etc/passwd",
        b"root:x:0:0",
    )])];
    assert!(
        unknown_reason(&composition_of(&layers, &Limits::default())).contains("escapes the root")
    );
}

#[test]
fn pathological_nesting_is_stopped_at_the_depth_limit() {
    let deep = "a/".repeat(40) + "file";
    let layers = [layer(&[Entry::File(&deep, b"")])];
    let limits = Limits {
        path_depth: 32,
        ..Limits::default()
    };
    assert!(unknown_reason(&composition_of(&layers, &limits)).contains("path depth"));
}

#[test]
fn an_archive_with_too_many_entries_is_stopped_at_the_entry_limit() {
    let names: Vec<String> = (0..200).map(|index| format!("file-{index}")).collect();
    let entries: Vec<Entry> = names.iter().map(|name| Entry::File(name, b"")).collect();
    let limits = Limits {
        entries: 100,
        ..Limits::default()
    };
    assert!(unknown_reason(&composition_of(&[layer(&entries)], &limits)).contains("entry count"));
}

#[test]
fn an_oversized_package_database_is_refused_before_it_is_read() {
    let huge = vec![b'x'; 2 << 20];
    let limits = Limits {
        database_bytes: 1 << 20,
        ..Limits::default()
    };
    let layers = [layer(&[Entry::File(DPKG_STATUS, &huge)])];
    assert!(unknown_reason(&composition_of(&layers, &limits)).contains("package database size"));
}

#[test]
fn a_database_behind_the_var_lib_rpm_symlink_is_found_at_its_target() {
    let layers = [layer(&[
        Entry::Symlink("var/lib/rpm", "../../usr/lib/sysimage/rpm"),
        Entry::File("usr/lib/sysimage/rpm/Packages", &[0u8; 64]),
    ])];
    assert!(unknown_reason(&composition_of(&layers, &Limits::default())).contains("BerkeleyDB"));
}
