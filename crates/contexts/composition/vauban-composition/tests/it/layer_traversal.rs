//! Layers are applied in order with their whiteouts, streamed from the durable store, and every
//! hard limit holds against hostile archives.

use crate::support;

use std::sync::Arc;

use std::time::Duration;

use support::{DPKG_STATUS, Entry, MemoryStore, bomb, layer, position_digest};
use vauban_composition::application::port::{LayerTraversal, TraversalError};
use vauban_composition::contract::Limit;
use vauban_composition::domain::{PackageDatabases, TraversalLimits};
use vauban_composition::infrastructure::StoredLayerTraversal;

const ONE_PACKAGE: &[u8] = b"Package: zlib1g\nStatus: install ok installed\nVersion: 1.3\n";
const OTHER_PACKAGE: &[u8] = b"Package: libc6\nStatus: install ok installed\nVersion: 2.41\n";

async fn traverse(
    layers: &[Vec<u8>],
    limits: TraversalLimits,
) -> Result<PackageDatabases, TraversalError> {
    let (store, digests) = MemoryStore::of(layers);
    StoredLayerTraversal::new(Arc::new(store), limits)
        .traverse(&digests)
        .await
}

async fn databases_of(layers: &[Vec<u8>]) -> PackageDatabases {
    traverse(layers, TraversalLimits::default())
        .await
        .expect("a traversable image")
}

async fn crossed_limit(layers: &[Vec<u8>], limits: TraversalLimits) -> Limit {
    match traverse(layers, limits).await {
        Err(TraversalError::LimitCrossed { limit, .. }) => limit,
        other => panic!("expected a crossed limit, got {other:?}"),
    }
}

#[tokio::test]
async fn an_upper_layer_replaces_the_database_of_a_lower_one() {
    let layers = [
        layer(&[Entry::File(DPKG_STATUS, ONE_PACKAGE)]),
        layer(&[Entry::File(DPKG_STATUS, OTHER_PACKAGE)]),
    ];
    assert_eq!(
        databases_of(&layers).await.get(DPKG_STATUS),
        Some(OTHER_PACKAGE)
    );
}

#[tokio::test]
async fn a_whiteout_deletes_the_database_beneath_it() {
    let layers = [
        layer(&[Entry::File(DPKG_STATUS, ONE_PACKAGE)]),
        layer(&[Entry::File("var/lib/dpkg/.wh.status", b"")]),
    ];
    assert_eq!(databases_of(&layers).await.get(DPKG_STATUS), None);
}

#[tokio::test]
async fn an_opaque_directory_hides_what_lower_layers_put_in_it() {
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
        databases_of(&layers).await.paths().collect::<Vec<_>>(),
        ["var/lib/dpkg/status.d/zlib1g"]
    );
}

#[tokio::test]
async fn an_opaque_directory_keeps_what_its_own_layer_puts_in_it() {
    let layers = [
        layer(&[Entry::File("var/lib/dpkg/status.d/libc6", OTHER_PACKAGE)]),
        layer(&[
            Entry::File("var/lib/dpkg/status.d/zlib1g", ONE_PACKAGE),
            Entry::File("var/lib/dpkg/status.d/.wh..wh..opq", b""),
        ]),
    ];
    assert_eq!(
        databases_of(&layers).await.paths().collect::<Vec<_>>(),
        ["var/lib/dpkg/status.d/zlib1g"]
    );
}

#[tokio::test]
async fn a_directory_entry_in_an_upper_layer_keeps_the_files_beneath_it() {
    let layers = [
        layer(&[Entry::File("var/lib/dpkg/status.d/zlib1g", ONE_PACKAGE)]),
        layer(&[
            Entry::Directory("var/lib/dpkg/status.d"),
            Entry::File("var/lib/dpkg/status.d/libc6", OTHER_PACKAGE),
        ]),
    ];
    assert_eq!(
        databases_of(&layers).await.paths().collect::<Vec<_>>(),
        [
            "var/lib/dpkg/status.d/libc6",
            "var/lib/dpkg/status.d/zlib1g"
        ]
    );
}

#[tokio::test]
async fn a_database_behind_the_var_lib_rpm_symlink_is_kept_at_its_target() {
    let layers = [layer(&[
        Entry::Symlink("var/lib/rpm", "../../usr/lib/sysimage/rpm"),
        Entry::File("usr/lib/sysimage/rpm/Packages", &[0u8; 64]),
    ])];
    assert_eq!(
        databases_of(&layers)
            .await
            .get("usr/lib/sysimage/rpm/Packages"),
        Some([0u8; 64].as_slice())
    );
}

#[tokio::test]
async fn a_file_that_is_no_package_database_is_not_kept() {
    let layers = [layer(&[Entry::File("etc/passwd", b"root:x:0:0")])];
    assert_eq!(databases_of(&layers).await.paths().count(), 0);
}

#[tokio::test]
async fn a_layer_is_streamed_from_the_store_never_loaded_whole() {
    let (store, digests) = MemoryStore::endless();
    let limits = TraversalLimits {
        inflated_bytes_per_layer: 16 << 20,
        ..TraversalLimits::default()
    };
    let traversed = StoredLayerTraversal::new(Arc::new(store), limits)
        .traverse(&digests)
        .await;
    assert!(matches!(
        traversed,
        Err(TraversalError::LimitCrossed {
            limit: Limit::InflatedBytesPerLayer,
            ..
        })
    ));
}

#[tokio::test]
async fn an_entry_that_climbs_out_of_the_root_is_refused() {
    let layers = [layer(&[Entry::File(
        "var/lib/../../../etc/passwd",
        b"root:x:0:0",
    )])];
    assert!(matches!(
        traverse(&layers, TraversalLimits::default()).await,
        Err(TraversalError::EscapesRoot { layer: 0, .. })
    ));
}

#[tokio::test]
async fn pathological_nesting_is_stopped_at_the_path_depth_limit() {
    let deep = "a/".repeat(40) + "file";
    let limits = TraversalLimits {
        path_depth: 32,
        ..TraversalLimits::default()
    };
    let layers = [layer(&[Entry::File(&deep, b"")])];
    assert_eq!(crossed_limit(&layers, limits).await, Limit::PathDepth);
}

#[tokio::test]
async fn an_image_with_too_many_entries_is_stopped_at_the_entry_limit() {
    let names: Vec<String> = (0..60).map(|index| format!("file-{index}")).collect();
    let entries: Vec<Entry> = names.iter().map(|name| Entry::File(name, b"")).collect();
    let limits = TraversalLimits {
        entries: 100,
        ..TraversalLimits::default()
    };
    let layers = [layer(&entries), layer(&entries)];
    assert_eq!(crossed_limit(&layers, limits).await, Limit::Entries);
}

#[tokio::test]
async fn an_oversized_package_database_is_refused_before_it_is_read() {
    let huge = vec![b'x'; 2 << 20];
    let limits = TraversalLimits {
        package_database_bytes: 1 << 20,
        ..TraversalLimits::default()
    };
    let layers = [layer(&[Entry::File(DPKG_STATUS, &huge)])];
    assert_eq!(
        crossed_limit(&layers, limits).await,
        Limit::PackageDatabaseBytes
    );
}

#[tokio::test]
async fn the_package_databases_of_an_image_share_one_size_limit() {
    let half = vec![b'x'; 600 << 10];
    let limits = TraversalLimits {
        package_database_bytes: 1 << 20,
        ..TraversalLimits::default()
    };
    let layers = [
        layer(&[Entry::File("var/lib/dpkg/status.d/libc6", &half)]),
        layer(&[Entry::File("var/lib/dpkg/status.d/zlib1g", &half)]),
    ];
    assert_eq!(
        crossed_limit(&layers, limits).await,
        Limit::PackageDatabaseBytes
    );
}

#[tokio::test]
async fn a_database_an_upper_layer_replaced_counts_no_more_towards_the_size_limit() {
    let half = vec![b'x'; 600 << 10];
    let limits = TraversalLimits {
        package_database_bytes: 1 << 20,
        ..TraversalLimits::default()
    };
    let layers = [
        layer(&[Entry::File(DPKG_STATUS, &half)]),
        layer(&[Entry::File(DPKG_STATUS, &half)]),
    ];
    assert!(traverse(&layers, limits).await.is_ok());
}

#[tokio::test]
async fn an_entry_whose_headers_are_larger_than_are_read_leaves_its_layer_unreadable() {
    let layers = [layer_naming_its_file_in(2 << 20)];
    let refused = traverse(&layers, TraversalLimits::default()).await;
    assert!(matches!(
        refused,
        Err(TraversalError::UnreadableLayer { layer: 0, source })
            if source.to_string() == "an entry's headers are larger than are read"
    ));
}

#[tokio::test]
async fn an_entry_after_a_large_file_is_read_whatever_that_file_weighs() {
    let large = vec![0u8; 5 << 20];
    let layers = [layer(&[
        Entry::File("var/tmp/padding", &large),
        Entry::File(DPKG_STATUS, ONE_PACKAGE),
    ])];
    assert_eq!(
        databases_of(&layers).await.get(DPKG_STATUS),
        Some(ONE_PACKAGE)
    );
}

#[tokio::test]
async fn the_paths_of_an_npm_tarball_share_the_size_limit_of_what_is_held() {
    let limits = TraversalLimits {
        package_database_bytes: 40,
        ..TraversalLimits::default()
    };
    let tarball = layer(&[
        Entry::File("package/first-of-the-files.js", b""),
        Entry::File("package/second-of-the-files.js", b""),
    ]);
    let (store, digests) = MemoryStore::of(&[tarball]);
    let refused = StoredLayerTraversal::new(Arc::new(store), limits)
        .read_npm_tarball(&digests[0])
        .await;
    assert!(matches!(
        refused,
        Err(TraversalError::LimitCrossed {
            limit: Limit::PackageDatabaseBytes,
            ..
        })
    ));
}

/// A layer whose one file has a name of `length` bytes, written ahead of it as GNU tar does.
fn layer_naming_its_file_in(length: usize) -> Vec<u8> {
    let mut builder = tar::Builder::new(Vec::new());
    let mut name = tar::Header::new_gnu();
    name.set_entry_type(tar::EntryType::GNULongName);
    name.set_size(length as u64);
    name.set_cksum();
    builder
        .append(&name, vec![b'a'; length].as_slice())
        .expect("appending to memory");
    let mut file = tar::Header::new_gnu();
    file.set_size(0);
    file.set_cksum();
    builder
        .append(&file, std::io::empty())
        .expect("appending to memory");
    builder.into_inner().expect("finishing the archive")
}

#[tokio::test]
async fn a_traversal_that_outlasts_its_time_is_stopped_at_the_duration_limit() {
    let limits = TraversalLimits {
        duration: Duration::ZERO,
        ..TraversalLimits::default()
    };
    let layers = [layer(&[Entry::File(DPKG_STATUS, ONE_PACKAGE)])];
    assert_eq!(crossed_limit(&layers, limits).await, Limit::Duration);
}

#[tokio::test]
async fn a_crossed_limit_names_the_layer_that_crossed_it() {
    let limits = TraversalLimits {
        package_database_bytes: 8,
        ..TraversalLimits::default()
    };
    let layers = [
        layer(&[Entry::File("etc/hostname", ONE_PACKAGE)]),
        layer(&[Entry::File(DPKG_STATUS, ONE_PACKAGE)]),
    ];
    assert!(matches!(
        traverse(&layers, limits).await,
        Err(TraversalError::LimitCrossed { layer: 1, .. })
    ));
}

#[tokio::test]
async fn an_archive_that_is_not_a_tar_is_unreadable() {
    let layers = [vec![0xffu8; 1024]];
    assert!(matches!(
        traverse(&layers, TraversalLimits::default()).await,
        Err(TraversalError::UnreadableLayer { layer: 0, .. })
    ));
}

#[tokio::test]
async fn a_layer_missing_from_the_store_is_named() {
    let (store, _) = MemoryStore::of(&[]);
    let missing = position_digest(7);
    let traversed = StoredLayerTraversal::new(Arc::new(store), TraversalLimits::default())
        .traverse(std::slice::from_ref(&missing))
        .await;
    assert!(matches!(
        traversed,
        Err(TraversalError::MissingLayer { digest }) if digest == missing
    ));
}

#[tokio::test]
async fn layers_each_within_their_budget_are_stopped_at_the_image_budget_together() {
    let limits = TraversalLimits {
        inflated_bytes_per_layer: 8 << 20,
        inflated_bytes_per_image: 12 << 20,
        ..TraversalLimits::default()
    };
    let layers = [bomb(6 << 20), bomb(6 << 20), bomb(6 << 20)];
    assert_eq!(
        crossed_limit(&layers, limits).await,
        Limit::InflatedBytesPerImage
    );
}

#[tokio::test]
async fn an_image_within_its_budget_is_traversed_whole() {
    let limits = TraversalLimits {
        inflated_bytes_per_layer: 8 << 20,
        inflated_bytes_per_image: 32 << 20,
        ..TraversalLimits::default()
    };
    let layers = [bomb(6 << 20), bomb(6 << 20), bomb(6 << 20)];
    assert!(traverse(&layers, limits).await.is_ok());
}
