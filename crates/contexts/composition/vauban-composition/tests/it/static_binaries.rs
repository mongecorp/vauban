//! Scratch and distroless-static images have no package database, but their Go and Rust
//! binaries list what they were built from: read as data, never run.

use crate::support;

use std::sync::Arc;

use support::{
    DPKG_STATUS, Entry, MemoryStore, elf, go_build_info, layer, position_digest, rust_audit_data,
};
use vauban_composition::application::port::ExtractComposition;
use vauban_composition::contract::{CompositionQuality, Limit, PartialReason, UnknownReason};
use vauban_composition::domain::{Composition, Extractor, TraversalLimits};
use vauban_composition::infrastructure::{StoredLayerTraversal, TemporaryRpmSqlite};

const MODULE_INFO: &str = "path\tgithub.com/acme/server\n\
mod\tgithub.com/acme/server\tv1.4.0\th1:abc=\n\
dep\tgithub.com/gorilla/mux\tv1.8.1\th1:def=\n\
dep\tgolang.org/x/net\tv0.20.0\th1:ghi=\n\
build\t-compiler=gc\n";

const RUST_AUDIT: &str = r#"{"packages":[
  {"name":"server","version":"0.3.0","source":"local","root":true,"dependencies":[1,2]},
  {"name":"serde","version":"1.0.200","source":"crates.io","dependencies":[]},
  {"name":"cc","version":"1.0.90","source":"crates.io","kind":"build","dependencies":[]}
]}"#;

async fn composition_of(layers: &[Vec<u8>], limits: TraversalLimits) -> Composition {
    let (store, digests) = MemoryStore::of(layers);
    let traversal = StoredLayerTraversal::new(Arc::new(store), limits);
    Extractor::new(traversal, TemporaryRpmSqlite::default())
        .extract(&digests)
        .await
        .expect("the layers are in the store")
}

async fn composition_of_image(entries: &[Entry<'_>]) -> Composition {
    composition_of(&[layer(entries)], TraversalLimits::default()).await
}

fn purls(composition: &Composition) -> Vec<String> {
    composition
        .occurrences
        .iter()
        .map(|occurrence| occurrence.component.purl())
        .collect()
}

fn go_binary() -> Vec<u8> {
    elf(&[(".go.buildinfo", &go_build_info("go1.22.3", MODULE_INFO))])
}

#[tokio::test]
async fn a_scratch_image_with_a_go_binary_reads_its_modules_and_versions() {
    let binary = go_binary();
    let composition = composition_of_image(&[Entry::Executable("server", &binary)]).await;
    assert_eq!(composition.quality, CompositionQuality::Complete);
    assert_eq!(
        purls(&composition),
        [
            "pkg:golang/stdlib@1.22.3",
            "pkg:golang/github.com/acme/server@v1.4.0",
            "pkg:golang/github.com/gorilla/mux@v1.8.1",
            "pkg:golang/golang.org/x/net@v0.20.0",
        ]
    );
}

#[tokio::test]
async fn each_go_module_carries_the_binary_path_and_its_layer() {
    let binary = go_binary();
    let composition =
        composition_of_image(&[Entry::Executable("usr/local/bin/server", &binary)]).await;
    let occurrence = &composition.occurrences[0];
    assert_eq!(
        (occurrence.path.as_str(), occurrence.layer.to_string()),
        ("usr/local/bin/server", position_digest(0).to_string())
    );
}

#[tokio::test]
async fn a_replaced_go_module_is_recorded_at_its_replacement() {
    let info = "mod\tgithub.com/acme/server\t(devel)\t\n\
dep\tgithub.com/gorilla/mux\tv1.8.1\th1:def=\n\
=>\tgithub.com/acme/mux\tv1.8.2-patched\th1:jkl=\n";
    let binary = elf(&[(".go.buildinfo", &go_build_info("go1.22.3", info))]);
    let composition = composition_of_image(&[Entry::Executable("server", &binary)]).await;
    assert_eq!(
        purls(&composition),
        [
            "pkg:golang/stdlib@1.22.3",
            "pkg:golang/github.com/acme/mux@v1.8.2-patched"
        ]
    );
}

#[tokio::test]
async fn a_rust_binary_built_with_cargo_auditable_reads_its_runtime_crates() {
    let binary = elf(&[(".dep-v0", &rust_audit_data(RUST_AUDIT))]);
    let composition = composition_of_image(&[Entry::Executable("server", &binary)]).await;
    assert_eq!(composition.quality, CompositionQuality::Complete);
    assert_eq!(
        purls(&composition),
        ["pkg:cargo/server@0.3.0", "pkg:cargo/serde@1.0.200"]
    );
}

#[tokio::test]
async fn a_binary_with_no_embedded_list_leaves_the_reason_no_package_database() {
    let binary = elf(&[(".text", b"\x90\x90\xc3")]);
    let composition = composition_of_image(&[Entry::Executable("hello", &binary)]).await;
    assert_eq!(
        composition.quality,
        CompositionQuality::Unknown {
            reason: UnknownReason::NoPackageDatabase
        }
    );
}

#[tokio::test]
async fn a_go_binary_beside_a_package_database_adds_its_modules_unnamed_by_the_distribution() {
    let binary = go_binary();
    let status = b"Package: tzdata\nVersion: 2024a\n";
    let composition = composition_of_image(&[
        Entry::File("etc/os-release", b"ID=debian\nVERSION_ID=12\n"),
        Entry::File("var/lib/dpkg/status.d/tzdata", status),
        Entry::Executable("server", &binary),
    ])
    .await;
    assert_eq!(
        purls(&composition),
        [
            "pkg:deb/debian/tzdata@2024a?distro=debian-12",
            "pkg:golang/stdlib@1.22.3",
            "pkg:golang/github.com/acme/server@v1.4.0",
            "pkg:golang/github.com/gorilla/mux@v1.8.1",
            "pkg:golang/golang.org/x/net@v0.20.0",
        ]
    );
}

#[tokio::test]
async fn a_malformed_go_build_info_makes_the_composition_partial_never_a_crash() {
    let binary = elf(&[(".go.buildinfo", b"\xff Go buildinf:\x08\x02garbage")]);
    let status = b"Package: zlib1g\nStatus: install ok installed\nVersion: 1.3\n";
    let composition = composition_of_image(&[
        Entry::File(DPKG_STATUS, status),
        Entry::Executable("server", &binary),
    ])
    .await;
    assert!(matches!(
        &composition.quality,
        CompositionQuality::Partial { reasons } if reasons[0].path == "server"
    ));
    assert_eq!(composition.occurrences.len(), 1);
}

#[tokio::test]
async fn a_scratch_image_whose_only_binary_has_a_malformed_list_is_partial() {
    let binary = elf(&[(".dep-v0", b"not zlib at all")]);
    let composition = composition_of_image(&[Entry::Executable("server", &binary)]).await;
    assert!(matches!(
        &composition.quality,
        CompositionQuality::Partial { reasons } if reasons[0].path == "server"
    ));
}

#[tokio::test]
async fn a_compressed_list_that_inflates_past_the_limit_is_partial() {
    let huge = format!(
        r#"{{"packages":[{{"name":"x","version":"{}","dependencies":[]}}]}}"#,
        "9".repeat(17 << 20)
    );
    let binary = elf(&[(".dep-v0", &rust_audit_data(&huge))]);
    let composition = composition_of_image(&[Entry::Executable("server", &binary)]).await;
    assert_eq!(
        composition.quality,
        CompositionQuality::Partial {
            reasons: vec![PartialReason {
                path: "server".to_owned(),
                detail: "the dependency list is larger than is read".to_owned()
            }]
        }
    );
}

#[tokio::test]
async fn a_go_module_list_larger_than_is_read_is_partial() {
    let huge = format!("dep\tgithub.com/acme/server\t{}\n", "9".repeat(17 << 20));
    let binary = elf(&[(".go.buildinfo", &go_build_info("go1.22.3", &huge))]);
    let composition = composition_of_image(&[Entry::Executable("server", &binary)]).await;
    assert_eq!(
        composition.quality,
        CompositionQuality::Partial {
            reasons: vec![PartialReason {
                path: "server".to_owned(),
                detail: "the dependency list is larger than is read".to_owned()
            }]
        }
    );
}

#[tokio::test]
async fn an_executable_too_large_to_read_is_named_in_a_partial_composition() {
    let mut binary = go_binary();
    binary.resize(2 << 20, 0);
    let status = b"Package: zlib1g\nStatus: install ok installed\nVersion: 1.3\n";
    let limits = TraversalLimits {
        executable_bytes: 1 << 20,
        ..TraversalLimits::default()
    };
    let layers = [layer(&[
        Entry::File(DPKG_STATUS, status),
        Entry::Executable("server", &binary),
    ])];
    let composition = composition_of(&layers, limits).await;
    assert_eq!(
        composition.quality,
        CompositionQuality::Partial {
            reasons: vec![PartialReason {
                path: "server".to_owned(),
                detail: "an executable larger than the executable size limit is not read"
                    .to_owned()
            }]
        }
    );
}

#[tokio::test]
async fn a_binary_deleted_by_an_upper_layer_contributes_nothing() {
    let binary = go_binary();
    let layers = [
        layer(&[Entry::Executable("server", &binary)]),
        layer(&[Entry::File(".wh.server", b"")]),
    ];
    let composition = composition_of(&layers, TraversalLimits::default()).await;
    assert_eq!(
        composition.quality,
        CompositionQuality::Unknown {
            reason: UnknownReason::NoPackageDatabase
        }
    );
}

#[tokio::test]
async fn a_file_that_is_not_executable_is_not_read_for_a_list() {
    let binary = go_binary();
    let composition = composition_of_image(&[Entry::File("server", &binary)]).await;
    assert_eq!(
        composition.quality,
        CompositionQuality::Unknown {
            reason: UnknownReason::NoPackageDatabase
        }
    );
}

#[tokio::test]
async fn an_image_whose_files_name_more_than_a_composition_holds_is_unknown() {
    let list = "dep\ta\t1\n".repeat(150_000);
    let binary = elf(&[(".go.buildinfo", &go_build_info("go1.22.3", &list))]);
    let composition = composition_of_image(&[
        Entry::Executable("first", &binary),
        Entry::Executable("second", &binary),
    ])
    .await;
    assert!(matches!(
        composition.quality,
        CompositionQuality::Unknown {
            reason: UnknownReason::LimitCrossed {
                limit: Limit::CompositionBytes,
                ..
            }
        }
    ));
}
