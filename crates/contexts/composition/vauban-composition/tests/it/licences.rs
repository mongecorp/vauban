//! Each component's licence: the SPDX expression its package metadata declares, kept whole, or
//! `Undetermined` — never guessed.

use crate::support;

use std::sync::Arc;

use support::{
    DPKG_STATUS, Entry, MemoryStore, jar, layer, pom_properties, rpm_header, rpmdb_sqlite,
};
use vauban_composition::application::port::ExtractComposition;
use vauban_composition::contract::Licence;
use vauban_composition::domain::{Composition, Extractor, TraversalLimits};
use vauban_composition::infrastructure::{StoredLayerTraversal, TemporaryRpmSqlite};

const APK_INSTALLED: &str = "lib/apk/db/installed";
const DEP5: &str = "https://www.debian.org/doc/packaging-manuals/copyright-format/1.0/";

async fn composition_of_image(entries: &[Entry<'_>]) -> Composition {
    let (store, digests) = MemoryStore::of(&[layer(entries)]);
    let traversal = StoredLayerTraversal::new(Arc::new(store), TraversalLimits::default());
    Extractor::new(traversal, TemporaryRpmSqlite::default())
        .extract(&digests)
        .await
        .expect("the layers are in the store")
}

fn licences(composition: &Composition) -> Vec<Licence> {
    composition
        .occurrences
        .iter()
        .map(|occurrence| occurrence.component.licence.clone())
        .collect()
}

fn expression(text: &str) -> Licence {
    Licence::Expression(text.to_owned())
}

#[tokio::test]
async fn an_apk_package_carries_the_spdx_licence_it_declares() {
    let installed = b"P:musl\nV:1.2.5-r10\nL:MIT\n";
    let composition = composition_of_image(&[Entry::File(APK_INSTALLED, installed)]).await;
    assert_eq!(licences(&composition), [expression("MIT")]);
}

#[tokio::test]
async fn a_dual_licence_stays_an_expression_never_flattened() {
    let installed = b"P:busybox\nV:1.37.0-r0\nL:MIT OR Apache-2.0\n";
    let composition = composition_of_image(&[Entry::File(APK_INSTALLED, installed)]).await;
    assert_eq!(licences(&composition), [expression("MIT OR Apache-2.0")]);
}

#[tokio::test]
async fn a_licence_that_is_not_spdx_is_undetermined_never_guessed() {
    let installed = b"P:zlib\nV:1.3.1-r2\nL:GPLv2+\n";
    let composition = composition_of_image(&[Entry::File(APK_INSTALLED, installed)]).await;
    assert_eq!(licences(&composition), [Licence::Undetermined]);
}

#[tokio::test]
async fn a_package_that_declares_no_licence_is_undetermined() {
    let installed = b"P:zlib\nV:1.3.1-r2\n";
    let composition = composition_of_image(&[Entry::File(APK_INSTALLED, installed)]).await;
    assert_eq!(licences(&composition), [Licence::Undetermined]);
}

#[tokio::test]
async fn an_rpm_package_carries_the_licence_in_its_header() {
    let header = rpm_header(&[
        (1000, "bash"),
        (1001, "5.2.37"),
        (1002, "1.fc42"),
        (1014, "GPL-3.0-or-later"),
    ]);
    let database = rpmdb_sqlite(&[header]);
    let composition =
        composition_of_image(&[Entry::File("usr/lib/sysimage/rpm/rpmdb.sqlite", &database)]).await;
    assert_eq!(licences(&composition), [expression("GPL-3.0-or-later")]);
}

#[tokio::test]
async fn an_npm_package_carries_its_license_field() {
    let manifest = br#"{"name":"rxjs","version":"7.8.1","license":"Apache-2.0"}"#;
    let composition =
        composition_of_image(&[Entry::File("app/node_modules/rxjs/package.json", manifest)]).await;
    assert_eq!(licences(&composition), [expression("Apache-2.0")]);
}

#[tokio::test]
async fn a_debian_package_carries_the_licence_of_its_machine_readable_copyright() {
    let copyright =
        format!("Format: {DEP5}\n\nFiles: *\nCopyright: 1995 Jean-loup Gailly\nLicense: Zlib\n");
    let status = b"Package: zlib1g\nStatus: install ok installed\nVersion: 1.3\n";
    let composition = composition_of_image(&[
        Entry::File(DPKG_STATUS, status),
        Entry::File("usr/share/doc/zlib1g/copyright", copyright.as_bytes()),
    ])
    .await;
    assert_eq!(licences(&composition), [expression("Zlib")]);
}

#[tokio::test]
async fn a_debian_copyright_that_is_not_machine_readable_leaves_the_licence_undetermined() {
    let status = b"Package: zlib1g\nStatus: install ok installed\nVersion: 1.3\n";
    let composition = composition_of_image(&[
        Entry::File(DPKG_STATUS, status),
        Entry::File(
            "usr/share/doc/zlib1g/copyright",
            b"This is zlib, under the zlib licence.\n",
        ),
    ])
    .await;
    assert_eq!(licences(&composition), [Licence::Undetermined]);
}

#[tokio::test]
async fn a_maven_artefact_is_undetermined_since_pom_properties_names_no_licence() {
    let properties = pom_properties("com.acme", "shop", "2.0.0");
    let library = jar(&[(
        "META-INF/maven/com.acme/shop/pom.properties",
        properties.as_bytes(),
    )]);
    let composition = composition_of_image(&[Entry::File("app.jar", &library)]).await;
    assert_eq!(licences(&composition), [Licence::Undetermined]);
}

#[tokio::test]
async fn a_debian_copyright_without_the_dep5_format_line_is_not_read_for_a_licence() {
    let copyright = "Upstream-Name: zlib\n\nFiles: *\nLicense: Zlib\n";
    let status = b"Package: zlib1g\nStatus: install ok installed\nVersion: 1.3\n";
    let composition = composition_of_image(&[
        Entry::File(DPKG_STATUS, status),
        Entry::File("usr/share/doc/zlib1g/copyright", copyright.as_bytes()),
    ])
    .await;
    assert_eq!(licences(&composition), [Licence::Undetermined]);
}

#[tokio::test]
async fn a_debian_package_takes_the_licence_of_the_paragraph_covering_every_file() {
    let copyright = format!(
        "Format: {DEP5}\n\nFiles: debian/*\nLicense: GPL-2.0-only\n\nFiles: *\nLicense: Zlib\n"
    );
    let status = b"Package: zlib1g\nStatus: install ok installed\nVersion: 1.3\n";
    let composition = composition_of_image(&[
        Entry::File(DPKG_STATUS, status),
        Entry::File("usr/share/doc/zlib1g/copyright", copyright.as_bytes()),
    ])
    .await;
    assert_eq!(licences(&composition), [expression("Zlib")]);
}

#[tokio::test]
async fn a_licence_longer_than_is_read_is_undetermined() {
    let licence = format!("MIT{}", " OR MIT".repeat(10_000));
    let installed = format!("P:musl\nV:1.2.5\nL:{licence}\n");
    let composition =
        composition_of_image(&[Entry::File("lib/apk/db/installed", installed.as_bytes())]).await;
    assert_eq!(licences(&composition), [Licence::Undetermined]);
}
