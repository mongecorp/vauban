//! Each operating-system component names the source package it was built from, where its
//! distribution's advisories are keyed; the purl, its identity, stays the binary's.

use crate::support;

use std::sync::Arc;

use support::{DPKG_STATUS, Entry, MemoryStore, layer, rpm_header, rpmdb_sqlite};
use vauban_composition::application::port::ExtractComposition;
use vauban_composition::contract;
use vauban_composition::domain::{Composition, Extractor, TraversalLimits};
use vauban_composition::infrastructure::{StoredLayerTraversal, TemporaryRpmSqlite};

const APK_INSTALLED: &str = "lib/apk/db/installed";
const RPMDB_SQLITE: &str = "usr/lib/sysimage/rpm/rpmdb.sqlite";

async fn composition_of_image(entries: &[Entry<'_>]) -> Composition {
    let (store, digests) = MemoryStore::of(&[layer(entries)]);
    let traversal = StoredLayerTraversal::new(Arc::new(store), TraversalLimits::default());
    Extractor::new(traversal, TemporaryRpmSqlite::default())
        .extract(&digests)
        .await
        .expect("the layers are in the store")
}

fn sources(composition: &Composition) -> Vec<Option<String>> {
    composition
        .occurrences
        .iter()
        .map(|occurrence| occurrence.component.source.clone())
        .collect()
}

fn named(source: &str) -> Option<String> {
    Some(source.to_owned())
}

#[tokio::test]
async fn a_debian_package_names_the_source_it_was_built_from() {
    let status =
        b"Package: libssl3\nStatus: install ok installed\nSource: openssl\nVersion: 3.0.11-1\n";
    let composition = composition_of_image(&[Entry::File(DPKG_STATUS, status)]).await;
    assert_eq!(sources(&composition), [named("openssl")]);
}

#[tokio::test]
async fn a_debian_source_with_its_own_version_is_named_without_it() {
    let status = b"Package: libssl3\nStatus: install ok installed\nSource: openssl (3.0.11-1)\nVersion: 3.0.11-1+b1\n";
    let composition = composition_of_image(&[Entry::File(DPKG_STATUS, status)]).await;
    assert_eq!(sources(&composition), [named("openssl")]);
}

#[tokio::test]
async fn a_debian_package_without_a_source_field_names_none() {
    let status = b"Package: zlib1g\nStatus: install ok installed\nVersion: 1.3\n";
    let composition = composition_of_image(&[Entry::File(DPKG_STATUS, status)]).await;
    assert_eq!(sources(&composition), [None]);
}

#[tokio::test]
async fn a_package_built_from_a_source_of_its_own_name_names_none() {
    let status = b"Package: bash\nStatus: install ok installed\nSource: bash\nVersion: 5.2.37-1\n";
    let composition = composition_of_image(&[Entry::File(DPKG_STATUS, status)]).await;
    assert_eq!(sources(&composition), [None]);
}

#[tokio::test]
async fn an_alpine_package_names_its_origin() {
    let installed = b"P:libcrypto3\nV:3.3.2-r0\no:openssl\n";
    let composition = composition_of_image(&[Entry::File(APK_INSTALLED, installed)]).await;
    assert_eq!(sources(&composition), [named("openssl")]);
}

#[tokio::test]
async fn an_rpm_names_its_source_rpm_without_version_or_release() {
    let header = rpm_header(&[
        (1000, "openssl-libs"),
        (1001, "3.2.2"),
        (1002, "9.el10"),
        (1044, "openssl-3.2.2-9.el10.src.rpm"),
    ]);
    let database = rpmdb_sqlite(&[header]);
    let composition = composition_of_image(&[Entry::File(RPMDB_SQLITE, &database)]).await;
    assert_eq!(sources(&composition), [named("openssl")]);
}

#[tokio::test]
async fn the_source_leaves_the_purl_unchanged() {
    let status = b"Package: libssl3\nStatus: install ok installed\nSource: openssl\nVersion: 3.0.11-1\nArchitecture: amd64\n";
    let composition = composition_of_image(&[Entry::File(DPKG_STATUS, status)]).await;
    assert_eq!(
        composition.occurrences[0].component.purl(),
        "pkg:deb/libssl3@3.0.11-1?arch=amd64"
    );
}

#[test]
fn a_component_published_before_sources_were_named_reads_as_naming_none() {
    let published = serde_json::json!({
        "purl": "pkg:deb/debian/zlib1g@1.3",
        "purl_type": "deb",
        "namespace": "debian",
        "name": "zlib1g",
        "version": "1.3",
        "licence": { "state": "undetermined" },
    });
    let component: contract::Component =
        serde_json::from_value(published).expect("an earlier component still reads");
    assert_eq!(component.source, None);
}
