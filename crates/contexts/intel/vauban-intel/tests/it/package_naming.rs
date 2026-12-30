//! The package an advisory's key names, as purls name it: re-matching's candidates.

use vauban_composition::contract::PackageName;
use vauban_intel::domain::package_named;

fn named(purl_type: &str, namespace: Option<&str>, name: &str) -> Option<PackageName> {
    Some(PackageName {
        purl_type: purl_type.to_owned(),
        namespace: namespace.map(str::to_owned),
        name: name.to_owned(),
    })
}

#[test]
fn a_debian_key_names_the_source_package_in_any_namespace() {
    assert_eq!(
        package_named("Debian:12", "openssl"),
        named("deb", None, "openssl")
    );
}

#[test]
fn an_alpine_key_names_the_origin_package_in_any_namespace() {
    assert_eq!(
        package_named("Alpine:v3.19", "busybox"),
        named("apk", None, "busybox")
    );
}

#[test]
fn a_scoped_npm_key_names_the_scope_as_the_namespace() {
    assert_eq!(
        package_named("npm", "@angular/core"),
        named("npm", Some("@angular"), "core")
    );
}

#[test]
fn an_unscoped_npm_key_names_no_namespace() {
    assert_eq!(
        package_named("npm", "left-pad"),
        named("npm", None, "left-pad")
    );
}

#[test]
fn a_maven_key_names_the_group_as_the_namespace() {
    assert_eq!(
        package_named("Maven", "org.apache.logging.log4j:log4j-core"),
        named("maven", Some("org.apache.logging.log4j"), "log4j-core")
    );
}

#[test]
fn a_crates_io_key_names_no_namespace() {
    assert_eq!(
        package_named("crates.io", "serde_json"),
        named("cargo", None, "serde_json")
    );
}

#[test]
fn an_ecosystem_no_comparator_orders_names_nothing() {
    assert_eq!(package_named("PyPI", "requests"), None);
}
