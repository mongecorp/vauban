//! An SBOM made by syft names a Debian, Ubuntu or Alpine package's source package only where its
//! name differs: where some packages of a kind name theirs, one of that kind naming none is its own
//! source.

use serde_json::{Value, json};
use vauban_composition::domain::SuppliedClaims;

/// As syft writes them, of `debian:12-slim` and `alpine:3.20`.
const ADDUSER: &str = "pkg:deb/debian/adduser@3.134?arch=all&distro=debian-12.15";
const BASH: &str =
    "pkg:deb/debian/bash@5.2.15-2%2Bb13?arch=amd64&distro=debian-12.15&upstream=bash%405.2.15-2";
const MUSL: &str = "pkg:apk/alpine/musl@1.2.5-r3?arch=x86_64&distro=alpine-3.20.10";
const MUSL_UTILS: &str =
    "pkg:apk/alpine/musl-utils@1.2.5-r3?arch=x86_64&distro=alpine-3.20.10&upstream=musl";

fn claimed(purls: &[&str]) -> Vec<String> {
    let components: Vec<Value> = purls
        .iter()
        .map(|purl| json!({ "type": "library", "name": "x", "purl": purl }))
        .collect();
    let document =
        json!({ "bomFormat": "CycloneDX", "specVersion": "1.6", "components": components });
    let bytes = serde_json::to_vec(&document).expect("a JSON document");
    SuppliedClaims::read(&bytes)
        .expect("a readable supplied SBOM")
        .purls()
        .map(str::to_owned)
        .collect()
}

#[test]
fn a_debian_package_naming_no_source_is_its_own_where_others_name_theirs() {
    assert_eq!(
        claimed(&[ADDUSER, BASH]),
        vec![format!("{ADDUSER}&upstream=adduser"), BASH.to_owned()]
    );
}

#[test]
fn an_alpine_package_naming_no_source_is_its_own_where_others_name_theirs() {
    assert_eq!(
        claimed(&[MUSL, MUSL_UTILS]),
        vec![MUSL_UTILS.to_owned(), format!("{MUSL}&upstream=musl")]
    );
}

#[test]
fn a_package_whose_name_is_written_encoded_is_its_own_source_by_that_name() {
    let libstdcxx = "pkg:deb/debian/libstdc%2B%2B6@12.2.0-14?arch=amd64&distro=debian-12.15";
    assert_eq!(
        claimed(&[libstdcxx, BASH]),
        vec![
            BASH.to_owned(),
            format!("{libstdcxx}&upstream=libstdc%2B%2B6")
        ]
    );
}

#[test]
fn a_package_with_no_qualifier_is_its_own_source_in_a_well_formed_purl() {
    assert_eq!(
        claimed(&["pkg:deb/debian/adduser@3.134", BASH]),
        vec![
            "pkg:deb/debian/adduser@3.134?upstream=adduser".to_owned(),
            BASH.to_owned()
        ]
    );
}

#[test]
fn a_package_naming_no_source_reads_as_it_is_where_none_of_its_kind_names_one() {
    assert_eq!(claimed(&[ADDUSER]), vec![ADDUSER.to_owned()]);
}

#[test]
fn a_debian_package_is_not_its_own_source_because_alpine_ones_name_theirs() {
    assert_eq!(
        claimed(&[ADDUSER, MUSL_UTILS]),
        vec![MUSL_UTILS.to_owned(), ADDUSER.to_owned()]
    );
}
