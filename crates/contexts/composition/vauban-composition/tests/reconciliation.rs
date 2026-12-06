//! A supplied SBOM is read for the components it claims and reconciled against what extraction
//! found: where they disagree is recorded, never merged (T10).

use serde_json::json;
use vauban_composition::contract::Divergence;
use vauban_composition::domain::{SuppliedClaims, reconcile};

fn cyclonedx(purls: &[&str]) -> Vec<u8> {
    let components: Vec<_> = purls
        .iter()
        .map(|purl| json!({ "type": "library", "name": "x", "purl": purl }))
        .collect();
    serde_json::to_vec(&json!({
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "components": components,
    }))
    .expect("a JSON document")
}

fn spdx(purls: &[&str]) -> Vec<u8> {
    let packages: Vec<_> = purls
        .iter()
        .map(|purl| {
            json!({
                "name": "x",
                "SPDXID": "SPDXRef-x",
                "externalRefs": [{
                    "referenceCategory": "PACKAGE-MANAGER",
                    "referenceType": "purl",
                    "referenceLocator": purl,
                }],
            })
        })
        .collect();
    serde_json::to_vec(&json!({
        "spdxVersion": "SPDX-2.3",
        "SPDXID": "SPDXRef-DOCUMENT",
        "packages": packages,
    }))
    .expect("a JSON document")
}

fn supplied(document: &[u8]) -> SuppliedClaims {
    SuppliedClaims::read(document).expect("a readable supplied SBOM")
}

fn claimed(document: &[u8]) -> Vec<String> {
    supplied(document).purls().map(str::to_owned).collect()
}

fn extracted(purls: &[&str]) -> Vec<String> {
    purls.iter().map(|purl| (*purl).to_owned()).collect()
}

fn owned(purls: &[&str]) -> Vec<String> {
    extracted(purls)
}

#[test]
fn a_cyclonedx_document_claims_its_components_by_purl() {
    let document = cyclonedx(&["pkg:npm/rxjs@7.8.1", "pkg:deb/debian/zlib1g@1.3"]);
    assert_eq!(
        claimed(&document),
        ["pkg:deb/debian/zlib1g@1.3", "pkg:npm/rxjs@7.8.1"]
    );
}

#[test]
fn a_cyclonedx_component_nested_in_another_is_claimed_too() {
    let document = serde_json::to_vec(&json!({
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "components": [{
            "type": "application",
            "name": "app",
            "purl": "pkg:maven/org.example/app@1.0",
            "components": [{ "type": "library", "name": "guava", "purl": "pkg:maven/com.google.guava/guava@33.0" }],
        }],
    }))
    .expect("a JSON document");
    assert_eq!(
        claimed(&document),
        [
            "pkg:maven/com.google.guava/guava@33.0",
            "pkg:maven/org.example/app@1.0"
        ]
    );
}

#[test]
fn an_spdx_document_claims_its_packages_by_their_purl_reference() {
    let document = spdx(&["pkg:apk/alpine/musl@1.2.5-r10"]);
    assert_eq!(claimed(&document), ["pkg:apk/alpine/musl@1.2.5-r10"]);
}

#[test]
fn a_component_without_a_purl_claims_nothing() {
    let document = serde_json::to_vec(&json!({
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "components": [{ "type": "file", "name": "README" }],
    }))
    .expect("a JSON document");
    assert_eq!(claimed(&document), Vec::<String>::new());
}

#[test]
fn a_document_that_is_neither_cyclonedx_nor_spdx_json_is_unreadable() {
    assert!(SuppliedClaims::read(b"<bom xmlns=\"http://cyclonedx.org/schema/bom/1.6\"/>").is_err());
}

#[test]
fn a_supplied_sbom_that_claims_what_was_extracted_does_not_diverge() {
    let sbom = supplied(&cyclonedx(&["pkg:npm/rxjs@7.8.1"]));
    assert_eq!(
        reconcile(&sbom, &extracted(&["pkg:npm/rxjs@7.8.1"])),
        Divergence::None
    );
}

#[test]
fn a_supplied_sbom_that_claims_less_than_was_extracted_is_a_subset_naming_what_it_left_out() {
    let sbom = supplied(&cyclonedx(&["pkg:npm/rxjs@7.8.1"]));
    let found = extracted(&["pkg:npm/rxjs@7.8.1", "pkg:npm/lodash@4.17.20"]);
    assert_eq!(
        reconcile(&sbom, &found),
        Divergence::SuppliedSubset {
            only_extracted: owned(&["pkg:npm/lodash@4.17.20"])
        }
    );
}

#[test]
fn a_supplied_sbom_that_claims_more_than_was_extracted_is_a_superset_naming_the_rest() {
    let sbom = supplied(&cyclonedx(&["pkg:npm/rxjs@7.8.1", "pkg:npm/tslib@2.6.2"]));
    assert_eq!(
        reconcile(&sbom, &extracted(&["pkg:npm/rxjs@7.8.1"])),
        Divergence::SuppliedSuperset {
            only_supplied: owned(&["pkg:npm/tslib@2.6.2"])
        }
    );
}

#[test]
fn a_supplied_sbom_that_both_omits_and_adds_is_different() {
    let sbom = supplied(&cyclonedx(&["pkg:npm/rxjs@7.8.1"]));
    assert_eq!(
        reconcile(&sbom, &extracted(&["pkg:npm/rxjs@7.8.0"])),
        Divergence::Different {
            only_extracted: owned(&["pkg:npm/rxjs@7.8.0"]),
            only_supplied: owned(&["pkg:npm/rxjs@7.8.1"]),
        }
    );
}

#[test]
fn qualifiers_do_not_make_the_same_package_diverge() {
    let sbom = supplied(&cyclonedx(&[
        "pkg:deb/debian/zlib1g@1.3?arch=amd64&distro=debian-12",
    ]));
    let found = extracted(&["pkg:deb/debian/zlib1g@1.3?arch=amd64&distro=debian-13"]);
    assert_eq!(reconcile(&sbom, &found), Divergence::None);
}
