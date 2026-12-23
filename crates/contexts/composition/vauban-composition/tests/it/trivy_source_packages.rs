//! An SBOM made by Trivy states, beside a Debian or Alpine package's purl, the source package it
//! was built from: a claim whose purl names none takes that one, as an `upstream` qualifier.

use serde_json::{Value, json};
use vauban_composition::domain::SuppliedClaims;

fn claimed(document: &Value) -> Vec<String> {
    let bytes = serde_json::to_vec(document).expect("a JSON document");
    SuppliedClaims::read(&bytes)
        .expect("a readable supplied SBOM")
        .purls()
        .map(str::to_owned)
        .collect()
}

fn cyclonedx(purl: &str, source: &str) -> Value {
    json!({
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "components": [{
            "type": "library",
            "name": "x",
            "purl": purl,
            "properties": [
                { "name": "aquasecurity:trivy:SrcName", "value": source },
                { "name": "aquasecurity:trivy:SrcVersion", "value": "2.36" },
            ],
        }],
    })
}

fn spdx(purl: &str, source_info: &str) -> Value {
    json!({
        "spdxVersion": "SPDX-2.3",
        "SPDXID": "SPDXRef-DOCUMENT",
        "packages": [{
            "name": "x",
            "SPDXID": "SPDXRef-x",
            "sourceInfo": source_info,
            "externalRefs": [{
                "referenceCategory": "PACKAGE-MANAGER",
                "referenceType": "purl",
                "referenceLocator": purl,
            }],
        }],
    })
}

fn fixture(name: &str) -> Value {
    let path = format!("{}/tests/trivy/{name}", env!("CARGO_MANIFEST_DIR"));
    let text = std::fs::read_to_string(&path).expect("a fixture Trivy made");
    serde_json::from_str(&text).expect("a JSON document")
}

#[test]
fn a_cyclonedx_claim_takes_the_source_package_trivy_states() {
    let document = cyclonedx(
        "pkg:deb/debian/libc6@2.36-9?arch=amd64&distro=debian-12",
        "glibc",
    );

    assert_eq!(
        claimed(&document),
        ["pkg:deb/debian/libc6@2.36-9?arch=amd64&distro=debian-12&upstream=glibc"]
    );
}

#[test]
fn a_claim_whose_purl_has_no_qualifier_takes_the_source_package_as_its_first() {
    let document = cyclonedx("pkg:apk/alpine/libcrypto3@3.3.7-r0", "openssl");

    assert_eq!(
        claimed(&document),
        ["pkg:apk/alpine/libcrypto3@3.3.7-r0?upstream=openssl"]
    );
}

#[test]
fn a_source_package_the_purl_names_itself_is_kept_as_it_is() {
    let purl = "pkg:deb/debian/libc6@2.36-9?arch=amd64&upstream=eglibc";

    assert_eq!(claimed(&cyclonedx(purl, "glibc")), [purl]);
}

#[test]
fn the_source_package_is_percent_encoded_in_the_purl() {
    let document = cyclonedx("pkg:deb/debian/libstdc%2B%2B6@12.2.0-14", "gcc 12+x");

    assert_eq!(
        claimed(&document),
        ["pkg:deb/debian/libstdc%2B%2B6@12.2.0-14?upstream=gcc%2012%2Bx"]
    );
}

#[test]
fn an_spdx_claim_takes_the_source_package_its_source_info_names() {
    let document = spdx(
        "pkg:apk/alpine/libssl3@3.3.7-r0?arch=x86_64",
        "built package from: openssl 3.3.7-r0",
    );

    assert_eq!(
        claimed(&document),
        ["pkg:apk/alpine/libssl3@3.3.7-r0?arch=x86_64&upstream=openssl"]
    );
}

#[test]
fn an_spdx_source_info_of_another_form_adds_nothing() {
    let purl = "pkg:apk/alpine/libssl3@3.3.7-r0?arch=x86_64";

    assert_eq!(
        claimed(&spdx(purl, "acquired package info from installed APK DB")),
        [purl]
    );
}

#[test]
fn a_component_from_another_tool_reads_as_before() {
    let document = json!({
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "components": [{
            "type": "library",
            "name": "x",
            "purl": "pkg:npm/left-pad@1.3.0",
            "properties": [{ "name": "syft:package:type", "value": "npm" }],
        }],
    });

    assert_eq!(claimed(&document), ["pkg:npm/left-pad@1.3.0"]);
}

#[test]
fn a_debian_sbom_trivy_made_claims_each_package_with_its_source() {
    let claimed: Vec<String> = ["debian.cdx.json", "debian.spdx.json"]
        .iter()
        .flat_map(|name| claimed(&fixture(name)))
        .collect();

    assert_eq!(
        claimed,
        [
            "pkg:deb/debian/libc6@2.36-9%2Bdeb12u15?arch=amd64&distro=debian-12.15&upstream=glibc",
            "pkg:deb/debian/zlib1g@1.2.13.dfsg-1%2Bdeb12u1?arch=amd64&distro=debian-12.15&epoch=1&upstream=zlib",
            "pkg:deb/debian/libc6@2.36-9%2Bdeb12u15?arch=amd64&distro=debian-12.15&upstream=glibc",
            "pkg:deb/debian/zlib1g@1.2.13.dfsg-1%2Bdeb12u1?arch=amd64&distro=debian-12.15&epoch=1&upstream=zlib",
        ]
    );
}

#[test]
fn an_alpine_sbom_trivy_made_claims_each_package_with_its_source() {
    let claimed: Vec<String> = ["alpine.cdx.json", "alpine.spdx.json"]
        .iter()
        .flat_map(|name| claimed(&fixture(name)))
        .collect();

    assert_eq!(
        claimed,
        [
            "pkg:apk/alpine/libcrypto3@3.3.7-r0?arch=x86_64&distro=3.20.10&upstream=openssl",
            "pkg:apk/alpine/libssl3@3.3.7-r0?arch=x86_64&distro=3.20.10&upstream=openssl",
            "pkg:apk/alpine/libcrypto3@3.3.7-r0?arch=x86_64&distro=3.20.10&upstream=openssl",
            "pkg:apk/alpine/libssl3@3.3.7-r0?arch=x86_64&distro=3.20.10&upstream=openssl",
        ]
    );
}
