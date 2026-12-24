//! A claimed component is written as one Vauban read itself.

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

fn cyclonedx_claiming(purl: &str) -> Value {
    json!({
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "components": [{ "type": "library", "name": "claimed", "purl": purl }],
    })
}

fn spdx_claiming(purl: &str) -> Value {
    json!({
        "spdxVersion": "SPDX-2.3",
        "packages": [{
            "name": "claimed",
            "externalRefs": [{
                "referenceCategory": "PACKAGE-MANAGER",
                "referenceType": "purl",
                "referenceLocator": purl,
            }],
        }],
    })
}

#[test]
fn a_claimed_component_is_written_as_one_vauban_read_itself() {
    assert_eq!(
        claimed(&cyclonedx_claiming("pkg:npm/left\u{202e}pad\u{7}@1.3.0")),
        vec!["pkg:npm/left%E2%80%AEpad%07@1.3.0"]
    );
}

#[test]
fn a_component_an_spdx_document_claims_is_too() {
    assert_eq!(
        claimed(&spdx_claiming("pkg:npm/caf\u{e9} au lait@1.0.0")),
        vec!["pkg:npm/caf%C3%A9%20au%20lait@1.0.0"]
    );
}

#[test]
fn one_already_written_so_is_kept_as_it_is() {
    assert_eq!(
        claimed(&cyclonedx_claiming(
            "pkg:npm/%40angular/core@17.0.0?arch=x86_64"
        )),
        vec!["pkg:npm/%40angular/core@17.0.0?arch=x86_64"]
    );
}
