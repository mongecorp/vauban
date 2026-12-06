//! The canonical SBOM: an artefact's recorded composition as a CycloneDX 1.6 document, the same
//! bytes for the same facts.

use serde_json::{Value, json};
use vauban_composition::contract::{
    Component, CompositionQuality, Licence, Occurrence, PartialReason, UnknownReason,
};
use vauban_composition::domain::Sbom;
use vauban_storage::contract::Digest;

const SUBJECT: &str = "sha256:5d41402abc4b2a76b9719d911017c592ae2b6c4f2a1c1b4f8e8e6d2b3a4c5d6e";
const LAYER: &str = "sha256:9c56cc51b374c3ba189210d5b6d4bf57790d351c96c47c02190ecf1e430635ab";

fn subject() -> Digest {
    SUBJECT.parse().expect("SUBJECT is a digest")
}

fn occurrence(purl: &str, namespace: Option<&str>, licence: Licence, path: &str) -> Occurrence {
    let name = purl
        .rsplit('/')
        .next()
        .and_then(|tail| tail.split('@').next());
    Occurrence {
        component: Component {
            purl: purl.to_owned(),
            purl_type: "maven".to_owned(),
            namespace: namespace.map(str::to_owned),
            name: name.unwrap_or_default().to_owned(),
            version: "1.0".to_owned(),
            licence,
            source: None,
        },
        path: path.to_owned(),
        layer: LAYER.to_owned(),
    }
}

fn zlib(path: &str) -> Occurrence {
    occurrence(
        "pkg:deb/debian/zlib1g@1.0?distro=debian-13",
        Some("debian"),
        Licence::Expression("Zlib".to_owned()),
        path,
    )
}

fn guava() -> Occurrence {
    occurrence(
        "pkg:maven/com.google.guava/guava@1.0",
        Some("com.google.guava"),
        Licence::Undetermined,
        "app/lib/guava.jar",
    )
}

fn document(quality: &CompositionQuality, occurrences: &[Occurrence]) -> Value {
    let sbom = Sbom::canonical(&subject(), 3, quality, occurrences);
    serde_json::from_slice(sbom.as_bytes()).expect("the canonical SBOM is JSON")
}

fn complete(occurrences: &[Occurrence]) -> Value {
    document(&CompositionQuality::Complete, occurrences)
}

fn vendored_schema(file: &str) -> Value {
    let path = format!("{}/tests/cyclonedx/{file}", env!("CARGO_MANIFEST_DIR"));
    let contents = std::fs::read(path).expect("the CycloneDX schemas are vendored");
    serde_json::from_slice(&contents).expect("a vendored schema is JSON")
}

/// Serves the schemas the CycloneDX schema refers to from the vendored copies.
struct VendoredSchemas;

impl jsonschema::Retrieve for VendoredSchemas {
    fn retrieve(
        &self,
        uri: &jsonschema::Uri<String>,
    ) -> Result<Value, Box<dyn std::error::Error + Send + Sync>> {
        let file = uri.path().as_str().rsplit('/').next().unwrap_or_default();
        Ok(vendored_schema(file))
    }
}

fn cyclonedx_1_6() -> jsonschema::Validator {
    jsonschema::options()
        .with_retriever(VendoredSchemas)
        .build(&vendored_schema("bom-1.6.schema.json"))
        .expect("the CycloneDX 1.6 schema compiles")
}

#[test]
fn the_canonical_sbom_validates_against_the_cyclonedx_1_6_schema() {
    let quality = CompositionQuality::Partial {
        reasons: vec![PartialReason {
            path: "var/lib/dpkg/status".to_owned(),
            detail: "stanza 2: no Version field".to_owned(),
        }],
    };
    let sbom = document(&quality, &[zlib("var/lib/dpkg/status"), guava()]);
    let errors: Vec<String> = cyclonedx_1_6()
        .iter_errors(&sbom)
        .map(|error| error.to_string())
        .collect();
    assert_eq!(errors, Vec::<String>::new());
}

#[test]
fn the_same_facts_produce_the_same_document() {
    let occurrences = [zlib("var/lib/dpkg/status"), guava()];
    let first = Sbom::canonical(&subject(), 3, &CompositionQuality::Complete, &occurrences);
    let again = Sbom::canonical(&subject(), 3, &CompositionQuality::Complete, &occurrences);
    assert_eq!(first, again);
}

#[test]
fn a_new_facts_version_gets_a_new_serial_number() {
    let occurrences = [guava()];
    let third = Sbom::canonical(&subject(), 3, &CompositionQuality::Complete, &occurrences);
    let fourth = Sbom::canonical(&subject(), 4, &CompositionQuality::Complete, &occurrences);
    let serial = |sbom: &Sbom| {
        serde_json::from_slice::<Value>(sbom.as_bytes()).expect("JSON")["serialNumber"].clone()
    };
    assert_ne!(serial(&third), serial(&fourth));
}

#[test]
fn the_serial_number_is_a_uuid_urn() {
    let serial = complete(&[guava()])["serialNumber"]
        .as_str()
        .map(str::to_owned);
    assert!(serial.is_some_and(|serial| serial.starts_with("urn:uuid:")));
}

#[test]
fn the_subject_is_the_container_the_sbom_describes() {
    let metadata = &complete(&[guava()])["metadata"]["component"];
    assert_eq!(
        metadata,
        &json!({ "type": "container", "bom-ref": SUBJECT, "name": SUBJECT })
    );
}

#[test]
fn a_component_found_at_two_paths_is_listed_once_with_both() {
    let sbom = complete(&[zlib("var/lib/dpkg/status"), zlib("usr/lib/x/status")]);
    let components = sbom["components"].as_array().expect("a component list");
    assert_eq!(components.len(), 1);
    assert_eq!(
        components[0]["evidence"]["occurrences"],
        json!([{ "location": "usr/lib/x/status" }, { "location": "var/lib/dpkg/status" }])
    );
}

#[test]
fn a_component_is_identified_by_its_purl() {
    let component = &complete(&[guava()])["components"][0];
    assert_eq!(
        (
            &component["bom-ref"],
            &component["purl"],
            &component["group"],
            &component["name"],
            &component["version"]
        ),
        (
            &json!("pkg:maven/com.google.guava/guava@1.0"),
            &json!("pkg:maven/com.google.guava/guava@1.0"),
            &json!("com.google.guava"),
            &json!("guava"),
            &json!("1.0")
        )
    );
}

#[test]
fn a_determined_licence_is_carried_as_its_spdx_expression() {
    let component = &complete(&[zlib("var/lib/dpkg/status")])["components"][0];
    assert_eq!(component["licenses"], json!([{ "expression": "Zlib" }]));
}

#[test]
fn an_undetermined_licence_claims_no_licence() {
    let component = &complete(&[guava()])["components"][0];
    assert_eq!(component.get("licenses"), None);
}

#[test]
fn a_complete_composition_is_a_complete_aggregate() {
    let sbom = complete(&[guava()]);
    assert_eq!(
        sbom["compositions"],
        json!([{ "aggregate": "complete", "assemblies": [SUBJECT] }])
    );
}

#[test]
fn a_partial_composition_is_an_incomplete_aggregate() {
    let quality = CompositionQuality::Partial { reasons: vec![] };
    let sbom = document(&quality, &[guava()]);
    assert_eq!(sbom["compositions"][0]["aggregate"], "incomplete");
}

#[test]
fn an_unknown_composition_is_an_unknown_aggregate_with_no_components() {
    let quality = CompositionQuality::Unknown {
        reason: UnknownReason::NoPackageDatabase,
    };
    let sbom = document(&quality, &[]);
    assert_eq!(
        (&sbom["compositions"][0]["aggregate"], &sbom["components"]),
        (&json!("unknown"), &json!([]))
    );
}
