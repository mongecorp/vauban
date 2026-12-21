use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use serde_json::{Value, json};
use vauban_provenance::domain::{ProvenanceClaim, UnreadableProvenance};
use vauban_storage::contract::Digest;

const SUBJECT: &str = "sha256:1111111111111111111111111111111111111111111111111111111111111111";
const OTHER: &str = "sha256:2222222222222222222222222222222222222222222222222222222222222222";
const BUILDER: &str = "https://github.com/actions/runner/github-hosted";
const GITHUB_WORKFLOW: &str = "https://actions.github.io/buildtypes/workflow/v1";
const DEPENDENCY: &str = "git+https://example.org/app@refs/heads/main";

fn subject() -> Digest {
    SUBJECT.parse().expect("a digest")
}

fn sha256_of(digest: &str) -> &str {
    digest.trim_start_matches("sha256:")
}

fn statement(predicate_type: &str, about: &[&str], build_definition: Value) -> Value {
    let subjects: Vec<Value> = about
        .iter()
        .map(|digest| json!({ "name": "app", "digest": { "sha256": sha256_of(digest) } }))
        .collect();
    json!({
        "_type": "https://in-toto.io/Statement/v1",
        "subject": subjects,
        "predicateType": predicate_type,
        "predicate": {
            "buildDefinition": build_definition,
            "runDetails": { "builder": { "id": BUILDER } }
        }
    })
}

fn built_elsewhere() -> Value {
    json!({ "buildType": "https://example.org/build/v1", "resolvedDependencies": [{ "uri": DEPENDENCY }] })
}

fn built_by_github_actions() -> Value {
    json!({
        "buildType": GITHUB_WORKFLOW,
        "externalParameters": { "workflow": {
            "ref": "refs/tags/v1.2.0", "repository": "https://github.com/example/app",
            "path": ".github/workflows/release.yml" } },
        "resolvedDependencies": [{ "uri": "git+https://github.com/example/other@refs/heads/main" }]
    })
}

/// A sigstore bundle as cosign attests: the statement in a DSSE envelope.
fn bundle(statement: &Value) -> Vec<u8> {
    serde_json::to_vec(&json!({
        "mediaType": "application/vnd.dev.sigstore.bundle.v0.3+json",
        "dsseEnvelope": {
            "payloadType": "application/vnd.in-toto+json",
            "payload": STANDARD.encode(serde_json::to_vec(statement).expect("a statement")),
            "signatures": []
        }
    }))
    .expect("a bundle")
}

fn provenance(about: &[&str], build_definition: Value) -> Vec<u8> {
    bundle(&statement(
        "https://slsa.dev/provenance/v1",
        about,
        build_definition,
    ))
}

#[test]
fn reads_the_builder_from_slsa_v1_provenance() {
    let claim = ProvenanceClaim::read(&provenance(&[SUBJECT], built_elsewhere()), &subject())
        .expect("a claim");

    assert_eq!(claim.builder, BUILDER);
}

#[test]
fn reads_the_source_of_a_github_actions_build_from_its_workflow() {
    let claim = ProvenanceClaim::read(
        &provenance(&[SUBJECT], built_by_github_actions()),
        &subject(),
    )
    .expect("a claim");

    assert_eq!(
        claim.source,
        "git+https://github.com/example/app@refs/tags/v1.2.0"
    );
}

#[test]
fn reads_the_source_of_another_build_from_its_first_resolved_dependency() {
    let claim = ProvenanceClaim::read(&provenance(&[SUBJECT], built_elsewhere()), &subject())
        .expect("a claim");

    assert_eq!(claim.source, DEPENDENCY);
}

#[test]
fn reads_provenance_that_names_the_artefact_among_other_subjects() {
    let read = ProvenanceClaim::read(
        &provenance(&[OTHER, SUBJECT], built_elsewhere()),
        &subject(),
    );

    assert!(read.is_ok());
}

#[test]
fn reads_nothing_from_provenance_about_another_artefact() {
    let read = ProvenanceClaim::read(&provenance(&[OTHER], built_elsewhere()), &subject());

    assert!(matches!(
        read,
        Err(UnreadableProvenance::AboutAnotherArtefact)
    ));
}

#[test]
fn reads_nothing_from_an_attestation_of_another_kind() {
    let sbom = bundle(&statement(
        "https://cyclonedx.org/bom",
        &[SUBJECT],
        built_elsewhere(),
    ));

    let read = ProvenanceClaim::read(&sbom, &subject());

    assert!(matches!(
        read,
        Err(UnreadableProvenance::NotSlsaProvenance(_))
    ));
}

#[test]
fn reads_nothing_from_a_document_that_is_no_attestation() {
    let read = ProvenanceClaim::read(b"{\"bomFormat\":\"CycloneDX\"}", &subject());

    assert!(matches!(
        read,
        Err(UnreadableProvenance::NotAnAttestation(_))
    ));
}
