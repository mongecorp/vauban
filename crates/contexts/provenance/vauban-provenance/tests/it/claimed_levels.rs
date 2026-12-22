//! What a SLSA verification summary states about the artefact it is attached to.

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use serde_json::{Value, json};
use vauban_provenance::domain::LevelsClaim;
use vauban_storage::contract::Digest;

const SUBJECT: &str = "sha256:2222222222222222222222222222222222222222222222222222222222222222";
const ANOTHER: &str = "sha256:3333333333333333333333333333333333333333333333333333333333333333";
const VERIFIER: &str = "https://example.org/verifier";

fn subject() -> Digest {
    SUBJECT.parse().expect("a digest")
}

fn passed(levels: Value) -> Value {
    json!({
        "verifier": { "id": VERIFIER },
        "resourceUri": "oci://example.org/app",
        "verificationResult": "PASSED",
        "verifiedLevels": levels
    })
}

fn summary(about: &str, predicate_type: &str, predicate: Value) -> Vec<u8> {
    let statement = json!({
        "_type": "https://in-toto.io/Statement/v1",
        "subject": [{ "digest": { "sha256": about.trim_start_matches("sha256:") } }],
        "predicateType": predicate_type,
        "predicate": predicate
    });
    bundle(&statement.to_string())
}

fn bundle(statement: &str) -> Vec<u8> {
    serde_json::to_vec(&json!({
        "dsseEnvelope": {
            "payloadType": "application/vnd.in-toto+json",
            "payload": STANDARD.encode(statement)
        }
    }))
    .expect("a bundle")
}

fn read(predicate: Value) -> Option<LevelsClaim> {
    LevelsClaim::read(
        &summary(
            SUBJECT,
            "https://slsa.dev/verification_summary/v1",
            predicate,
        ),
        &subject(),
    )
    .ok()
}

#[test]
fn reads_the_levels_a_summary_states_and_who_issued_it() {
    assert_eq!(
        read(passed(json!(["SLSA_BUILD_LEVEL_3", "SLSA_SOURCE_LEVEL_2"]))),
        Some(LevelsClaim {
            verifier: VERIFIER.to_owned(),
            levels: vec![
                "SLSA_BUILD_LEVEL_3".to_owned(),
                "SLSA_SOURCE_LEVEL_2".to_owned()
            ],
        })
    );
}

#[test]
fn reads_a_level_it_does_not_know_as_the_summary_spells_it() {
    let claim = read(passed(json!(["EXAMPLE_LEVEL_9"]))).expect("a claim");

    assert_eq!(claim.levels, ["EXAMPLE_LEVEL_9"]);
}

#[test]
fn reads_no_level_from_a_summary_whose_verification_did_not_pass() {
    let mut failed = passed(json!(["SLSA_BUILD_LEVEL_3"]));
    failed["verificationResult"] = json!("FAILED");

    assert_eq!(read(failed), None);
}

#[test]
fn reads_no_level_from_a_summary_that_states_none() {
    assert_eq!(read(passed(json!([]))), None);
}

#[test]
fn reads_no_level_from_a_summary_with_one_it_cannot_read() {
    assert_eq!(read(passed(json!(["SLSA_BUILD_LEVEL_3", 3]))), None);
}

#[test]
fn reads_no_level_from_a_summary_that_names_no_verifier() {
    let mut anonymous = passed(json!(["SLSA_BUILD_LEVEL_3"]));
    anonymous["verifier"] = json!({});

    assert_eq!(read(anonymous), None);
}

#[test]
fn reads_no_level_from_a_summary_about_another_artefact() {
    let bundle = summary(
        ANOTHER,
        "https://slsa.dev/verification_summary/v1",
        passed(json!(["SLSA_BUILD_LEVEL_3"])),
    );

    assert!(LevelsClaim::read(&bundle, &subject()).is_err());
}

#[test]
fn infers_no_level_from_a_provenance() {
    let bundle = summary(
        SUBJECT,
        "https://slsa.dev/provenance/v1",
        passed(json!(["SLSA_BUILD_LEVEL_3"])),
    );

    assert!(LevelsClaim::read(&bundle, &subject()).is_err());
}

#[test]
fn reads_no_level_from_a_summary_that_states_its_result_twice() {
    let statement = json!({
        "_type": "https://in-toto.io/Statement/v1",
        "subject": [{ "digest": { "sha256": SUBJECT.trim_start_matches("sha256:") } }],
        "predicateType": "https://slsa.dev/verification_summary/v1",
        "predicate": passed(json!(["SLSA_BUILD_LEVEL_3"]))
    })
    .to_string()
    .replace(
        r#""verificationResult""#,
        r#""verificationResult":"FAILED","verificationResult""#,
    );

    assert!(LevelsClaim::read(&bundle(&statement), &subject()).is_err());
}
