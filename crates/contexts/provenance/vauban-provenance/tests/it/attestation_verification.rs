//! An in-toto attestation verified from the bundle attached to the artefact and a pinned trusted
//! root alone, and bound to the artefact by its subject's digest.
//!
//! The fixture is cosign's own keyless bundle over its image: a DSSE envelope holding an in-toto
//! statement whose predicate the attestation verifier does not read.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use vauban_provenance::domain::{Attestation, AttestationVerdict, SignatureRefusal, Signer};
use vauban_provenance::infrastructure::{TrustRoot, verify_attestation};
use vauban_storage::contract::Digest;

const BUNDLE: &[u8] = include_bytes!("../signatures/cosign-keyless.sigstore.json");
const TRUSTED_ROOT: &[u8] = include_bytes!("../signatures/trusted_root.json");
const ATTESTED_IMAGE: &str =
    "sha256:c0a27beac000421ab241a3e6e5a26e2abf4a1b33b984303f32712903a120b9d5";
const ANOTHER_IMAGE: &str =
    "sha256:0000000000000000000000000000000000000000000000000000000000000000";

fn cosign_release() -> Signer {
    Signer {
        identity: "keyless@projectsigstore.iam.gserviceaccount.com".to_owned(),
        issuer: "https://accounts.google.com".to_owned(),
    }
}

fn someone_else() -> Signer {
    Signer {
        identity: "release@example.com".to_owned(),
        issuer: "https://accounts.google.com".to_owned(),
    }
}

fn root() -> TrustRoot {
    TrustRoot::from_json(TRUSTED_ROOT).expect("Sigstore's trusted root parses")
}

fn image(digest: &str) -> Digest {
    digest.parse().expect("a digest")
}

/// The in-toto statement the bundle's envelope carries, as signed.
fn signed_statement() -> Vec<u8> {
    let bundle: serde_json::Value = serde_json::from_slice(BUNDLE).expect("the bundle is JSON");
    let payload = bundle["dsseEnvelope"]["payload"]
        .as_str()
        .expect("the envelope carries a payload");
    STANDARD.decode(payload).expect("the payload is base64")
}

#[tokio::test]
async fn verifies_an_attestation_signed_by_a_trusted_signer_offline() {
    let verdict =
        verify_attestation(BUNDLE, &image(ATTESTED_IMAGE), &[cosign_release()], &root()).await;

    assert!(matches!(
        verdict,
        AttestationVerdict::Verified(Attestation { signer, .. }) if signer == cosign_release()
    ));
}

#[tokio::test]
async fn keeps_a_predicate_it_does_not_read_as_signed_unread() {
    let verdict =
        verify_attestation(BUNDLE, &image(ATTESTED_IMAGE), &[cosign_release()], &root()).await;

    assert_eq!(
        verdict,
        AttestationVerdict::Verified(Attestation {
            signer: cosign_release(),
            predicate_type: "https://sigstore.dev/cosign/sign/v1".to_owned(),
            statement: signed_statement(),
        })
    );
}

#[tokio::test]
async fn refuses_an_attestation_about_another_subject_naming_the_subject() {
    let verdict =
        verify_attestation(BUNDLE, &image(ANOTHER_IMAGE), &[cosign_release()], &root()).await;

    assert_eq!(
        verdict,
        AttestationVerdict::Refused(SignatureRefusal::OverAnotherArtefact(vec![
            ATTESTED_IMAGE.to_owned()
        ]))
    );
}

#[tokio::test]
async fn refuses_an_attestation_signed_by_a_signer_the_trust_policy_does_not_name() {
    let verdict =
        verify_attestation(BUNDLE, &image(ATTESTED_IMAGE), &[someone_else()], &root()).await;

    assert_eq!(
        verdict,
        AttestationVerdict::Refused(SignatureRefusal::UntrustedSigner(cosign_release()))
    );
}

#[tokio::test]
async fn refuses_a_bundle_that_carries_no_in_toto_statement() {
    let mut bundle: serde_json::Value = serde_json::from_slice(BUNDLE).expect("the bundle is JSON");
    bundle["dsseEnvelope"]["payloadType"] = serde_json::json!("text/plain");
    let bundle = serde_json::to_vec(&bundle).expect("JSON serialises");

    let verdict = verify_attestation(
        &bundle,
        &image(ATTESTED_IMAGE),
        &[cosign_release()],
        &root(),
    )
    .await;

    assert_eq!(
        verdict,
        AttestationVerdict::Refused(SignatureRefusal::NotAnAttestation)
    );
}

#[tokio::test]
async fn refuses_an_attestation_whose_statement_was_given_another_subject_after_signing() {
    let mut statement: serde_json::Value =
        serde_json::from_slice(&signed_statement()).expect("the statement is JSON");
    statement["subject"]
        .as_array_mut()
        .expect("the statement names its subjects")
        .push(
            serde_json::json!({ "name": "another", "digest": { "sha256": &ANOTHER_IMAGE[7..] } }),
        );
    let mut bundle: serde_json::Value = serde_json::from_slice(BUNDLE).expect("the bundle is JSON");
    bundle["dsseEnvelope"]["payload"] = serde_json::json!(
        STANDARD.encode(serde_json::to_vec(&statement).expect("JSON serialises"))
    );
    let bundle = serde_json::to_vec(&bundle).expect("JSON serialises");

    let verdict =
        verify_attestation(&bundle, &image(ANOTHER_IMAGE), &[cosign_release()], &root()).await;

    assert!(matches!(
        verdict,
        AttestationVerdict::Refused(SignatureRefusal::Invalid(_))
    ));
}
