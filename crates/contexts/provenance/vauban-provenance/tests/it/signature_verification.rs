//! A signature verified from the bundle attached to the artefact and a pinned trusted root alone.
//!
//! The fixtures are cosign's own keyless signature of its image, as pushed beside it, and
//! Sigstore's public trusted root.

use vauban_provenance::domain::{
    SignatureRefusal, SignatureVerdict, Signer, TrustRoot, verify_signature,
};
use vauban_storage::contract::Digest;

const BUNDLE: &[u8] = include_bytes!("../signatures/cosign-keyless.sigstore.json");
const TRUSTED_ROOT: &[u8] = include_bytes!("../signatures/trusted_root.json");
const SIGNED_IMAGE: &str =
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

/// The bundle with one field of its transparency-log entry replaced.
fn forged(path: &[&str], value: serde_json::Value) -> Vec<u8> {
    let mut bundle: serde_json::Value = serde_json::from_slice(BUNDLE).expect("the bundle is JSON");
    let mut field = &mut bundle["verificationMaterial"]["tlogEntries"][0];
    for key in &path[..path.len() - 1] {
        field = &mut field[*key];
    }
    field[path[path.len() - 1]] = value;
    serde_json::to_vec(&bundle).expect("JSON serialises")
}

#[tokio::test]
async fn verifies_a_keyless_signature_over_the_artefact_by_a_trusted_signer() {
    let verdict =
        verify_signature(BUNDLE, &image(SIGNED_IMAGE), &[cosign_release()], &root()).await;

    assert_eq!(verdict, SignatureVerdict::Verified(cosign_release()));
}

#[tokio::test]
async fn verifies_when_any_one_of_the_trusted_signers_signed() {
    let verdict = verify_signature(
        BUNDLE,
        &image(SIGNED_IMAGE),
        &[someone_else(), cosign_release()],
        &root(),
    )
    .await;

    assert_eq!(verdict, SignatureVerdict::Verified(cosign_release()));
}

#[tokio::test]
async fn refuses_a_signature_over_another_artefact() {
    let verdict =
        verify_signature(BUNDLE, &image(ANOTHER_IMAGE), &[cosign_release()], &root()).await;

    assert_eq!(
        verdict,
        SignatureVerdict::Refused(SignatureRefusal::OverAnotherArtefact)
    );
}

#[tokio::test]
async fn refuses_a_signer_the_trust_policy_does_not_name_and_names_the_signer() {
    let verdict = verify_signature(BUNDLE, &image(SIGNED_IMAGE), &[someone_else()], &root()).await;

    assert_eq!(
        verdict,
        SignatureVerdict::Refused(SignatureRefusal::UntrustedSigner(cosign_release()))
    );
}

#[tokio::test]
async fn refuses_a_bundle_whose_inclusion_proof_path_is_forged() {
    let bundle = forged(&["inclusionProof", "hashes"], serde_json::json!([]));

    let verdict =
        verify_signature(&bundle, &image(SIGNED_IMAGE), &[cosign_release()], &root()).await;

    assert_eq!(
        verdict,
        SignatureVerdict::Refused(SignatureRefusal::NotInTheLog)
    );
}

#[tokio::test]
async fn refuses_a_bundle_whose_inclusion_proof_root_is_forged() {
    let zero = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
    let bundle = forged(&["inclusionProof", "rootHash"], serde_json::json!(zero));

    let verdict =
        verify_signature(&bundle, &image(SIGNED_IMAGE), &[cosign_release()], &root()).await;

    assert_eq!(
        verdict,
        SignatureVerdict::Refused(SignatureRefusal::NotInTheLog)
    );
}

#[tokio::test]
async fn refuses_a_document_that_is_not_a_sigstore_bundle() {
    let verdict = verify_signature(
        b"{\"not\": \"a bundle\"}",
        &image(SIGNED_IMAGE),
        &[cosign_release()],
        &root(),
    )
    .await;

    assert!(matches!(
        verdict,
        SignatureVerdict::Refused(SignatureRefusal::NotABundle(_))
    ));
}
