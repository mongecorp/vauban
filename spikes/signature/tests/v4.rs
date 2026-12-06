//! V4 (SAD §10): does `sigstore-rs` verify an attached Sigstore bundle fully offline, inclusion
//! proof included? Run with egress blocked: `just spike-signature`.
//!
//! The fixture is npm's provenance bundle for `sigstore@5.0.0`, pinned with Sigstore's
//! `trusted_root.json`, both from sigstore-rs's own test data (Apache-2.0).

use sigstore::bundle::Bundle;
use sigstore::bundle::verify::{ArtifactDigest, Verifier, policy::Identity};
use sigstore::crypto::CosignVerificationKey;
use sigstore::rekor::models::InclusionProof;
use sigstore::trust::TrustRoot;
use sigstore::trust::sigstore::SigstoreTrustRoot;

const BUNDLE: &str = include_str!("data/npm_slsa_bundle_v03.json");
const TRUSTED_ROOT: &str = include_str!("data/sigstore_trusted_root.json");
const TARBALL_SHA512: &str = "849a897e81bf7b8a8541a6ae40bd3473a27a16b1cb0462ad905bd6dc96d34881053a12eb4a375233f81677fc9439f628fe0b0445e8535c60b5559597fbd5f80e";
const IDENTITY: &str =
    "https://github.com/sigstore/sigstore-js/.github/workflows/release.yml@refs/heads/main";
const ISSUER: &str = "https://token.actions.githubusercontent.com";

fn trust_root() -> SigstoreTrustRoot {
    SigstoreTrustRoot::from_trusted_root_json_unchecked(TRUSTED_ROOT.as_bytes())
        .expect("the pinned trusted root parses")
}

fn verifier() -> Verifier {
    Verifier::new(Default::default(), trust_root()).expect("a verifier over the pinned root")
}

fn bundle() -> serde_json::Value {
    serde_json::from_str(BUNDLE).expect("the fixture is JSON")
}

fn parsed(bundle: serde_json::Value) -> Bundle {
    serde_json::from_value(bundle).expect("the fixture is a bundle")
}

fn tarball() -> ArtifactDigest {
    let bytes: [u8; 64] = hex::decode(TARBALL_SHA512)
        .expect("hex")
        .try_into()
        .expect("64 bytes");
    ArtifactDigest::Sha512(bytes)
}

async fn verified(bundle: serde_json::Value, digest: ArtifactDigest, identity: &str) -> bool {
    let policy = Identity::new(identity, ISSUER);
    verifier()
        .verify_digest_with(digest, parsed(bundle), &policy, true)
        .await
        .is_ok()
}

fn tampered(path: &[&str], value: serde_json::Value) -> serde_json::Value {
    let mut bundle = bundle();
    let mut field = &mut bundle["verificationMaterial"]["tlogEntries"][0];
    for key in &path[..path.len() - 1] {
        field = &mut field[*key];
    }
    field[path[path.len() - 1]] = value;
    bundle
}

/// The inclusion proof the bundle carries, checked against Rekor's key from the trusted root:
/// checkpoint signature, checkpoint against root and size, and the Merkle path from the leaf.
fn inclusion_proven(bundle: serde_json::Value) -> bool {
    let entry = &bundle["verificationMaterial"]["tlogEntries"][0];
    let proof = &entry["inclusionProof"];
    let decoded = |value: &serde_json::Value| -> [u8; 32] {
        let text = value.as_str().expect("base64");
        let bytes = base64_decode(text);
        bytes.try_into().expect("32 bytes")
    };
    let Ok(checkpoint) = serde_json::from_value(proof["checkpoint"]["envelope"].clone()) else {
        return false;
    };
    let inclusion = InclusionProof::new(
        proof["logIndex"].as_str().expect("index").parse().expect("number"),
        decoded(&proof["rootHash"]),
        proof["treeSize"].as_str().expect("size").parse().expect("number"),
        proof["hashes"]
            .as_array()
            .expect("hashes")
            .iter()
            .map(decoded)
            .collect(),
        Some(checkpoint),
    );
    let body = base64_decode(entry["canonicalizedBody"].as_str().expect("body"));
    let root = trust_root();
    let keys = root.rekor_keys().expect("Rekor keys in the trusted root");
    keys.values().any(|der| {
        CosignVerificationKey::try_from_der(der)
            .is_ok_and(|key| inclusion.verify(&body, &key).is_ok())
    })
}

fn base64_decode(text: &str) -> Vec<u8> {
    use base64::Engine as _;
    base64::engine::general_purpose::STANDARD
        .decode(text)
        .expect("standard base64")
}

#[tokio::test]
async fn an_untampered_bundle_verifies_offline_against_the_pinned_root() {
    assert!(verified(bundle(), tarball(), IDENTITY).await);
}

#[tokio::test]
async fn a_bundle_over_another_digest_fails() {
    assert!(!verified(bundle(), ArtifactDigest::Sha512([0; 64]), IDENTITY).await);
}

#[tokio::test]
async fn a_bundle_signed_by_another_identity_fails() {
    let other = "https://github.com/someone/else/.github/workflows/release.yml@refs/heads/main";
    assert!(!verified(bundle(), tarball(), other).await);
}

#[tokio::test]
async fn gap_the_verifier_accepts_a_forged_inclusion_proof_path() {
    let forged = tampered(&["inclusionProof", "hashes"], serde_json::json!([]));
    assert!(verified(forged, tarball(), IDENTITY).await);
}

#[tokio::test]
async fn gap_the_verifier_accepts_a_forged_root_hash() {
    let zero = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
    let forged = tampered(&["inclusionProof", "rootHash"], serde_json::json!(zero));
    assert!(verified(forged, tarball(), IDENTITY).await);
}

#[tokio::test]
async fn gap_the_verifier_accepts_a_forged_signed_entry_timestamp() {
    let forged = tampered(
        &["inclusionPromise", "signedEntryTimestamp"],
        serde_json::json!("AAAA"),
    );
    assert!(verified(forged, tarball(), IDENTITY).await);
}

#[test]
fn closing_the_gap_the_genuine_inclusion_proof_holds_against_rekors_key() {
    assert!(inclusion_proven(bundle()));
}

#[test]
fn closing_the_gap_a_forged_inclusion_proof_path_is_refused() {
    let forged = tampered(&["inclusionProof", "hashes"], serde_json::json!([]));
    assert!(!inclusion_proven(forged));
}

#[test]
fn closing_the_gap_a_forged_root_hash_is_refused() {
    let zero = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
    let forged = tampered(&["inclusionProof", "rootHash"], serde_json::json!(zero));
    assert!(!inclusion_proven(forged));
}
