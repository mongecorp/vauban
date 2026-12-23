//! A signature made with a key, verified against a public key a trust declares, with no network.
//!
//! The fixtures are cosign's own v2.4.1 release, which cosign 2 signed under its tag with cosign's
//! release key, and an image cosign 3 signed with a key of its own, attached as a bundle.

use vauban_provenance::domain::{SignatureRefusal, SignatureVerdict};
use vauban_provenance::infrastructure::{
    TrustRoot, bundle_is_signed_with, signed_layers, tag_signature_is_signed_with, verify_signature,
};
use vauban_storage::contract::Digest;

const TAG_SIGNATURES: &[u8] = include_bytes!("../signatures/cosign2-tag-signature.manifest.json");
const TAG_PAYLOAD: &[u8] = include_bytes!("../signatures/cosign2-tag-signature.payload.json");
const RELEASE_KEY: &str = include_str!("../signatures/cosign-release.pub");
const KEYED_BUNDLE: &[u8] = include_bytes!("../signatures/cosign3-keyed.sigstore.json");
const BUNDLE_KEY: &str = include_str!("../signatures/cosign3-keyed.pub");
const TRUSTED_ROOT: &[u8] = include_bytes!("../signatures/trusted_root.json");
const TAGGED_IMAGE: &str =
    "sha256:b03690aa52bfe94054187142fba24dc54137650682810633901767d8a3e15b31";
const BUNDLED_IMAGE: &str =
    "sha256:7fa555fb8a3a271fef40686959029690d3d41b6a48c2d23106d69784d4aeb48c";
const ANOTHER_IMAGE: &str =
    "sha256:0000000000000000000000000000000000000000000000000000000000000000";
const KEYED: usize = 0;
const KEYLESS: usize = 1;

fn image(digest: &str) -> Digest {
    digest.parse().expect("a digest")
}

fn tag_signed_with(layer: usize, signed: &str, key: &str) -> bool {
    let layers = signed_layers(TAG_SIGNATURES).expect("a manifest of cosign signatures");
    tag_signature_is_signed_with(&layers[layer], TAG_PAYLOAD, &image(signed), key)
}

#[test]
fn verifies_a_signature_cosign_2_stored_under_a_tag_with_the_key_that_made_it() {
    assert!(tag_signed_with(KEYED, TAGGED_IMAGE, RELEASE_KEY));
}

#[test]
fn does_not_verify_a_signature_stored_under_a_tag_with_another_key() {
    assert!(!tag_signed_with(KEYED, TAGGED_IMAGE, BUNDLE_KEY));
}

#[test]
fn does_not_verify_a_keyless_signature_stored_under_a_tag_with_any_key() {
    assert!(!tag_signed_with(KEYLESS, TAGGED_IMAGE, RELEASE_KEY));
}

#[test]
fn does_not_verify_a_signature_under_a_tag_whose_payload_names_another_image() {
    assert!(!tag_signed_with(KEYED, ANOTHER_IMAGE, RELEASE_KEY));
}

#[test]
fn verifies_a_bundle_cosign_3_attached_with_the_key_that_made_it() {
    assert!(bundle_is_signed_with(
        KEYED_BUNDLE,
        &image(BUNDLED_IMAGE),
        BUNDLE_KEY
    ));
}

#[test]
fn does_not_verify_an_attached_bundle_with_another_key() {
    assert!(!bundle_is_signed_with(
        KEYED_BUNDLE,
        &image(BUNDLED_IMAGE),
        RELEASE_KEY
    ));
}

#[test]
fn does_not_verify_an_attached_bundle_over_another_image() {
    assert!(!bundle_is_signed_with(
        KEYED_BUNDLE,
        &image(ANOTHER_IMAGE),
        BUNDLE_KEY
    ));
}

#[tokio::test]
async fn refuses_a_bundle_signed_with_a_key_as_such_against_the_trusted_root() {
    let root = TrustRoot::from_json(TRUSTED_ROOT).expect("Sigstore's trusted root parses");

    let verdict = verify_signature(KEYED_BUNDLE, &image(BUNDLED_IMAGE), &[], &root).await;

    assert_eq!(
        verdict,
        SignatureVerdict::Refused(SignatureRefusal::SignedWithAKey)
    );
}
