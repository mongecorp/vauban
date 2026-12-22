//! A signature cosign 2 stored under its image's tag, verified from the layer's annotations, its
//! signed payload and a pinned trusted root alone, on the log's signed promise.
//!
//! The fixture is cosign's own v2.4.1 release, as cosign 2 signed it: a layer signed with a key,
//! then a keyless one, both over the same payload.

use serde_json::Value;
use vauban_provenance::domain::{Assurance, SignatureRefusal, Signer};
use vauban_provenance::infrastructure::{TrustRoot, signed_layers, verify_tag_signature};
use vauban_storage::contract::Digest;

const TRUSTED_ROOT: &[u8] = include_bytes!("../signatures/trusted_root.json");
const SIGNATURES: &[u8] = include_bytes!("../signatures/cosign2-tag-signature.manifest.json");
const PAYLOAD: &[u8] = include_bytes!("../signatures/cosign2-tag-signature.payload.json");
const SIGNED_IMAGE: &str =
    "sha256:b03690aa52bfe94054187142fba24dc54137650682810633901767d8a3e15b31";
const ANOTHER_IMAGE: &str =
    "sha256:0000000000000000000000000000000000000000000000000000000000000000";
/// A log of the trusted root that began after the release was signed.
const A_LATER_LOG: &str = "cf1199155bddd051268d1f16ac5c0c75c009f6fb5a63f4177f8e18d7051e3fa0";
const KEYED: usize = 0;
const KEYLESS: usize = 1;

fn root() -> TrustRoot {
    TrustRoot::from_json(TRUSTED_ROOT).expect("Sigstore's trusted root parses")
}

fn image(digest: &str) -> Digest {
    digest.parse().expect("a digest")
}

/// The release's signatures, the keyless layer's annotations changed by `change`.
fn with_keyless_annotations(change: impl FnOnce(&mut Value)) -> Vec<u8> {
    let mut manifest: Value = serde_json::from_slice(SIGNATURES).expect("a JSON manifest");
    change(&mut manifest["layers"][KEYLESS]["annotations"]);
    serde_json::to_vec(&manifest).expect("a JSON manifest")
}

/// The log entry cosign 2 annotated the keyless layer with, one field of its payload replaced.
fn with_entry(field: &str, value: Value) -> Vec<u8> {
    with_keyless_annotations(|annotations| {
        let entry = annotations["dev.sigstore.cosign/bundle"]
            .as_str()
            .expect("the entry annotation");
        let mut entry: Value = serde_json::from_str(entry).expect("the entry is JSON");
        entry["Payload"][field] = value;
        annotations["dev.sigstore.cosign/bundle"] = Value::String(entry.to_string());
    })
}

async fn verified(
    manifest: &[u8],
    layer: usize,
    signed: &str,
) -> Result<(Signer, Assurance), SignatureRefusal> {
    let layers = signed_layers(manifest).expect("a manifest of cosign signatures");
    verify_tag_signature(&layers[layer], PAYLOAD, &image(signed), &root())
        .await
        .map(|verified| (verified.signer, verified.assurance))
}

#[tokio::test]
async fn verifies_a_keyless_signature_on_the_log_s_signed_promise() {
    let verified = verified(SIGNATURES, KEYLESS, SIGNED_IMAGE).await;

    assert_eq!(
        verified,
        Ok((
            Signer {
                identity: "keyless@projectsigstore.iam.gserviceaccount.com".to_owned(),
                issuer: "https://accounts.google.com".to_owned(),
            },
            Assurance::SignedPromise
        ))
    );
}

#[tokio::test]
async fn refuses_a_signature_made_with_a_key_as_such() {
    let verified = verified(SIGNATURES, KEYED, SIGNED_IMAGE).await;

    assert_eq!(verified, Err(SignatureRefusal::SignedWithAKey));
}

#[tokio::test]
async fn refuses_a_signature_whose_payload_names_another_image() {
    let verified = verified(SIGNATURES, KEYLESS, ANOTHER_IMAGE).await;

    assert_eq!(
        verified,
        Err(SignatureRefusal::OverAnotherArtefact(vec![
            SIGNED_IMAGE.to_owned()
        ]))
    );
}

#[tokio::test]
async fn refuses_a_signature_whose_promise_vouches_for_an_entry_recording_another_signature() {
    let manifest: Value = serde_json::from_slice(SIGNATURES).expect("a JSON manifest");
    let others = manifest["layers"][KEYED]["annotations"]["dev.sigstore.cosign/bundle"].clone();
    let swapped = with_keyless_annotations(|annotations| {
        annotations["dev.sigstore.cosign/bundle"] = others;
    });

    let verified = verified(&swapped, KEYLESS, SIGNED_IMAGE).await;

    assert!(
        matches!(&verified, Err(SignatureRefusal::Invalid(reason)) if reason.contains("transparency")),
        "{verified:?}"
    );
}

#[tokio::test]
async fn refuses_a_signature_whose_promise_names_a_log_not_in_force_when_it_was_made() {
    let forged = with_entry("logID", Value::String(A_LATER_LOG.to_owned()));

    let verified = verified(&forged, KEYLESS, SIGNED_IMAGE).await;

    assert_eq!(verified, Err(SignatureRefusal::NotInTheLog));
}

#[tokio::test]
async fn refuses_a_signature_whose_promise_is_for_another_time() {
    let forged = with_entry("integratedTime", Value::from(1_727_977_614_i64 + 1));

    let verified = verified(&forged, KEYLESS, SIGNED_IMAGE).await;

    assert_eq!(verified, Err(SignatureRefusal::NotInTheLog));
}
