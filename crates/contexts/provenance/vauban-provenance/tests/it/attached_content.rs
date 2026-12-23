//! What a manifest holds, read layer by layer: only signatures or attestations, each one whole
//! document about one image, or anything else.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use serde_json::json;
use vauban_provenance::domain::{AttachedContent, MOST_ATTACHED_LAYERS};
use vauban_storage::contract::Digest;

fn image(fill: char) -> Digest {
    format!("sha256:{}", fill.to_string().repeat(64))
        .parse()
        .expect("a digest")
}

fn signature_of(image: &Digest) -> Option<Vec<u8>> {
    Some(
        json!({
            "critical": {
                "identity": { "docker-reference": "registry.example/app" },
                "image": { "docker-manifest-digest": image.to_string() },
                "type": "cosign container image signature",
            },
            "optional": null,
        })
        .to_string()
        .into_bytes(),
    )
}

fn bundle() -> Option<Vec<u8>> {
    Some(
        json!({
            "mediaType": "application/vnd.dev.sigstore.bundle.v0.3+json",
            "verificationMaterial": {},
            "messageSignature": {},
        })
        .to_string()
        .into_bytes(),
    )
}

fn attestation_of(image: &Digest) -> Option<Vec<u8>> {
    let statement = json!({
        "_type": "https://in-toto.io/Statement/v1",
        "subject": [{ "name": "app", "digest": { "sha256": image.encoded() } }],
        "predicateType": "https://slsa.dev/provenance/v1",
        "predicate": {},
    });
    Some(
        json!({
            "payloadType": "application/vnd.in-toto+json",
            "payload": STANDARD.encode(statement.to_string()),
            "signatures": [],
        })
        .to_string()
        .into_bytes(),
    )
}

#[test]
fn a_manifest_of_cosign_signatures_holds_only_attachments_about_the_image_they_sign() {
    let layers = [signature_of(&image('a')), signature_of(&image('a'))];
    assert_eq!(
        AttachedContent::read(None, &layers),
        AttachedContent::OnlyAttachments {
            subject: image('a')
        }
    );
}

#[test]
fn a_referrer_of_sigstore_bundles_holds_only_attachments_about_its_subject() {
    assert_eq!(
        AttachedContent::read(Some(&image('a')), &[bundle()]),
        AttachedContent::OnlyAttachments {
            subject: image('a')
        }
    );
}

#[test]
fn a_manifest_of_in_toto_envelopes_holds_only_attachments_about_their_one_subject() {
    assert_eq!(
        AttachedContent::read(None, &[attestation_of(&image('a'))]),
        AttachedContent::OnlyAttachments {
            subject: image('a')
        }
    );
}

#[test]
fn a_layer_of_anything_else_makes_the_manifest_hold_more_than_attachments() {
    let layers = [signature_of(&image('a')), Some(b"a filesystem".to_vec())];
    assert_eq!(
        AttachedContent::read(None, &layers),
        AttachedContent::NotOnlyAttachments
    );
}

#[test]
fn a_document_with_bytes_around_it_is_not_read_as_one() {
    let mut padded = b" ".to_vec();
    padded.extend(signature_of(&image('a')).expect("a signature"));
    assert_eq!(
        AttachedContent::read(None, &[Some(padded)]),
        AttachedContent::NotOnlyAttachments
    );
}

#[test]
fn signatures_about_two_images_are_not_attachments_about_one() {
    let layers = [signature_of(&image('a')), signature_of(&image('b'))];
    assert_eq!(
        AttachedContent::read(None, &layers),
        AttachedContent::NotOnlyAttachments
    );
}

#[test]
fn a_signature_naming_another_image_than_its_subject_is_not_attached_to_it() {
    assert_eq!(
        AttachedContent::read(Some(&image('a')), &[signature_of(&image('b'))]),
        AttachedContent::NotOnlyAttachments
    );
}

#[test]
fn a_bundle_without_a_subject_is_about_nothing() {
    assert_eq!(
        AttachedContent::read(None, &[bundle()]),
        AttachedContent::NotOnlyAttachments
    );
}

#[test]
fn a_manifest_of_no_layer_holds_no_attachment() {
    assert_eq!(
        AttachedContent::read(Some(&image('a')), &[]),
        AttachedContent::NotOnlyAttachments
    );
}

#[test]
fn a_layer_past_the_bound_leaves_the_manifest_unreadable() {
    let layers = [signature_of(&image('a')), None];
    assert_eq!(
        AttachedContent::read(None, &layers),
        AttachedContent::Unreadable
    );
}

#[test]
fn more_layers_than_are_read_leave_the_manifest_unreadable() {
    let layers = vec![signature_of(&image('a')); MOST_ATTACHED_LAYERS + 1];
    assert_eq!(
        AttachedContent::read(None, &layers),
        AttachedContent::Unreadable
    );
}
