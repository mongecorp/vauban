//! What a manifest holds, read layer by layer: only signatures or attestations, each one whole
//! document about one image, or anything else.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use serde_json::json;
use vauban_provenance::domain::{AttachedContent, MOST_ATTACHED_LAYERS};
use vauban_storage::contract::Digest;

/// cosign's own v2.4.1 release, signed by cosign 2 under its tag.
const COSIGN_RELEASE_PAYLOAD: &[u8] =
    include_bytes!("../signatures/cosign2-tag-signature.payload.json");
/// A bundle signed keylessly, as cosign 3 attaches it.
const KEYLESS_BUNDLE: &[u8] = include_bytes!("../signatures/cosign-keyless.sigstore.json");
/// A bundle cosign 3 signed with a key, with no log entry.
const KEY_SIGNED_BUNDLE: &[u8] = include_bytes!("../signatures/cosign3-keyed.sigstore.json");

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

fn statement_about(image: &Digest) -> serde_json::Value {
    json!({
        "_type": "https://in-toto.io/Statement/v1",
        "subject": [{ "name": "app", "digest": { "sha256": image.encoded() } }],
        "predicateType": "https://slsa.dev/provenance/v1",
        "predicate": {},
    })
}

fn envelope_about(image: &Digest) -> serde_json::Value {
    json!({
        "payloadType": "application/vnd.in-toto+json",
        "payload": STANDARD.encode(statement_about(image).to_string()),
        "signatures": [{ "sig": "c2lnbmVk" }],
    })
}

/// A Sigstore bundle whose envelope's statement is about `image`.
fn bundle_about(image: &Digest) -> serde_json::Value {
    json!({
        "mediaType": "application/vnd.dev.sigstore.bundle.v0.3+json",
        "verificationMaterial": { "certificate": { "rawBytes": "Y2VydA==" }, "tlogEntries": [] },
        "dsseEnvelope": envelope_about(image),
    })
}

fn bytes(document: serde_json::Value) -> Option<Vec<u8>> {
    Some(document.to_string().into_bytes())
}

fn with_one_field_more(mut document: serde_json::Value) -> Option<Vec<u8>> {
    document["comment"] = json!("a field no format defines");
    bytes(document)
}

fn attestation_of(image: &Digest) -> Option<Vec<u8>> {
    bytes(envelope_about(image))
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
        AttachedContent::read(Some(&image('a')), &[bytes(bundle_about(&image('a')))]),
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
    let mut padded = b"x".to_vec();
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
        AttachedContent::read(None, &[bytes(bundle_about(&image('a')))]),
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

#[test]
fn a_bundle_is_about_the_image_its_own_statement_names() {
    assert_eq!(
        AttachedContent::read(Some(&image('a')), &[bytes(bundle_about(&image('b')))]),
        AttachedContent::NotOnlyAttachments
    );
}

#[test]
fn a_bundle_signing_a_message_is_about_the_image_its_digest_names() {
    let digest: Vec<u8> = (0..32).map(|_| 0xaa).collect();
    let bundle = json!({
        "mediaType": "application/vnd.dev.sigstore.bundle.v0.3+json",
        "verificationMaterial": { "publicKey": { "hint": "" } },
        "messageSignature": {
            "messageDigest": { "algorithm": "SHA2_256", "digest": STANDARD.encode(digest) },
            "signature": "c2lnbmVk",
        },
    });
    assert_eq!(
        AttachedContent::read(Some(&image('a')), &[bytes(bundle)]),
        AttachedContent::OnlyAttachments {
            subject: image('a')
        }
    );
}

#[test]
fn a_bundle_holds_the_fields_its_format_defines_and_no_other() {
    assert_eq!(
        AttachedContent::read(
            Some(&image('a')),
            &[with_one_field_more(bundle_about(&image('a')))]
        ),
        AttachedContent::NotOnlyAttachments
    );
}

#[test]
fn an_envelope_holds_the_fields_its_format_defines_and_no_other() {
    assert_eq!(
        AttachedContent::read(None, &[with_one_field_more(envelope_about(&image('a')))]),
        AttachedContent::NotOnlyAttachments
    );
}

#[test]
fn a_cosign_payload_holds_the_fields_its_format_defines_and_no_other() {
    let payload: serde_json::Value =
        serde_json::from_slice(&signature_of(&image('a')).expect("a signature")).expect("JSON");
    assert_eq!(
        AttachedContent::read(None, &[with_one_field_more(payload)]),
        AttachedContent::NotOnlyAttachments
    );
}

#[test]
fn a_document_ending_in_a_new_line_is_read_as_one() {
    let mut ended = signature_of(&image('a')).expect("a signature");
    ended.push(b'\n');
    assert_eq!(
        AttachedContent::read(None, &[Some(ended)]),
        AttachedContent::OnlyAttachments {
            subject: image('a')
        }
    );
}

#[test]
fn the_payload_cosign_2_signed_its_own_release_with_is_read_as_one() {
    let image: Digest = "sha256:b03690aa52bfe94054187142fba24dc54137650682810633901767d8a3e15b31"
        .parse()
        .expect("a digest");
    assert_eq!(
        AttachedContent::read(None, &[Some(COSIGN_RELEASE_PAYLOAD.to_vec())]),
        AttachedContent::OnlyAttachments { subject: image }
    );
}

#[test]
fn the_bundle_cosign_signs_with_keylessly_is_read_as_one() {
    let image: Digest = "sha256:c0a27beac000421ab241a3e6e5a26e2abf4a1b33b984303f32712903a120b9d5"
        .parse()
        .expect("a digest");
    assert_eq!(
        AttachedContent::read(Some(&image), &[Some(KEYLESS_BUNDLE.to_vec())]),
        AttachedContent::OnlyAttachments { subject: image }
    );
}

#[test]
fn the_bundle_cosign_3_signs_with_a_key_is_read_as_one() {
    let image: Digest = "sha256:7fa555fb8a3a271fef40686959029690d3d41b6a48c2d23106d69784d4aeb48c"
        .parse()
        .expect("a digest");
    assert_eq!(
        AttachedContent::read(Some(&image), &[Some(KEY_SIGNED_BUNDLE.to_vec())]),
        AttachedContent::OnlyAttachments { subject: image }
    );
}
