//! What a manifest attached to an image holds, read from the whole of each layer.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use std::collections::BTreeMap;

use serde::Deserialize;
use serde::de::IgnoredAny;
use vauban_storage::contract::Digest;

use super::{InTotoStatement, names_each_field_once_in_either_spelling};

/// The most layers of one manifest read for what they hold.
pub const MOST_ATTACHED_LAYERS: usize = 64;

const IMAGE_SIGNATURE: &str = "cosign container image signature";
const SIGSTORE_BUNDLE: &str = "application/vnd.dev.sigstore.bundle";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AttachedContent {
    /// Only signatures or attestations, each about `subject`.
    OnlyAttachments {
        subject: Digest,
    },
    NotOnlyAttachments,
    /// A layer past the bound, or more layers than are read.
    Unreadable,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SimpleSigning {
    critical: Critical,
    /// Annotations the signer added, each a string.
    #[serde(default, rename = "optional")]
    _optional: Option<BTreeMap<String, String>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Critical {
    #[serde(rename = "identity")]
    _identity: Identity,
    image: SignedImage,
    #[serde(rename = "type")]
    kind: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Identity {
    #[serde(rename = "docker-reference")]
    _reference: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SignedImage {
    #[serde(rename = "docker-manifest-digest")]
    digest: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Bundle {
    media_type: String,
    #[serde(rename = "verificationMaterial")]
    _verification_material: VerificationMaterial,
    message_signature: Option<MessageSignature>,
    dsse_envelope: Option<Envelope>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct VerificationMaterial {
    #[serde(rename = "certificate")]
    _certificate: Option<IgnoredAny>,
    #[serde(rename = "x509CertificateChain")]
    _certificate_chain: Option<IgnoredAny>,
    #[serde(rename = "publicKey")]
    _public_key: Option<IgnoredAny>,
    #[serde(rename = "tlogEntries")]
    _log_entries: Option<IgnoredAny>,
    #[serde(rename = "timestampVerificationData")]
    _timestamps: Option<IgnoredAny>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct MessageSignature {
    message_digest: MessageDigest,
    #[serde(rename = "signature")]
    _signature: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct MessageDigest {
    algorithm: String,
    digest: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Envelope {
    payload_type: String,
    payload: String,
    #[serde(rename = "signatures")]
    _signatures: Vec<EnvelopeSignature>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EnvelopeSignature {
    #[serde(rename = "sig")]
    _sig: String,
    #[serde(default, rename = "keyid")]
    _keyid: Option<String>,
}

impl AttachedContent {
    /// What the layers hold, each given whole or `None` past the bound, of a manifest whose
    /// `subject` field names what it refers to.
    pub fn read(subject: Option<&Digest>, layers: &[Option<Vec<u8>>]) -> Self {
        if layers.len() > MOST_ATTACHED_LAYERS || layers.iter().any(Option::is_none) {
            return Self::Unreadable;
        }
        let mut about = layers.iter().flatten().map(|layer| about(layer, subject));
        let Some(Some(first)) = about.next() else {
            return Self::NotOnlyAttachments;
        };
        let is_about_one = about.all(|other| other.as_ref() == Some(&first));
        let agrees_with_subject = subject.is_none_or(|subject| subject == &first);
        if is_about_one && agrees_with_subject {
            Self::OnlyAttachments { subject: first }
        } else {
            Self::NotOnlyAttachments
        }
    }
}

/// The image one layer is a signature or an attestation about, when the whole of it is one, holding
/// the fields its format defines and no other.
fn about(layer: &[u8], subject: Option<&Digest>) -> Option<Digest> {
    let layer = layer.trim_ascii();
    if layer.first() != Some(&b'{')
        || layer.last() != Some(&b'}')
        || names_each_field_once_in_either_spelling(layer).is_err()
    {
        return None;
    }
    if let Ok(signed) = serde_json::from_slice::<SimpleSigning>(layer) {
        return (signed.critical.kind == IMAGE_SIGNATURE)
            .then(|| signed.critical.image.digest.parse().ok())
            .flatten();
    }
    if let Ok(bundle) = serde_json::from_slice::<Bundle>(layer) {
        subject?;
        return bundle
            .media_type
            .starts_with(SIGSTORE_BUNDLE)
            .then(|| bundle_about(bundle))
            .flatten();
    }
    envelope_about(serde_json::from_slice(layer).ok()?)
}

/// The image a bundle's own content names: its envelope's statement, or the digest it signs.
fn bundle_about(bundle: Bundle) -> Option<Digest> {
    match (bundle.message_signature, bundle.dsse_envelope) {
        (Some(signed), None) => message_about(&signed.message_digest),
        (None, Some(envelope)) => envelope_about(envelope),
        _ => None,
    }
}

fn message_about(digest: &MessageDigest) -> Option<Digest> {
    if digest.algorithm != "SHA2_256" {
        return None;
    }
    let bytes = STANDARD.decode(&digest.digest).ok()?;
    let hex: String = bytes.iter().map(|byte| format!("{byte:02x}")).collect();
    format!("sha256:{hex}").parse().ok()
}

fn envelope_about(envelope: Envelope) -> Option<Digest> {
    let statement = STANDARD.decode(envelope.payload).ok()?;
    InTotoStatement::read(&envelope.payload_type, &statement)?.only_subject()
}
