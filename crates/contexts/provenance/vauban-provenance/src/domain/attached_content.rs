//! What a manifest attached to an image holds, read from the whole of each layer.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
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
struct SimpleSigning {
    critical: Critical,
}

#[derive(Deserialize)]
struct Critical {
    image: SignedImage,
    #[serde(rename = "type")]
    kind: String,
}

#[derive(Deserialize)]
struct SignedImage {
    #[serde(rename = "docker-manifest-digest")]
    digest: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Bundle {
    media_type: String,
    #[serde(rename = "verificationMaterial")]
    _verification_material: IgnoredAny,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Envelope {
    payload_type: String,
    payload: String,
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

/// The image one layer is a signature or an attestation about, when the whole of it is one.
fn about(layer: &[u8], subject: Option<&Digest>) -> Option<Digest> {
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
        return bundle
            .media_type
            .starts_with(SIGSTORE_BUNDLE)
            .then(|| subject.cloned())
            .flatten();
    }
    let envelope: Envelope = serde_json::from_slice(layer).ok()?;
    let statement = STANDARD.decode(envelope.payload).ok()?;
    InTotoStatement::read(&envelope.payload_type, &statement)?.only_subject()
}
