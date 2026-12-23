//! Signatures cosign 2 stores under an image's tag, `sha256-<digest>.sig`: one layer per signature
//! over a shared simple-signing payload, each with its certificate and the log's signed promise in
//! its annotations. Verified as a bundle assembled from them would be, on that promise.

use std::collections::BTreeMap;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use serde::Deserialize;
use sha2::{Digest as _, Sha256};
use vauban_storage::contract::Digest;
use x509_cert::Certificate;
use x509_cert::der::{DecodePem, Encode};

use super::sigstore_bundles::{MAX_BUNDLE_BYTES, parsed, verified_signer};
use super::trust_root::TrustRoot;
use crate::domain::{
    Assurance, SignatureRefusal, VerifiedSignature, is_signed_with,
    names_each_field_once_in_either_spelling,
};

const SIMPLE_SIGNING: &str = "application/vnd.dev.cosign.simplesigning.v1+json";
const SIGNATURE: &str = "dev.cosignproject.cosign/signature";
const CERTIFICATE: &str = "dev.sigstore.cosign/certificate";
const LOG_ENTRY: &str = "dev.sigstore.cosign/bundle";
const IMAGE_SIGNATURE: &str = "cosign container image signature";

/// The most signatures read from one manifest under a tag: cosign 2 adds a layer for each signer.
pub const MOST_SIGNATURES_UNDER_A_TAG: usize = 64;

/// One signature a tag's manifest carries, as its layer does.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedLayer {
    /// What tells it apart from every other signature: the digest of the signature itself, since
    /// every layer signs the same payload.
    pub signature: Digest,
    /// The simple-signing payload it signs.
    pub payload: Digest,
    annotations: BTreeMap<String, String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Manifest {
    #[serde(default)]
    layers: Vec<Layer>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Layer {
    media_type: String,
    digest: String,
    #[serde(default)]
    annotations: BTreeMap<String, String>,
}

/// The image `tag` names, when it is the tag cosign 2 stores an image's signatures under.
pub fn signed_under(tag: &str) -> Option<Digest> {
    let encoded = tag.strip_prefix("sha256-")?.strip_suffix(".sig")?;
    format!("sha256:{encoded}").parse().ok()
}

/// The signatures `manifest` carries, in its order; none when it carries no simple-signing layer.
pub fn signed_layers(manifest: &[u8]) -> Option<Vec<SignedLayer>> {
    if manifest.len() > MAX_BUNDLE_BYTES
        || names_each_field_once_in_either_spelling(manifest).is_err()
    {
        return None;
    }
    let manifest: Manifest = serde_json::from_slice(manifest).ok()?;
    let layers: Vec<SignedLayer> = manifest
        .layers
        .into_iter()
        .filter(|layer| layer.media_type == SIMPLE_SIGNING)
        .filter_map(signed_layer_of)
        .collect();
    (!layers.is_empty()).then_some(layers)
}

/// The layer of `manifest` whose signature is `signature`, so a signature kept once is found again.
pub fn signed_layer(manifest: &[u8], signature: &Digest) -> Option<SignedLayer> {
    signed_layers(manifest)?
        .into_iter()
        .find(|layer| &layer.signature == signature)
}

fn signed_layer_of(layer: Layer) -> Option<SignedLayer> {
    let signature = layer.annotations.get(SIGNATURE)?;
    Some(SignedLayer {
        signature: sha256_of(signature.as_bytes()),
        payload: layer.digest.parse().ok()?,
        annotations: layer.annotations,
    })
}

/// Who signed `image` with `layer`, over `payload`, as the trusted root verifies it on the log's
/// signed promise.
pub async fn verify_tag_signature(
    layer: &SignedLayer,
    payload: &[u8],
    image: &Digest,
    root: &TrustRoot,
) -> Result<VerifiedSignature, SignatureRefusal> {
    let named = image_named(layer, payload)?;
    if &named != image {
        return Err(SignatureRefusal::OverAnotherArtefact(vec![
            named.to_string(),
        ]));
    }
    let Some(certificate) = layer.annotations.get(CERTIFICATE) else {
        return Err(SignatureRefusal::SignedWithAKey);
    };
    let bundle = assembled(layer, certificate)?;
    let bundle = parsed(&bundle)?;
    verified_signer(bundle, &layer.payload, root, Assurance::SignedPromise).await
}

/// Whether `layer`, stored under the tag of `image`, signs `payload` with the PEM public `key`;
/// no log entry is read.
pub fn tag_signature_is_signed_with(
    layer: &SignedLayer,
    payload: &[u8],
    image: &Digest,
    key: &str,
) -> bool {
    let Some(signature) = layer
        .annotations
        .get(SIGNATURE)
        .and_then(|signature| STANDARD.decode(signature).ok())
    else {
        return false;
    };
    image_named(layer, payload).is_ok_and(|named| &named == image)
        && is_signed_with(key, &signature, payload)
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

/// The image the payload says it signs, once the payload is the one the layer signs.
fn image_named(layer: &SignedLayer, payload: &[u8]) -> Result<Digest, SignatureRefusal> {
    if payload.len() > MAX_BUNDLE_BYTES || sha256_of(payload) != layer.payload {
        return Err(invalid("its payload is not the one its layer signs"));
    }
    names_each_field_once_in_either_spelling(payload)
        .map_err(|error| SignatureRefusal::Invalid(error.to_string()))?;
    let signed: SimpleSigning = serde_json::from_slice(payload)
        .map_err(|error| SignatureRefusal::Invalid(error.to_string()))?;
    if signed.critical.kind != IMAGE_SIGNATURE {
        return Err(invalid("its payload signs no container image"));
    }
    signed
        .critical
        .image
        .digest
        .parse()
        .map_err(|_| invalid("its payload names no image digest"))
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct LogEntry {
    signed_entry_timestamp: String,
    payload: LoggedPayload,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct LoggedPayload {
    body: String,
    integrated_time: i64,
    log_index: i64,
    #[serde(rename = "logID")]
    log_id: String,
}

/// The layer's signature, certificate and log entry as the Sigstore bundle cosign 3 would attach.
fn assembled(layer: &SignedLayer, certificate: &str) -> Result<Vec<u8>, SignatureRefusal> {
    let entry = layer
        .annotations
        .get(LOG_ENTRY)
        .ok_or(SignatureRefusal::NotInTheLog)?;
    if entry.len() > MAX_BUNDLE_BYTES {
        return Err(invalid("its log entry is larger than a bundle"));
    }
    names_each_field_once_in_either_spelling(entry.as_bytes())
        .map_err(|error| SignatureRefusal::Invalid(error.to_string()))?;
    let entry: LogEntry = serde_json::from_str(entry)
        .map_err(|error| SignatureRefusal::Invalid(error.to_string()))?;
    let certificate = Certificate::from_pem(certificate)
        .and_then(|certificate| certificate.to_der())
        .map_err(|_| invalid("its certificate is not one PEM certificate"))?;
    let log_id = decoded_hex(&entry.payload.log_id).ok_or_else(|| invalid("its log id"))?;
    let bundle = serde_json::json!({
        "mediaType": "application/vnd.dev.sigstore.bundle+json;version=0.1",
        "verificationMaterial": {
            "x509CertificateChain": { "certificates": [{ "rawBytes": STANDARD.encode(certificate) }] },
            "tlogEntries": [{
                "logIndex": entry.payload.log_index.to_string(),
                "logId": { "keyId": STANDARD.encode(log_id) },
                "kindVersion": { "kind": "hashedrekord", "version": "0.0.1" },
                "integratedTime": entry.payload.integrated_time.to_string(),
                "inclusionPromise": { "signedEntryTimestamp": entry.signed_entry_timestamp },
                "canonicalizedBody": entry.payload.body,
            }],
        },
        "messageSignature": {
            "messageDigest": {
                "algorithm": "SHA2_256",
                "digest": STANDARD.encode(decoded_hex(layer.payload.encoded()).ok_or_else(|| invalid("its payload digest"))?),
            },
            "signature": layer.annotations.get(SIGNATURE),
        },
    });
    serde_json::to_vec(&bundle).map_err(|error| SignatureRefusal::Invalid(error.to_string()))
}

fn sha256_of(bytes: &[u8]) -> Digest {
    let hex: String = Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    format!("sha256:{hex}")
        .parse()
        .expect("a SHA-256 in hex is a digest")
}

fn decoded_hex(text: &str) -> Option<Vec<u8>> {
    if !text.len().is_multiple_of(2) {
        return None;
    }
    (0..text.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(text.get(at..at + 2)?, 16).ok())
        .collect()
}

fn invalid(reason: &str) -> SignatureRefusal {
    SignatureRefusal::Invalid(reason.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_the_image_cosign_2_stores_signatures_under_a_tag_for() {
        let image = "a".repeat(64);

        assert_eq!(
            signed_under(&format!("sha256-{image}.sig")),
            Some(format!("sha256:{image}").parse().expect("a digest"))
        );
    }

    #[test]
    fn reads_no_image_from_another_tag() {
        assert_eq!(signed_under("latest"), None);
    }

    #[test]
    fn reads_no_image_from_a_signature_tag_naming_no_digest() {
        assert_eq!(signed_under("sha256-latest.sig"), None);
    }
}
