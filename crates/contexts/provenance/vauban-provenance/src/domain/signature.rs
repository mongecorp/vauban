//! A signature over an artefact, verified from its Sigstore bundle and a pinned trusted root
//! alone: no transparency-log or certificate-authority call is ever made.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use serde::{Deserialize, Serialize};
use sigstore::bundle::Bundle;
use sigstore::bundle::verify::policy::{Identity, PolicyResult};
use sigstore::bundle::verify::{
    ArtifactDigest, SignatureErrorKind, VerificationError, VerificationPolicy, Verifier,
};
use sigstore::crypto::CosignVerificationKey;
use sigstore::rekor::models::InclusionProof;
use sigstore::trust::TrustRoot as _;
use sigstore::trust::sigstore::SigstoreTrustRoot;
use vauban_storage::contract::Digest;
use x509_cert::Certificate;
use x509_cert::der::Decode as _;
use x509_cert::der::asn1::Utf8StringRef;
use x509_cert::ext::pkix::SubjectAltName;
use x509_cert::ext::pkix::name::GeneralName;

/// Who signed, as their keyless certificate names them: an identity and the issuer that vouched.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Signer {
    pub identity: String,
    pub issuer: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SignatureVerdict {
    Verified(Signer),
    Refused(SignatureRefusal),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SignatureRefusal {
    NotABundle(String),
    NotInTheLog,
    OverAnotherArtefact,
    UntrustedSigner(Signer),
    Invalid(String),
}

/// The certificate authorities, transparency logs and their keys a signature is checked against.
pub struct TrustRoot {
    verifier: Verifier,
    log_keys: Vec<CosignVerificationKey>,
}

#[derive(Debug, thiserror::Error)]
#[error("the trusted root is unusable: {0}")]
pub struct UnusableTrustRoot(String);

impl TrustRoot {
    pub fn from_json(json: &[u8]) -> Result<Self, UnusableTrustRoot> {
        let unusable =
            |error: sigstore::errors::SigstoreError| UnusableTrustRoot(error.to_string());
        let log_keys = SigstoreTrustRoot::from_trusted_root_json_unchecked(json)
            .map_err(unusable)?
            .rekor_keys()
            .map_err(unusable)?
            .values()
            .filter_map(|der| CosignVerificationKey::try_from_der(der).ok())
            .collect();
        let root = SigstoreTrustRoot::from_trusted_root_json_unchecked(json).map_err(unusable)?;
        let verifier = Verifier::new(Default::default(), root).map_err(unusable)?;
        Ok(Self { verifier, log_keys })
    }
}

pub async fn verify_signature(
    bundle: &[u8],
    artefact: &Digest,
    trusted: &[Signer],
    root: &TrustRoot,
) -> SignatureVerdict {
    match verdict(bundle, artefact, trusted, root).await {
        Ok(signer) => SignatureVerdict::Verified(signer),
        Err(refusal) => SignatureVerdict::Refused(refusal),
    }
}

async fn verdict(
    bundle: &[u8],
    artefact: &Digest,
    trusted: &[Signer],
    root: &TrustRoot,
) -> Result<Signer, SignatureRefusal> {
    let document: serde_json::Value = serde_json::from_slice(bundle).map_err(not_a_bundle)?;
    let parsed: Bundle = serde_json::from_value(document.clone()).map_err(not_a_bundle)?;
    let certificate = signing_certificate(&document)?;
    if !root.has_logged(&document) {
        return Err(SignatureRefusal::NotInTheLog);
    }
    root.verifier
        .verify_digest_with(sha256(artefact), parsed, &AnySigner, true)
        .await
        .map_err(refusal)?;
    trusted
        .iter()
        .find(|signer| {
            Identity::new(&signer.identity, &signer.issuer)
                .verify(&certificate)
                .is_ok()
        })
        .cloned()
        .ok_or_else(|| SignatureRefusal::UntrustedSigner(signer_of(&certificate)))
}

/// Accepts every signer, so the signature is verified before the trust policy is asked who signed.
struct AnySigner;

impl VerificationPolicy for AnySigner {
    fn verify(&self, _: &Certificate) -> PolicyResult {
        Ok(())
    }
}

fn not_a_bundle(error: serde_json::Error) -> SignatureRefusal {
    SignatureRefusal::NotABundle(error.to_string())
}

fn refusal(error: VerificationError) -> SignatureRefusal {
    match error {
        VerificationError::Signature(SignatureErrorKind::SubjectDigestMismatch) => {
            SignatureRefusal::OverAnotherArtefact
        }
        other => SignatureRefusal::Invalid(other.to_string()),
    }
}

fn sha256(artefact: &Digest) -> ArtifactDigest {
    let mut bytes = [0; 32];
    for (byte, pair) in bytes
        .iter_mut()
        .zip(artefact.encoded().as_bytes().chunks(2))
    {
        let pair = std::str::from_utf8(pair).expect("a digest is ASCII hex");
        *byte = u8::from_str_radix(pair, 16).expect("a digest is 64 hex digits");
    }
    ArtifactDigest::Sha256(bytes)
}

fn signing_certificate(document: &serde_json::Value) -> Result<Certificate, SignatureRefusal> {
    let material = &document["verificationMaterial"];
    let encoded = material["certificate"]["rawBytes"]
        .as_str()
        .or_else(|| material["x509CertificateChain"]["certificates"][0]["rawBytes"].as_str())
        .ok_or_else(|| {
            SignatureRefusal::NotABundle("it carries no signing certificate".to_owned())
        })?;
    let der = STANDARD
        .decode(encoded)
        .map_err(|error| SignatureRefusal::NotABundle(error.to_string()))?;
    Certificate::from_der(&der).map_err(|error| SignatureRefusal::NotABundle(error.to_string()))
}

/// The certificate's first subject alternative name and the OIDC issuer Fulcio recorded.
fn signer_of(certificate: &Certificate) -> Signer {
    Signer {
        identity: subject_alternative_name(certificate).unwrap_or_default(),
        issuer: oidc_issuer(certificate).unwrap_or_default(),
    }
}

fn subject_alternative_name(certificate: &Certificate) -> Option<String> {
    let (_, names) = certificate
        .tbs_certificate()
        .get_extension::<SubjectAltName>()
        .ok()??;
    names.0.into_iter().find_map(|name| match name {
        GeneralName::Rfc822Name(email) => Some(email.to_string()),
        GeneralName::UniformResourceIdentifier(uri) => Some(uri.to_string()),
        _ => None,
    })
}

const OIDC_ISSUER_V2: &str = "1.3.6.1.4.1.57264.1.8";
const OIDC_ISSUER_V1: &str = "1.3.6.1.4.1.57264.1.1";

fn oidc_issuer(certificate: &Certificate) -> Option<String> {
    let extensions = certificate.tbs_certificate().extensions()?;
    let value = |oid: &str| {
        extensions
            .iter()
            .find(|extension| extension.extn_id.to_string() == oid)
            .map(|extension| extension.extn_value.as_bytes())
    };
    value(OIDC_ISSUER_V2)
        .and_then(|der| {
            Utf8StringRef::from_der(der)
                .ok()
                .map(|text| text.to_string())
        })
        .or_else(|| value(OIDC_ISSUER_V1).and_then(|raw| String::from_utf8(raw.to_vec()).ok()))
}

impl TrustRoot {
    /// Whether the bundle's inclusion proof holds: the checkpoint signed by a trusted log, and
    /// the entry's leaf on the path to the checkpoint's root.
    fn has_logged(&self, document: &serde_json::Value) -> bool {
        let entry = &document["verificationMaterial"]["tlogEntries"][0];
        let (Some(proof), Some(body)) =
            (inclusion_proof(entry), decoded(&entry["canonicalizedBody"]))
        else {
            return false;
        };
        self.log_keys
            .iter()
            .any(|key| proof.verify(&body, key).is_ok())
    }
}

fn inclusion_proof(entry: &serde_json::Value) -> Option<InclusionProof> {
    let proof = &entry["inclusionProof"];
    let hash = |value: &serde_json::Value| -> Option<[u8; 32]> { decoded(value)?.try_into().ok() };
    let hashes = proof["hashes"]
        .as_array()?
        .iter()
        .map(hash)
        .collect::<Option<Vec<_>>>()?;
    Some(InclusionProof::new(
        proof["logIndex"].as_str()?.parse().ok()?,
        hash(&proof["rootHash"])?,
        proof["treeSize"].as_str()?.parse().ok()?,
        hashes,
        Some(serde_json::from_value(proof["checkpoint"]["envelope"].clone()).ok()?),
    ))
}

fn decoded(value: &serde_json::Value) -> Option<Vec<u8>> {
    STANDARD.decode(value.as_str()?).ok()
}
