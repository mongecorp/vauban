//! A signature over an artefact, verified from its Sigstore bundle and a pinned trusted root
//! alone: no transparency-log or certificate-authority call is ever made. Everything checked is
//! read from the one parsed bundle the verifier is handed.

use std::collections::BTreeMap;
use std::sync::Mutex;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use sha2::{Digest as _, Sha256};
use sigstore::bundle::Bundle;
use sigstore::bundle::verify::policy::PolicyResult;
use sigstore::bundle::verify::{
    ArtifactDigest, CertificateErrorKind, SignatureErrorKind, VerificationError,
    VerificationPolicy, Verifier,
};
use sigstore::crypto::{CosignVerificationKey, Signature};
use sigstore::rekor::models::InclusionProof;
use sigstore::rekor::models::checkpoint::SignedCheckpoint;
use sigstore::trust::TrustRoot as _;
use sigstore::trust::sigstore::SigstoreTrustRoot;
use sigstore_protobuf_specs::dev::sigstore::bundle::v1::bundle::Content;
use sigstore_protobuf_specs::dev::sigstore::rekor::v1::TransparencyLogEntry;
use vauban_storage::contract::Digest;
use x509_cert::Certificate;

use super::signing_certificate::signer_named;
use crate::application::port::{SignatureCheck, SignatureChecks};
use crate::domain::{
    Attestation, AttestationVerdict, InTotoStatement, SignatureRefusal, SignatureVerdict, Signer,
    VerifiedSignature, is_cosign_signature, names_each_field_once_in_either_spelling,
};

/// Sigstore's public trusted root, as the release that embeds it was built.
pub const SIGSTORE_PUBLIC_ROOT: &[u8] = include_bytes!("sigstore_trusted_root.json");

/// The largest bundle read: a Sigstore bundle is a few kilobytes.
pub const MAX_BUNDLE_BYTES: usize = 4 * 1024 * 1024;

/// The certificate authorities and transparency logs a signature is checked against, and each
/// log's key by the id a log entry names it by.
pub struct TrustRoot {
    digest: String,
    verifier: Verifier,
    log_keys: BTreeMap<String, CosignVerificationKey>,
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
            .into_iter()
            .map(|(id, der)| {
                CosignVerificationKey::try_from_der(der)
                    .map(|key| (id.clone(), key))
                    .map_err(|error| UnusableTrustRoot(format!("the key of log {id}: {error}")))
            })
            .collect::<Result<BTreeMap<_, _>, _>>()?;
        if log_keys.is_empty() {
            return Err(UnusableTrustRoot(
                "it names no transparency log in force".to_owned(),
            ));
        }
        let root = SigstoreTrustRoot::from_trusted_root_json_unchecked(json).map_err(unusable)?;
        let verifier = Verifier::new(Default::default(), root).map_err(unusable)?;
        Ok(Self {
            digest: Digest::from_sha256(&Sha256::digest(json)).to_string(),
            verifier,
            log_keys,
        })
    }
}

pub async fn verify_signature(
    bundle: &[u8],
    artefact: &Digest,
    trusted: &[Signer],
    root: &TrustRoot,
) -> SignatureVerdict {
    let signer = verified_signature(bundle, artefact, root)
        .await
        .and_then(|verified| trusted_signer(verified.signer, trusted));
    match signer {
        Ok(signer) => SignatureVerdict::Verified(signer),
        Err(refusal) => SignatureVerdict::Refused(refusal),
    }
}

/// Signatures checked against the trusted root alone: a signer verified there is kept, trusted or
/// not, for policy to judge.
pub struct SigstoreSignatures {
    root: TrustRoot,
}

impl SigstoreSignatures {
    pub fn new(root: TrustRoot) -> Self {
        Self { root }
    }
}

impl SignatureChecks for SigstoreSignatures {
    async fn checked(&self, bundle: &[u8], subject: &Digest) -> Option<SignatureCheck> {
        match verified_signature(bundle, subject, &self.root).await {
            Err(SignatureRefusal::NotABundle(_) | SignatureRefusal::NotASignature) => None,
            outcome => Some(SignatureCheck {
                trusted_root: self.root.digest.clone(),
                outcome,
            }),
        }
    }
}

pub async fn verify_attestation(
    bundle: &[u8],
    artefact: &Digest,
    trusted: &[Signer],
    root: &TrustRoot,
) -> AttestationVerdict {
    match attested(bundle, artefact, trusted, root).await {
        Ok(attestation) => AttestationVerdict::Verified(attestation),
        Err(refusal) => AttestationVerdict::Refused(refusal),
    }
}

/// Who signed the artefact, as the trusted root verifies it, whether or not they are trusted.
async fn verified_signature(
    bundle: &[u8],
    artefact: &Digest,
    root: &TrustRoot,
) -> Result<VerifiedSignature, SignatureRefusal> {
    let parsed = parsed(bundle)?;
    if !is_signature(&parsed) {
        return Err(SignatureRefusal::NotASignature);
    }
    if let Some(statement) = statement_of(&parsed) {
        about(&statement, artefact)?;
    }
    verified_signer(parsed, artefact, root).await
}

async fn attested(
    bundle: &[u8],
    artefact: &Digest,
    trusted: &[Signer],
    root: &TrustRoot,
) -> Result<Attestation, SignatureRefusal> {
    let parsed = parsed(bundle)?;
    let Some(Content::DsseEnvelope(envelope)) = &parsed.content else {
        return Err(SignatureRefusal::NotAnAttestation);
    };
    let signed = envelope.payload.clone();
    let statement = statement_of(&parsed).ok_or(SignatureRefusal::NotAnAttestation)?;
    about(&statement, artefact)?;
    let signer = trusted_signer(
        verified_signer(parsed, artefact, root).await?.signer,
        trusted,
    )?;
    Ok(Attestation {
        signer,
        predicate_type: statement.predicate_type,
        statement: signed,
    })
}

/// The bundle, read once and strictly: never larger than a bundle needs, no field named twice.
fn parsed(bundle: &[u8]) -> Result<Bundle, SignatureRefusal> {
    if bundle.len() > MAX_BUNDLE_BYTES {
        return Err(SignatureRefusal::NotABundle(format!(
            "it is larger than {MAX_BUNDLE_BYTES} bytes"
        )));
    }
    let not_a_bundle = |error: serde_json::Error| SignatureRefusal::NotABundle(error.to_string());
    names_each_field_once_in_either_spelling(bundle).map_err(not_a_bundle)?;
    serde_json::from_slice(bundle).map_err(not_a_bundle)
}

fn statement_of(bundle: &Bundle) -> Option<InTotoStatement> {
    match &bundle.content {
        Some(Content::DsseEnvelope(envelope)) => {
            InTotoStatement::read(&envelope.payload_type, &envelope.payload)
        }
        _ => None,
    }
}

fn about(statement: &InTotoStatement, artefact: &Digest) -> Result<(), SignatureRefusal> {
    if statement.is_about(artefact) {
        return Ok(());
    }
    Err(SignatureRefusal::OverAnotherArtefact(
        statement.subjects_named(),
    ))
}

/// The signer whose certificate the library verified the bundle with, and the one log entry that
/// vouched for it.
async fn verified_signer(
    parsed: Bundle,
    artefact: &Digest,
    root: &TrustRoot,
) -> Result<VerifiedSignature, SignatureRefusal> {
    let entry = only_log_entry(&parsed)?;
    let log_id = root.logged(entry)?;
    let integrated_time = entry.integrated_time;
    let verified = VerifiedCertificate::default();
    root.verifier
        .verify_digest_with(sha256(artefact), parsed, &verified, true)
        .await
        .map_err(refusal)?;
    let certificate = verified
        .certificate()
        .ok_or_else(|| SignatureRefusal::Invalid("no certificate was verified".to_owned()))?;
    Ok(VerifiedSignature {
        signer: signer_named(&certificate)?,
        log_id,
        integrated_time,
    })
}

fn trusted_signer(signer: Signer, trusted: &[Signer]) -> Result<Signer, SignatureRefusal> {
    if trusted.contains(&signer) {
        Ok(signer)
    } else {
        Err(SignatureRefusal::UntrustedSigner(signer))
    }
}

/// A bare message signature, or a DSSE envelope of cosign's signature statement.
fn is_signature(bundle: &Bundle) -> bool {
    match &bundle.content {
        Some(Content::MessageSignature(_)) => true,
        Some(Content::DsseEnvelope(envelope)) => {
            is_cosign_signature(&envelope.payload_type, &envelope.payload)
        }
        None => false,
    }
}

fn only_log_entry(bundle: &Bundle) -> Result<&TransparencyLogEntry, SignatureRefusal> {
    match bundle
        .verification_material
        .as_ref()
        .map(|material| material.tlog_entries.as_slice())
    {
        Some([entry]) => Ok(entry),
        _ => Err(SignatureRefusal::NotInTheLog),
    }
}

/// Accepts every signer, keeping the certificate the verifier checked, so that one is the
/// certificate the trust policy is asked about.
#[derive(Default)]
struct VerifiedCertificate(Mutex<Option<Certificate>>);

impl VerifiedCertificate {
    fn certificate(&self) -> Option<Certificate> {
        self.0
            .lock()
            .expect("no verification panics holding the certificate")
            .clone()
    }
}

impl VerificationPolicy for VerifiedCertificate {
    fn verify(&self, certificate: &Certificate) -> PolicyResult {
        *self
            .0
            .lock()
            .expect("no verification panics holding the certificate") = Some(certificate.clone());
        Ok(())
    }
}

fn refusal(error: VerificationError) -> SignatureRefusal {
    match error {
        VerificationError::Signature(SignatureErrorKind::SubjectDigestMismatch) => {
            SignatureRefusal::OverAnotherArtefact(Vec::new())
        }
        VerificationError::Certificate(CertificateErrorKind::VerificationFailed(
            webpki::Error::UnknownIssuer,
        )) => SignatureRefusal::UnknownAuthority,
        VerificationError::Certificate(CertificateErrorKind::Sct(ref sct))
            if is_timestamped_by_an_unknown_log(sct) =>
        {
            SignatureRefusal::UnknownLog
        }
        other => SignatureRefusal::Invalid(other.to_string()),
    }
}

/// Whether a certificate's timestamp failed for want of its log's key, which sigstore reports only
/// in words.
fn is_timestamped_by_an_unknown_log(failure: &dyn std::error::Error) -> bool {
    std::iter::successors(Some(failure), |error| error.source())
        .any(|error| error.to_string() == "requested key not in keyring")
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

impl TrustRoot {
    /// The id of the log the entry names, once it vouches for it: its signed entry timestamp, over
    /// the entry's body, time and index, and its inclusion proof, from the checkpoint the log
    /// signed down to the entry's leaf.
    fn logged(&self, entry: &TransparencyLogEntry) -> Result<String, SignatureRefusal> {
        let log_id = entry.log_id.as_ref().ok_or(SignatureRefusal::NotInTheLog)?;
        let id = hex(&log_id.key_id);
        let key = self.log_keys.get(&id).ok_or(SignatureRefusal::UnknownLog)?;
        let is_logged = has_signed_timestamp(entry, &id, key)
            && inclusion_proof(entry)
                .is_some_and(|proof| proof.verify(&entry.canonicalized_body, key).is_ok());
        is_logged.then_some(id).ok_or(SignatureRefusal::NotInTheLog)
    }
}

/// Whether the log signed the entry's body, integration time, index and its own id together.
fn has_signed_timestamp(
    entry: &TransparencyLogEntry,
    log_id: &str,
    key: &CosignVerificationKey,
) -> bool {
    let Some(promise) = entry.inclusion_promise.as_ref() else {
        return false;
    };
    let payload = serde_json::json!({
        "body": STANDARD.encode(&entry.canonicalized_body),
        "integratedTime": entry.integrated_time,
        "logIndex": entry.log_index,
        "logID": log_id,
    });
    let Ok(canonical) = serde_json_canonicalizer::to_vec(&payload) else {
        return false;
    };
    key.verify_signature(Signature::Raw(&promise.signed_entry_timestamp), &canonical)
        .is_ok()
}

fn inclusion_proof(entry: &TransparencyLogEntry) -> Option<InclusionProof> {
    let proof = entry.inclusion_proof.as_ref()?;
    let hashes = proof
        .hashes
        .iter()
        .map(|hash| hash.as_slice().try_into().ok())
        .collect::<Option<Vec<[u8; 32]>>>()?;
    Some(InclusionProof::new(
        proof.log_index,
        proof.root_hash.as_slice().try_into().ok()?,
        proof.tree_size.try_into().ok()?,
        hashes,
        Some(signed_checkpoint(&proof.checkpoint.as_ref()?.envelope)?),
    ))
}

fn signed_checkpoint(envelope: &str) -> Option<SignedCheckpoint> {
    serde_json::from_value(serde_json::Value::String(envelope.to_owned())).ok()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}
