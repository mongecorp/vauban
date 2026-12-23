//! A signature over an artefact, verified from its Sigstore bundle and a pinned trusted root
//! alone: no transparency-log or certificate-authority call is ever made. Everything checked is
//! read from the one parsed bundle the verifier is handed.

use std::sync::{Arc, Mutex};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use sigstore::bundle::Bundle;
use sigstore::bundle::verify::policy::PolicyResult;
use sigstore::bundle::verify::{
    ArtifactDigest, CertificateErrorKind, SignatureErrorKind, VerificationError, VerificationPolicy,
};
use sigstore::crypto::{CosignVerificationKey, Signature};
use sigstore::rekor::models::InclusionProof;
use sigstore::rekor::models::checkpoint::SignedCheckpoint;
use sigstore_protobuf_specs::dev::sigstore::bundle::v1::bundle::Content;
use sigstore_protobuf_specs::dev::sigstore::bundle::v1::verification_material::Content as Material;
use sigstore_protobuf_specs::dev::sigstore::rekor::v1::TransparencyLogEntry;
use vauban_storage::contract::Digest;
use x509_cert::Certificate;

use super::cosign_tag_signatures::{
    signed_layer, tag_signature_is_signed_with, verify_tag_signature,
};
use super::signing_certificate::signer_named;
use super::trust_root::{TrustRoot, milliseconds};
use crate::application::port::{KeySigned, SignatureCheck, SignatureChecks, TagSignature};
use crate::domain::{
    Assurance, Attestation, AttestationVerdict, InTotoStatement, SignatureRefusal,
    SignatureVerdict, Signer, VerifiedSignature, algorithm_of, is_cosign_signature, is_signed_with,
    names_each_field_once_in_either_spelling,
};

/// Sigstore's public trusted root, as the release that embeds it was built.
pub const SIGSTORE_PUBLIC_ROOT: &[u8] = include_bytes!("sigstore_trusted_root.json");

/// The largest bundle read: a Sigstore bundle is a few kilobytes.
pub const MAX_BUNDLE_BYTES: usize = 4 * 1024 * 1024;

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
#[derive(Clone)]
pub struct SigstoreSignatures {
    root: Arc<TrustRoot>,
}

impl SigstoreSignatures {
    pub fn new(root: TrustRoot) -> Self {
        Self {
            root: Arc::new(root),
        }
    }
}

impl SignatureChecks for SigstoreSignatures {
    fn trusted_root(&self) -> &str {
        &self.root.digest
    }

    async fn checked(&self, bundle: &[u8], subject: &Digest) -> Option<SignatureCheck> {
        match verified_signature(bundle, subject, &self.root).await {
            Err(SignatureRefusal::NotABundle(_) | SignatureRefusal::NotASignature) => None,
            outcome => Some(SignatureCheck {
                trusted_root: self.root.digest.clone(),
                assurance: Assurance::InclusionProof,
                outcome,
            }),
        }
    }

    async fn checked_attestation(&self, bundle: &[u8], subject: &Digest) -> SignatureCheck {
        let outcome = verified_attestation(bundle, subject, &self.root).await;
        SignatureCheck {
            trusted_root: self.root.digest.clone(),
            assurance: Assurance::InclusionProof,
            outcome: outcome.map(|(verified, _, _)| verified),
        }
    }

    async fn checked_under_tag(&self, signed: &TagSignature) -> SignatureCheck {
        let outcome = match signed_layer(&signed.manifest_content, &signed.signature) {
            Some(layer) => {
                verify_tag_signature(&layer, &signed.payload, &signed.image, &self.root).await
            }
            None => Err(SignatureRefusal::Invalid(
                "the signature is not in its manifest".to_owned(),
            )),
        };
        SignatureCheck {
            trusted_root: self.root.digest.clone(),
            assurance: Assurance::SignedPromise,
            outcome,
        }
    }

    fn is_signed_with(&self, signed: &KeySigned<'_>, key: &str) -> bool {
        match signed {
            KeySigned::Bundle { bundle, subject } => bundle_is_signed_with(bundle, subject, key),
            KeySigned::UnderTag(signed) => {
                signed_layer(&signed.manifest_content, &signed.signature).is_some_and(|layer| {
                    tag_signature_is_signed_with(&layer, &signed.payload, &signed.image, key)
                })
            }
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
    if is_signed_with_a_key(&parsed) {
        return Err(SignatureRefusal::SignedWithAKey);
    }
    verified_signer(parsed, artefact, root, Assurance::InclusionProof).await
}

/// Whether `bundle`'s envelope signs `subject` with the PEM public `key`; no log entry is read.
pub fn bundle_is_signed_with(bundle: &[u8], subject: &Digest, key: &str) -> bool {
    let Ok(parsed) = parsed(bundle) else {
        return false;
    };
    let Some(Content::DsseEnvelope(envelope)) = &parsed.content else {
        return false;
    };
    let is_about_subject = statement_of(&parsed).is_some_and(|statement| {
        statement.is_about(subject)
            && is_cosign_signature(&envelope.payload_type, &envelope.payload)
    });
    let signed = pre_authentication_encoding(&envelope.payload_type, &envelope.payload);
    is_about_subject
        && envelope
            .signatures
            .iter()
            .any(|signature| is_signed_with(key, &signature.sig, &signed))
}

fn is_signed_with_a_key(bundle: &Bundle) -> bool {
    matches!(
        bundle
            .verification_material
            .as_ref()
            .and_then(|material| material.content.as_ref()),
        Some(Material::PublicKey(_))
    )
}

/// What a DSSE signature signs: the payload, bound to its type.
fn pre_authentication_encoding(payload_type: &str, payload: &[u8]) -> Vec<u8> {
    let mut encoded = format!(
        "DSSEv1 {} {payload_type} {} ",
        payload_type.len(),
        payload.len()
    )
    .into_bytes();
    encoded.extend_from_slice(payload);
    encoded
}

async fn attested(
    bundle: &[u8],
    artefact: &Digest,
    trusted: &[Signer],
    root: &TrustRoot,
) -> Result<Attestation, SignatureRefusal> {
    let (verified, statement, signed) = verified_attestation(bundle, artefact, root).await?;
    Ok(Attestation {
        signer: trusted_signer(verified.signer, trusted)?,
        predicate_type: statement.predicate_type,
        statement: signed,
    })
}

/// Who signed the attestation `bundle` holds about `artefact`, as the trusted root verifies it,
/// whether or not they are trusted; with its statement, and the statement's bytes as signed.
async fn verified_attestation(
    bundle: &[u8],
    artefact: &Digest,
    root: &TrustRoot,
) -> Result<(VerifiedSignature, InTotoStatement, Vec<u8>), SignatureRefusal> {
    let parsed = parsed(bundle)?;
    let Some(Content::DsseEnvelope(envelope)) = &parsed.content else {
        return Err(SignatureRefusal::NotAnAttestation);
    };
    let signed = envelope.payload.clone();
    let statement = statement_of(&parsed).ok_or(SignatureRefusal::NotAnAttestation)?;
    about(&statement, artefact)?;
    let verified = verified_signer(parsed, artefact, root, Assurance::InclusionProof).await?;
    Ok((verified, statement, signed))
}

/// The bundle, read once and strictly: never larger than a bundle needs, no field named twice.
pub(super) fn parsed(bundle: &[u8]) -> Result<Bundle, SignatureRefusal> {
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
/// vouched for it as `assurance` asks.
pub(super) async fn verified_signer(
    parsed: Bundle,
    artefact: &Digest,
    root: &TrustRoot,
    assurance: Assurance,
) -> Result<VerifiedSignature, SignatureRefusal> {
    let entry = only_log_entry(&parsed)?;
    let (log_id, log_key) = logged(root, entry, assurance)?;
    let integrated_time = entry.integrated_time;
    let in_force = root
        .verifier_at(recorded_at(entry))
        .map_err(|error| SignatureRefusal::Invalid(error.to_string()))?;
    let verified = VerifiedCertificate::default();
    root.verifier
        .verify_digest_with(sha256(artefact), parsed.clone(), &verified, true)
        .await
        .map_err(refusal)?;
    in_force
        .verify_digest_with(sha256(artefact), parsed, &verified, true)
        .await
        .map_err(|_| out_of_force("authority"))?;
    let certificate = verified
        .certificate()
        .ok_or_else(|| SignatureRefusal::Invalid("no certificate was verified".to_owned()))?;
    if !root.was_certified_in_time(&certificate) {
        return Err(out_of_force("log"));
    }
    Ok(VerifiedSignature {
        signer: signer_named(&certificate)?,
        log_id,
        integrated_time,
        assurance,
        key_algorithm: algorithm_certified(&certificate)?,
        log_algorithm: algorithm_of(log_key),
    })
}

fn algorithm_certified(certificate: &Certificate) -> Result<&'static str, SignatureRefusal> {
    CosignVerificationKey::try_from(certificate.tbs_certificate().subject_public_key_info())
        .map(|key| algorithm_of(&key))
        .map_err(|error| SignatureRefusal::Invalid(error.to_string()))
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

fn out_of_force(voucher: &str) -> SignatureRefusal {
    SignatureRefusal::Invalid(format!(
        "the {voucher} that vouches for its certificate was not in force when it did"
    ))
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

/// The id and key of the log the entry names, once that log, in force when it recorded the entry,
/// vouches for it: its signed entry timestamp, over the entry's body, time and index, and, unless
/// only its signed promise is asked, its inclusion proof, from the checkpoint the log signed down to
/// the entry's leaf.
fn logged<'a>(
    root: &'a TrustRoot,
    entry: &TransparencyLogEntry,
    assurance: Assurance,
) -> Result<(String, &'a CosignVerificationKey), SignatureRefusal> {
    let log_id = entry.log_id.as_ref().ok_or(SignatureRefusal::NotInTheLog)?;
    if !root.knows_log(&log_id.key_id) {
        return Err(SignatureRefusal::UnknownLog);
    }
    if entry.inclusion_promise.is_none() {
        return Err(SignatureRefusal::UntimedEntry);
    }
    let key = root
        .log_key_at(&log_id.key_id, recorded_at(entry))
        .ok_or(SignatureRefusal::NotInTheLog)?;
    let id = hex(&log_id.key_id);
    let is_proven = || {
        inclusion_proof(entry)
            .is_some_and(|proof| proof.verify(&entry.canonicalized_body, key).is_ok())
    };
    let is_logged = has_signed_timestamp(entry, &id, key)
        && (assurance == Assurance::SignedPromise || is_proven());
    is_logged
        .then_some((id, key))
        .ok_or(SignatureRefusal::NotInTheLog)
}

/// When the log says it recorded the entry, in milliseconds since the epoch.
fn recorded_at(entry: &TransparencyLogEntry) -> i64 {
    milliseconds(entry.integrated_time, 0)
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
