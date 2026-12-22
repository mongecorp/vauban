//! A signature over an artefact, verified from its Sigstore bundle and a pinned trusted root
//! alone: no transparency-log or certificate-authority call is ever made. Everything checked is
//! read from the one parsed bundle the verifier is handed.

use std::collections::{BTreeMap, HashSet};
use std::fmt;
use std::sync::Mutex;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use serde::de::{Deserialize, Deserializer, Error as _, MapAccess, SeqAccess, Visitor};
use sigstore::bundle::Bundle;
use sigstore::bundle::verify::policy::{Identity, PolicyResult};
use sigstore::bundle::verify::{
    ArtifactDigest, SignatureErrorKind, VerificationError, VerificationPolicy, Verifier,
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
use x509_cert::der::Decode as _;
use x509_cert::der::asn1::Utf8StringRef;
use x509_cert::ext::pkix::SubjectAltName;
use x509_cert::ext::pkix::name::GeneralName;

use crate::domain::{
    Attestation, AttestationVerdict, InTotoStatement, SignatureRefusal, SignatureVerdict, Signer,
    is_cosign_signature,
};

/// The largest bundle read: a Sigstore bundle is a few kilobytes.
pub const MAX_BUNDLE_BYTES: usize = 4 * 1024 * 1024;

/// The certificate authorities and transparency logs a signature is checked against, and each
/// log's key by the id a log entry names it by.
pub struct TrustRoot {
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

async fn verdict(
    bundle: &[u8],
    artefact: &Digest,
    trusted: &[Signer],
    root: &TrustRoot,
) -> Result<Signer, SignatureRefusal> {
    let parsed = parsed(bundle)?;
    if !is_signature(&parsed) {
        return Err(SignatureRefusal::NotASignature);
    }
    if let Some(statement) = statement_of(&parsed) {
        about(&statement, artefact)?;
    }
    signed_by(parsed, artefact, trusted, root).await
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
    let signer = signed_by(parsed, artefact, trusted, root).await?;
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
    serde_json::from_slice::<FieldsNamedOnce>(bundle).map_err(not_a_bundle)?;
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

/// The trusted signer whose certificate the library verified the bundle with, the log having
/// vouched for its one entry.
async fn signed_by(
    parsed: Bundle,
    artefact: &Digest,
    trusted: &[Signer],
    root: &TrustRoot,
) -> Result<Signer, SignatureRefusal> {
    if !root.has_logged(only_log_entry(&parsed)?) {
        return Err(SignatureRefusal::NotInTheLog);
    }
    let verified = VerifiedCertificate::default();
    root.verifier
        .verify_digest_with(sha256(artefact), parsed, &verified, true)
        .await
        .map_err(refusal)?;
    let certificate = verified
        .certificate()
        .ok_or_else(|| SignatureRefusal::Invalid("no certificate was verified".to_owned()))?;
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

/// A JSON document in which no object names a field twice, in either of the spellings
/// protobuf's JSON mapping reads it by.
struct FieldsNamedOnce;

impl<'de> Deserialize<'de> for FieldsNamedOnce {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_any(FieldsNamedOnce)
    }
}

impl<'de> Visitor<'de> for FieldsNamedOnce {
    type Value = Self;

    fn expecting(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
        formatter.write_str("a JSON document")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut fields: A) -> Result<Self, A::Error> {
        let mut named = HashSet::new();
        while let Some(name) = fields.next_key::<String>()? {
            if !named.insert(name.replace('_', "").to_ascii_lowercase()) {
                return Err(A::Error::custom(format!("the field {name} is named twice")));
            }
            fields.next_value::<Self>()?;
        }
        Ok(self)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut elements: A) -> Result<Self, A::Error> {
        while elements.next_element::<Self>()?.is_some() {}
        Ok(self)
    }

    fn visit_bool<E>(self, _: bool) -> Result<Self, E> {
        Ok(self)
    }

    fn visit_i64<E>(self, _: i64) -> Result<Self, E> {
        Ok(self)
    }

    fn visit_u64<E>(self, _: u64) -> Result<Self, E> {
        Ok(self)
    }

    fn visit_f64<E>(self, _: f64) -> Result<Self, E> {
        Ok(self)
    }

    fn visit_str<E>(self, _: &str) -> Result<Self, E> {
        Ok(self)
    }

    fn visit_unit<E>(self) -> Result<Self, E> {
        Ok(self)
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
    /// Whether the log the entry names vouches for it: its signed entry timestamp, over the
    /// entry's body, time and index, and its inclusion proof, from the checkpoint the log signed
    /// down to the entry's leaf.
    fn has_logged(&self, entry: &TransparencyLogEntry) -> bool {
        let Some(log_id) = entry.log_id.as_ref() else {
            return false;
        };
        let id = hex(&log_id.key_id);
        let Some(key) = self.log_keys.get(&id) else {
            return false;
        };
        has_signed_timestamp(entry, &id, key)
            && inclusion_proof(entry)
                .is_some_and(|proof| proof.verify(&entry.canonicalized_body, key).is_ok())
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
