//! What verifying a signature over an artefact concludes, and what counts as one.

use serde::{Deserialize, Serialize};

use super::InTotoStatement;

/// The predicate cosign signs an artefact under; any other is an attestation, not a signature.
const COSIGN_SIGNATURE: &str = "https://sigstore.dev/cosign/sign/v1";

/// Who signed, as their keyless certificate names them: an identity and the issuer that vouched.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Signer {
    pub identity: String,
    pub issuer: String,
}

/// A signature that holds against a trusted root, whoever signed it, and the log entry that
/// vouched for it there.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedSignature {
    pub signer: Signer,
    pub log_id: String,
    pub integrated_time: i64,
    pub assurance: Assurance,
    /// Named as a declared key's is.
    pub key_algorithm: &'static str,
    pub log_algorithm: &'static str,
}

/// A keyless signature kept as verified: who made it, what vouched that it was logged, and the
/// algorithms it rests on, none while they are not read yet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeptSigner {
    pub signer: Signer,
    pub assurance: Assurance,
    pub algorithms: Option<SignatureAlgorithms>,
}

/// The algorithms of a keyless signature's key and of the log that vouched for it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignatureAlgorithms {
    pub key: String,
    pub log: String,
}

/// What vouched that the signature's log entry was logged.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Assurance {
    /// A proof of inclusion, from a checkpoint the log signed down to the entry.
    InclusionProof,
    /// Only the log's signed promise to include the entry, as cosign 2 keeps under a tag.
    SignedPromise,
}

/// What checking one signature made with a key came to against each key it was checked against:
/// the key's fingerprint, and whether the signature was made with it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct KeyChecks(pub Vec<(String, bool)>);

impl KeyChecks {
    /// Whether the signature was made with the key whose fingerprint is `fingerprint`.
    pub fn is_verified_with(&self, fingerprint: &str) -> bool {
        self.0
            .iter()
            .any(|(checked, is_verified)| checked == fingerprint && *is_verified)
    }

    /// Whether the signature was checked against the key whose fingerprint is `fingerprint`.
    pub fn is_checked_against(&self, fingerprint: &str) -> bool {
        self.0.iter().any(|(checked, _)| checked == fingerprint)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SignatureVerdict {
    Verified(Signer),
    Refused(SignatureRefusal),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SignatureRefusal {
    NotABundle(String),
    NotASignature,
    NotAnAttestation,
    NotInTheLog,
    /// Logged without the log's signed timestamp, so nothing here can say when it was logged.
    UntimedEntry,
    /// Logged, or timestamped, by a log the trusted root holds no key for.
    UnknownLog,
    /// Certified by an authority the trusted root does not hold.
    UnknownAuthority,
    /// Over another artefact: the subjects it claims, unverified and bounded.
    OverAnotherArtefact(Vec<String>),
    /// Its certificate does not name exactly one identity and one issuer.
    AmbiguousSigner,
    UntrustedSigner(Signer),
    /// Signed with a key rather than a keyless certificate, so the trusted root cannot vouch.
    SignedWithAKey,
    Invalid(String),
}

impl SignatureRefusal {
    /// Why a signature does not verify, as a sentence a person reads.
    pub fn reason(&self) -> &'static str {
        match self {
            SignatureRefusal::NotABundle(_) => "It is not a Sigstore bundle Vauban can read.",
            SignatureRefusal::NotASignature | SignatureRefusal::NotAnAttestation => {
                "It is not a signature over the artefact."
            }
            SignatureRefusal::NotInTheLog => "It is not in the transparency log.",
            SignatureRefusal::UntimedEntry => {
                "Its log entry carries no time the transparency log signed."
            }
            SignatureRefusal::UnknownLog => {
                "It was logged by a transparency log the trusted root does not hold."
            }
            SignatureRefusal::UnknownAuthority => {
                "Its certificate comes from an authority the trusted root does not hold."
            }
            SignatureRefusal::OverAnotherArtefact(_) => "It is about another artefact.",
            SignatureRefusal::AmbiguousSigner => {
                "Its certificate does not name exactly one identity and one issuer."
            }
            SignatureRefusal::UntrustedSigner(_) | SignatureRefusal::Invalid(_) => {
                "It does not verify."
            }
            SignatureRefusal::SignedWithAKey => {
                "It is signed with a key, which the trusted root cannot vouch for."
            }
        }
    }
}

/// Whether a DSSE envelope's payload is cosign's signature statement, not another attestation.
pub fn is_cosign_signature(payload_type: &str, payload: &[u8]) -> bool {
    InTotoStatement::read(payload_type, payload)
        .is_some_and(|statement| statement.predicate_type == COSIGN_SIGNATURE)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn statement(predicate_type: &str) -> Vec<u8> {
        serde_json::to_vec(&serde_json::json!({
            "_type": "https://in-toto.io/Statement/v1",
            "subject": [],
            "predicateType": predicate_type,
        }))
        .expect("JSON serialises")
    }

    #[test]
    fn takes_cosign_s_signature_statement_as_a_signature() {
        assert!(is_cosign_signature(
            "application/vnd.in-toto+json",
            &statement("https://sigstore.dev/cosign/sign/v1")
        ));
    }

    #[test]
    fn takes_no_other_attestation_as_a_signature() {
        assert!(!is_cosign_signature(
            "application/vnd.in-toto+json",
            &statement("https://cosign.sigstore.dev/attestation/vuln/v1")
        ));
    }

    #[test]
    fn takes_no_envelope_of_another_payload_type_as_a_signature() {
        assert!(!is_cosign_signature(
            "text/plain",
            &statement("https://sigstore.dev/cosign/sign/v1")
        ));
    }
}
