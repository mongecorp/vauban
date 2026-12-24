use std::future::Future;

use super::{HeldUnder, ReadModelError};

/// How an artefact's verified signatures stand under the trust of the repository holding it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SignatureStanding {
    /// Signed by a signer that repository trusts; only on the log's signed promise when no such
    /// signature's inclusion in the log is proved.
    Trusted {
        identity: String,
        issuer: String,
        is_promised_only: bool,
    },
    /// Signed with a key that repository's trust declares, by the key's fingerprint.
    TrustedKey {
        fingerprint: String,
    },
    Untrusted(SignatureShortfall),
}

/// Why no signature of an artefact is trusted where it is held.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SignatureShortfall {
    /// No signature of it is verified.
    Unsigned,
    /// None is held, and its upstream could not be asked for one.
    UpstreamNotAsked,
    /// Signed only by signers that repository does not trust; one of them, by its identity and
    /// the issuer that vouched for it, where that issuer was kept.
    SignedByUntrusted {
        identity: String,
        issuer: Option<String>,
    },
    /// Signed only with keys that repository's trust does not declare.
    SignedWithUntrustedKey,
    /// Signed with a key, and not yet checked against a key that repository's trust declares.
    CheckUnderWay,
    /// Signed by a trusted signer or key, with an algorithm that repository does not accept.
    AlgorithmNotAccepted { algorithm: String },
    /// Signed by a trusted signer, and vouched for only by a log that signs with an algorithm that
    /// repository does not accept.
    LogAlgorithmNotAccepted { algorithm: String },
    /// Signed by a trusted signer, with an algorithm not read yet where only some are accepted.
    AlgorithmNotKnown,
    /// Kept by an earlier version, from before a signature made with a key was verified.
    KeysNotVerified,
}

impl SignatureShortfall {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Unsigned => "unsigned",
            Self::UpstreamNotAsked => "upstream-not-asked",
            Self::SignedByUntrusted { .. } => "signed-by-untrusted",
            Self::SignedWithUntrustedKey => "signed-with-untrusted-key",
            Self::CheckUnderWay => "check-under-way",
            Self::AlgorithmNotAccepted { .. } => "algorithm-not-accepted",
            Self::LogAlgorithmNotAccepted { .. } => "log-algorithm-not-accepted",
            Self::AlgorithmNotKnown => "algorithm-not-known",
            Self::KeysNotVerified => "keys-not-verified",
        }
    }

    /// The untrusted signer it names, if any: its identity and the issuer that vouched for it.
    pub fn signer(&self) -> Option<(&str, Option<&str>)> {
        match self {
            Self::SignedByUntrusted { identity, issuer } => Some((identity, issuer.as_deref())),
            Self::Unsigned
            | Self::UpstreamNotAsked
            | Self::SignedWithUntrustedKey
            | Self::CheckUnderWay
            | Self::AlgorithmNotAccepted { .. }
            | Self::LogAlgorithmNotAccepted { .. }
            | Self::AlgorithmNotKnown
            | Self::KeysNotVerified => None,
        }
    }

    /// The algorithm it names as not accepted, if any.
    pub fn algorithm(&self) -> Option<&str> {
        match self {
            Self::AlgorithmNotAccepted { algorithm }
            | Self::LogAlgorithmNotAccepted { algorithm } => Some(algorithm),
            _ => None,
        }
    }

    /// The shortfall `stated`, with the signer's identity and issuer and the algorithm kept beside
    /// it; none for a shortfall only a newer version knows, or one missing what it names.
    pub fn from_stated(
        stated: &str,
        identity: Option<String>,
        issuer: Option<String>,
        algorithm: Option<String>,
    ) -> Option<Self> {
        match stated {
            "unsigned" => Some(Self::Unsigned),
            "upstream-not-asked" => Some(Self::UpstreamNotAsked),
            "signed-by-untrusted" => {
                identity.map(|identity| Self::SignedByUntrusted { identity, issuer })
            }
            "signed-with-untrusted-key" => Some(Self::SignedWithUntrustedKey),
            "check-under-way" => Some(Self::CheckUnderWay),
            "algorithm-not-accepted" => {
                algorithm.map(|algorithm| Self::AlgorithmNotAccepted { algorithm })
            }
            "log-algorithm-not-accepted" => {
                algorithm.map(|algorithm| Self::LogAlgorithmNotAccepted { algorithm })
            }
            "algorithm-not-known" => Some(Self::AlgorithmNotKnown),
            "keys-not-verified" => Some(Self::KeysNotVerified),
            _ => None,
        }
    }
}

/// An algorithm, by the name facts keep it under, as its standard names it.
pub fn algorithm_said(algorithm: &str) -> &str {
    match algorithm {
        "ecdsa-p256" => "ECDSA P-256",
        "ecdsa-p384" => "ECDSA P-384",
        "ecdsa-p521" => "ECDSA P-521",
        "ed25519" => "Ed25519",
        "rsa" => "RSA",
        other => other,
    }
}

/// How an artefact's signatures stand, and the declared repository whose trust they were judged
/// under, by name; none where that name could not be read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StandingUnderTrust {
    pub standing: SignatureStanding,
    pub trusted_by: Option<String>,
}

/// Where the standing of an artefact's signatures is read.
pub trait SignatureStandings: Send + Sync {
    fn standing(
        &self,
        held: &HeldUnder,
    ) -> impl Future<Output = Result<StandingUnderTrust, ReadModelError>> + Send;
}
