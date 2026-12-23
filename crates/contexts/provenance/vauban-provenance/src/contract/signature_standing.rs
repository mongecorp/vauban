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
    Untrusted(SignatureShortfall),
}

/// Why no signature of an artefact is trusted where it is held.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SignatureShortfall {
    /// No signature of it is verified.
    Unsigned,
    /// Signed only by signers that repository does not trust; one of them, by its identity and
    /// the issuer that vouched for it, where that issuer was kept.
    SignedByUntrusted {
        identity: String,
        issuer: Option<String>,
    },
    /// That repository trusts keys alone, and no signature made with a key is verified yet.
    KeysNotVerified,
}

impl SignatureShortfall {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Unsigned => "unsigned",
            Self::SignedByUntrusted { .. } => "signed-by-untrusted",
            Self::KeysNotVerified => "keys-not-verified",
        }
    }

    /// The untrusted signer it names, if any: its identity and the issuer that vouched for it.
    pub fn signer(&self) -> Option<(&str, Option<&str>)> {
        match self {
            Self::SignedByUntrusted { identity, issuer } => Some((identity, issuer.as_deref())),
            Self::Unsigned | Self::KeysNotVerified => None,
        }
    }

    /// The shortfall `stated`, with the signer's identity and issuer kept beside it; none for a
    /// shortfall only a newer version knows, or one whose signer is missing.
    pub fn from_stated(
        stated: &str,
        identity: Option<String>,
        issuer: Option<String>,
    ) -> Option<Self> {
        match stated {
            "unsigned" => Some(Self::Unsigned),
            "signed-by-untrusted" => {
                identity.map(|identity| Self::SignedByUntrusted { identity, issuer })
            }
            "keys-not-verified" => Some(Self::KeysNotVerified),
            _ => None,
        }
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
