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
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignatureShortfall {
    /// No signature of it is verified.
    Unsigned,
    /// Signed only by signers that repository does not trust.
    SignedByUntrusted,
    /// That repository trusts keys alone, and no signature made with a key is verified yet.
    KeysNotVerified,
}

impl SignatureShortfall {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Unsigned => "unsigned",
            Self::SignedByUntrusted => "signed-by-untrusted",
            Self::KeysNotVerified => "keys-not-verified",
        }
    }

    /// None for a shortfall only a newer version knows.
    pub fn from_stated(stated: &str) -> Option<Self> {
        [
            Self::Unsigned,
            Self::SignedByUntrusted,
            Self::KeysNotVerified,
        ]
        .into_iter()
        .find(|shortfall| shortfall.as_str() == stated)
    }
}

/// Where the standing of an artefact's signatures is read.
pub trait SignatureStandings: Send + Sync {
    fn standing(
        &self,
        held: &HeldUnder,
    ) -> impl Future<Output = Result<SignatureStanding, ReadModelError>> + Send;
}
