use std::future::Future;

use super::{HeldUnder, ReadModelError};

/// How an artefact's verified signatures stand under the trust of the repository holding it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SignatureStanding {
    /// Signed by a signer that repository trusts.
    Trusted {
        identity: String,
        issuer: String,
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

/// Where the standing of an artefact's signatures is read.
pub trait SignatureStandings: Send + Sync {
    fn standing(
        &self,
        held: &HeldUnder,
    ) -> impl Future<Output = Result<SignatureStanding, ReadModelError>> + Send;
}
