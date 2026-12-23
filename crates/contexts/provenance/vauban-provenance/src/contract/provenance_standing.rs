use std::future::Future;

use super::{HeldUnder, ReadModelError};

/// A SLSA provenance attached to an artefact: what it claims, and how its signature stands under
/// the trust of the repository holding the artefact.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttachedProvenance {
    pub attestation_digest: String,
    pub builder: String,
    pub source: String,
    pub standing: AttestationStanding,
}

/// Whether a provenance's word counts: only a signer the holding repository trusts vouches for
/// what it claims.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AttestationStanding {
    Trusted {
        identity: String,
        issuer: String,
    },
    SignedByUntrusted {
        identity: String,
        issuer: String,
    },
    /// Signed by a signer that repository trusts, resting on an algorithm it does not accept, or on
    /// one not read yet where it accepts only some; why.
    Unaccepted {
        why: String,
        is_yet_to_read: bool,
    },
    /// Its signature does not hold against the trusted root, or was never checked; why.
    Unverified(String),
}

/// The provenances read for an artefact.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProvenanceRead {
    Attached(Vec<AttachedProvenance>),
    /// Provenance is read for images alone; an npm or Maven package's is not.
    NotReadForPackages,
    /// None is held, and the artefact's upstream could not be asked for one.
    UpstreamNotAsked,
}

/// Where the provenances attached to an artefact are read, as they stand where it is held.
pub trait ProvenanceStandings: Send + Sync {
    fn provenances(
        &self,
        held: &HeldUnder,
    ) -> impl Future<Output = Result<ProvenanceRead, ReadModelError>> + Send;
}
