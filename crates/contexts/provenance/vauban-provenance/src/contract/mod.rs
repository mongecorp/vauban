mod addresses;
mod attached_to;
mod key_checks_page;
mod provenance_changed;
mod provenance_standing;
mod repository_trust_changed;
mod signature_standing;
mod verified_signatures;

pub use addresses::provenance_of;
pub use addresses::signatures_of;
pub use attached_to::{AttachedTo, AttachmentsReading, ProvenanceAttachments};
pub use key_checks_page::{KEY_CHECKS_PAGE, KeyCheckedUpTo, KeyChecksPage};
pub use provenance_changed::{
    HeldUnder, PROVENANCE_CHANGED, ProvenanceChanged, ProvenanceRevisions,
};
pub use provenance_standing::{
    AttachedProvenance, AttestationStanding, ProvenanceRead, ProvenanceStandings,
};
pub use repository_trust_changed::{REPOSITORY_TRUST_CHANGED, RepositoryTrustChanged};
pub use signature_standing::{
    SignatureShortfall, SignatureStanding, SignatureStandings, StandingUnderTrust, algorithm_said,
};
pub use verified_signatures::VerifiedSignatures;

use std::future::Future;

use serde::{Deserialize, Serialize};

/// What a provenance attached to an artefact claims about how it was built, as it states it:
/// nothing here says the claim was verified.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClaimedProvenance {
    pub attestation_digest: String,
    pub builder: String,
    pub source: String,
}

/// The SLSA levels a verification summary attached to an artefact claims for it, as it spells
/// them: nothing here says the claim was verified.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClaimedLevels {
    pub attestation_digest: String,
    /// Who issued the summary.
    pub verifier: String,
    pub levels: Vec<String>,
}

#[derive(Debug, thiserror::Error)]
#[error("the provenance read model is unavailable: {0}")]
pub struct ReadModelError(#[source] pub Box<dyn std::error::Error + Send + Sync>);

/// The provenances attached to an artefact, and the revision they are at.
pub trait ProvenanceClaims: Send + Sync {
    /// By attestation digest.
    fn claimed(
        &self,
        digest: &str,
    ) -> impl Future<Output = Result<Vec<ClaimedProvenance>, ReadModelError>> + Send;

    /// By attestation digest.
    fn claimed_levels(
        &self,
        digest: &str,
    ) -> impl Future<Output = Result<Vec<ClaimedLevels>, ReadModelError>> + Send;

    /// Moved each time a claim is kept for the artefact; 0 while none is.
    fn revision(&self, digest: &str) -> impl Future<Output = Result<i64, ReadModelError>> + Send;
}
