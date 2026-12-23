use uuid::Uuid;
use vauban_provenance::contract::{HeldUnder, ProvenanceStandings, SignatureStandings};
use vauban_storage::contract::Digest;

use crate::application::port::{Evidence, ProvenanceEvidence, ProvenanceEvidenceError};

/// Signatures and provenances as they stand under the trust of the repository holding the
/// artefact.
pub struct StandingEvidence<S, P> {
    pub signatures: S,
    pub provenances: P,
}

impl<S: SignatureStandings, P: ProvenanceStandings> ProvenanceEvidence for StandingEvidence<S, P> {
    async fn of(
        &self,
        digest: &Digest,
        authority: Uuid,
    ) -> Result<Evidence, ProvenanceEvidenceError> {
        let held = HeldUnder {
            artefact: digest.to_string(),
            authority,
        };
        let under_trust = self
            .signatures
            .standing(&held)
            .await
            .map_err(|error| ProvenanceEvidenceError::Unavailable(Box::new(error)))?;
        let provenance = self
            .provenances
            .provenances(&held)
            .await
            .map_err(|error| ProvenanceEvidenceError::Unavailable(Box::new(error)))?;
        Ok(Evidence {
            signature: under_trust.standing,
            trusted_by: under_trust.trusted_by,
            provenance,
        })
    }
}
