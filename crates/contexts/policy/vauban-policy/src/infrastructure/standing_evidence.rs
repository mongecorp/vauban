use uuid::Uuid;
use vauban_provenance::contract::{HeldUnder, ProvenanceRead, SignatureStandings};
use vauban_storage::contract::Digest;

use crate::application::port::{Evidence, ProvenanceEvidence, ProvenanceEvidenceError};

/// Signatures as they stand under the trust of the repository holding the artefact; no provenance
/// is verified yet, so a rule requiring one refuses.
pub struct StandingSignatures<S>(pub S);

impl<S: SignatureStandings> ProvenanceEvidence for StandingSignatures<S> {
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
            .0
            .standing(&held)
            .await
            .map_err(|error| ProvenanceEvidenceError::Unavailable(Box::new(error)))?;
        Ok(Evidence {
            signature: under_trust.standing,
            trusted_by: under_trust.trusted_by,
            provenance: ProvenanceRead::Attached(Vec::new()),
        })
    }
}
