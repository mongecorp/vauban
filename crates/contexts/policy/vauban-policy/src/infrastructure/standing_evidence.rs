use uuid::Uuid;
use vauban_provenance::contract::{
    AttachmentsReading, HeldUnder, ProvenanceStandings, SignatureStandings,
};
use vauban_registry::contract::ArtefactAttachments;
use vauban_storage::contract::Digest;

use crate::application::port::{Evidence, ProvenanceEvidence, ProvenanceEvidenceError};

/// Signatures and provenances as they stand under the trust of the repository holding the
/// artefact, and how far reading what is attached to it is.
pub struct StandingEvidence<S, P, A, R> {
    pub signatures: S,
    pub provenances: P,
    pub attachments: A,
    pub reading: R,
}

impl<S, P, A, R> ProvenanceEvidence for StandingEvidence<S, P, A, R>
where
    S: SignatureStandings,
    P: ProvenanceStandings,
    A: ArtefactAttachments,
    R: AttachmentsReading,
{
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

    async fn has_unread_attachments(
        &self,
        digest: &Digest,
    ) -> Result<bool, ProvenanceEvidenceError> {
        let attached = self
            .attachments
            .attached_to(digest)
            .await
            .map_err(|error| ProvenanceEvidenceError::Unavailable(Box::new(error)))?;
        self.reading
            .is_any_unread(&attached)
            .await
            .map_err(|error| ProvenanceEvidenceError::Unavailable(Box::new(error)))
    }
}
