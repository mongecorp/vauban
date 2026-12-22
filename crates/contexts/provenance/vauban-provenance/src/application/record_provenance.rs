//! From `artefact.ingested` to a kept provenance claim, when the artefact is an attestation.

use vauban_registry::contract::{ArtefactIngested, HeldMediaTypes};
use vauban_storage::contract::Digest;

use super::port::{
    AttestationError, Attestations, ProvenanceFailure, ProvenanceRecords, RecordProvenance,
};
use crate::domain::{LevelsClaim, ProvenanceClaim};

pub struct ProvenanceRecording<A, R, H> {
    attestations: A,
    records: R,
    held: H,
}

impl<A, R, H> ProvenanceRecording<A, R, H> {
    pub fn new(attestations: A, records: R, held: H) -> Self {
        Self {
            attestations,
            records,
            held,
        }
    }
}

impl<A: Attestations, R: ProvenanceRecords, H: HeldMediaTypes> RecordProvenance
    for ProvenanceRecording<A, R, H>
{
    /// An attestation of anything but SLSA v1 provenance or a verification summary about its
    /// subject is kept unread; one no repository holds any longer, its documents gone, too.
    async fn record(&self, ingested: &ArtefactIngested) -> Result<(), ProvenanceFailure> {
        let attestation: Digest = ingested.digest.parse()?;
        match self.recorded(ingested, &attestation).await {
            Err(ProvenanceFailure::Attestation(AttestationError::Missing(_)))
                if !self.is_held(&attestation).await? =>
            {
                Ok(())
            }
            outcome => outcome,
        }
    }
}

impl<A: Attestations, R: ProvenanceRecords, H: HeldMediaTypes> ProvenanceRecording<A, R, H> {
    async fn is_held(&self, attestation: &Digest) -> Result<bool, ProvenanceFailure> {
        Ok(!self.held.media_types_of(attestation).await?.is_empty())
    }

    async fn recorded(
        &self,
        ingested: &ArtefactIngested,
        attestation: &Digest,
    ) -> Result<(), ProvenanceFailure> {
        let Some(bundle) = self
            .attestations
            .attached_bundle(attestation, &ingested.media_type)
            .await?
        else {
            return Ok(());
        };
        if let Ok(claim) = ProvenanceClaim::read(&bundle.content, &bundle.subject) {
            self.records
                .keep(&bundle.subject, attestation, &claim)
                .await?;
        } else if let Ok(claim) = LevelsClaim::read(&bundle.content, &bundle.subject) {
            self.records
                .keep_levels(&bundle.subject, attestation, &claim)
                .await?;
        }
        Ok(())
    }
}
