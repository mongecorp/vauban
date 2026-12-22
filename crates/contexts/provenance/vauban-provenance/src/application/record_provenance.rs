//! From `artefact.ingested` to a kept provenance claim, when the artefact is an attestation.

use vauban_registry::contract::ArtefactIngested;
use vauban_storage::contract::Digest;

use super::port::{Attestations, ProvenanceFailure, ProvenanceRecords, RecordProvenance};
use crate::domain::{LevelsClaim, ProvenanceClaim};

pub struct ProvenanceRecording<A, R> {
    attestations: A,
    records: R,
}

impl<A, R> ProvenanceRecording<A, R> {
    pub fn new(attestations: A, records: R) -> Self {
        Self {
            attestations,
            records,
        }
    }
}

impl<A: Attestations, R: ProvenanceRecords> RecordProvenance for ProvenanceRecording<A, R> {
    /// An attestation of anything but SLSA v1 provenance or a verification summary about its
    /// subject is kept unread.
    async fn record(&self, ingested: &ArtefactIngested) -> Result<(), ProvenanceFailure> {
        let attestation: Digest = ingested.digest.parse()?;
        let Some(bundle) = self
            .attestations
            .attached_bundle(&attestation, &ingested.media_type)
            .await?
        else {
            return Ok(());
        };
        if let Ok(claim) = ProvenanceClaim::read(&bundle.content, &bundle.subject) {
            self.records
                .keep(&bundle.subject, &attestation, &claim)
                .await?;
        } else if let Ok(claim) = LevelsClaim::read(&bundle.content, &bundle.subject) {
            self.records
                .keep_levels(&bundle.subject, &attestation, &claim)
                .await?;
        }
        Ok(())
    }
}
