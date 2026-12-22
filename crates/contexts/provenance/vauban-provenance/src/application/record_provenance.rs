//! From `artefact.ingested` to a kept signature or provenance claim, when the artefact is an
//! attestation.

use vauban_registry::contract::ArtefactIngested;
use vauban_storage::contract::Digest;

use super::port::{
    Attestations, ProvenanceFailure, ProvenanceRecords, RecordProvenance, SignatureChecks,
    SignatureRecords,
};
use crate::domain::{LevelsClaim, ProvenanceClaim};

pub struct ProvenanceRecording<A, R, S> {
    attestations: A,
    records: R,
    signatures: S,
}

impl<A, R, S> ProvenanceRecording<A, R, S> {
    pub fn new(attestations: A, records: R, signatures: S) -> Self {
        Self {
            attestations,
            records,
            signatures,
        }
    }
}

impl<A, R, S> RecordProvenance for ProvenanceRecording<A, R, S>
where
    A: Attestations,
    R: ProvenanceRecords + SignatureRecords,
    S: SignatureChecks,
{
    /// A signature is kept as it checks against the trusted root; an attestation of anything but
    /// SLSA v1 provenance or a verification summary about its subject is kept unread.
    async fn record(&self, ingested: &ArtefactIngested) -> Result<(), ProvenanceFailure> {
        let attestation: Digest = ingested.digest.parse()?;
        let Some(bundle) = self
            .attestations
            .attached_bundle(&attestation, &ingested.media_type)
            .await?
        else {
            return Ok(());
        };
        if let Some(check) = self
            .signatures
            .checked(&bundle.content, &bundle.subject)
            .await
        {
            self.records
                .keep_signature(&bundle.subject, &attestation, &bundle.digest, &check)
                .await?;
            return Ok(());
        }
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
