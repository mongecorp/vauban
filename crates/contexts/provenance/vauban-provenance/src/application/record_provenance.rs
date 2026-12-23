//! From `artefact.ingested` to a kept signature or provenance claim, when the artefact is an
//! attestation.

use vauban_registry::contract::ArtefactIngested;
use vauban_registry::contract::HeldMediaTypes;
use vauban_storage::contract::Digest;

use super::port::{
    AttestationError, Attestations, ProvenanceFailure, ProvenanceRecords, RecordProvenance,
    SignatureChecks, SignatureRecords,
};
use crate::domain::{AttachedContent, LevelsClaim, ProvenanceClaim};

pub struct ProvenanceRecording<A, R, S, H> {
    attestations: A,
    records: R,
    signatures: S,
    held: H,
}

impl<A, R, S, H> ProvenanceRecording<A, R, S, H> {
    pub fn new(attestations: A, records: R, signatures: S, held: H) -> Self {
        Self {
            attestations,
            records,
            signatures,
            held,
        }
    }
}

impl<A, R, S, H> RecordProvenance for ProvenanceRecording<A, R, S, H>
where
    A: Attestations,
    R: ProvenanceRecords + SignatureRecords,
    S: SignatureChecks,
    H: HeldMediaTypes,
{
    /// A signature is kept as it checks against the trusted root; an attestation of anything but
    /// SLSA v1 provenance or a verification summary about its subject is kept unread; one no
    /// repository holds any longer, its documents gone, too.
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

impl<A, R, S, H> ProvenanceRecording<A, R, S, H>
where
    A: Attestations,
    R: ProvenanceRecords + SignatureRecords,
    S: SignatureChecks,
    H: HeldMediaTypes,
{
    async fn is_held(&self, attestation: &Digest) -> Result<bool, ProvenanceFailure> {
        Ok(!self.held.media_types_of(attestation).await?.is_empty())
    }

    async fn recorded(
        &self,
        ingested: &ArtefactIngested,
        attestation: &Digest,
    ) -> Result<(), ProvenanceFailure> {
        if let Some(attached) = self
            .attestations
            .attached_layers(attestation, &ingested.media_type)
            .await?
        {
            let content = AttachedContent::read(attached.subject.as_ref(), &attached.layers);
            self.records
                .keep_attached_content(attestation, &content)
                .await?;
        }
        let Some(bundle) = self
            .attestations
            .attached_bundle(attestation, &ingested.media_type)
            .await?
        else {
            return self.keep_tag_signatures(ingested, attestation).await;
        };
        if let Some(check) = self
            .signatures
            .checked(&bundle.content, &bundle.subject)
            .await
        {
            self.records
                .keep_signature(&bundle.subject, attestation, &bundle.digest, &check)
                .await?;
            return Ok(());
        }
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

impl<A, R, S, H> ProvenanceRecording<A, R, S, H>
where
    A: Attestations,
    R: ProvenanceRecords + SignatureRecords,
    S: SignatureChecks,
{
    /// Keeps each signature cosign 2 stored under an image's tag, as the tag's image's.
    async fn keep_tag_signatures(
        &self,
        ingested: &ArtefactIngested,
        manifest: &Digest,
    ) -> Result<(), ProvenanceFailure> {
        let signed = self
            .attestations
            .signed_under_tags(&ingested.repository, manifest, &ingested.media_type)
            .await?;
        for signed in signed {
            let check = self.signatures.checked_under_tag(&signed).await;
            self.records
                .keep_signature(&signed.image, &signed.signature, &signed.manifest, &check)
                .await?;
        }
        Ok(())
    }
}
