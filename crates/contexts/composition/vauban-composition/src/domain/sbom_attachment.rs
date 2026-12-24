//! From a recorded composition to its canonical SBOM, attached to the artefact as a referrer
//! while its repository holds it.

use vauban_registry::contract::{AttachError, AttachReferrer, ReferrerDocument};
use vauban_storage::contract::Digest;

use crate::application::port::{AttachSbom, SbomFailure};
use crate::contract::{ArtefactCompositions, CompositionRecorded};
use crate::domain::{IMAGE_MANIFESTS, Sbom};

pub struct SbomAttachment<C, A> {
    compositions: C,
    attachment: A,
}

impl<C, A> SbomAttachment<C, A> {
    pub fn new(compositions: C, attachment: A) -> Self {
        Self {
            compositions,
            attachment,
        }
    }
}

impl<C: ArtefactCompositions, A: AttachReferrer> AttachSbom for SbomAttachment<C, A> {
    async fn attach(&self, recorded: &CompositionRecorded) -> Result<(), SbomFailure> {
        if !has_referrers(&recorded.media_type) {
            return Ok(());
        }
        let (repository, digest) = (recorded.repository.as_str(), recorded.digest.as_str());
        let subject: Digest = digest.parse()?;
        let quality = self
            .compositions
            .quality(digest)
            .await?
            .ok_or_else(|| SbomFailure::NotRecorded(digest.to_owned()))?;
        let occurrences = self.compositions.occurrences(digest).await?;
        let facts_version = self.compositions.facts_version(digest).await?;
        let sbom = Sbom::canonical(&subject, facts_version, &quality, &occurrences);
        let document = ReferrerDocument {
            repository: repository.to_owned(),
            subject,
            artifact_type: Sbom::MEDIA_TYPE.to_owned(),
            media_type: Sbom::MEDIA_TYPE.to_owned(),
            content: sbom.as_bytes().to_vec(),
            file_name: Sbom::FILE_NAME.to_owned(),
        };
        match self.attachment.attach(&document).await {
            Err(AttachError::SubjectNotHeld(_)) => Ok(()),
            attached => attached.map(|_| ()).map_err(SbomFailure::from),
        }
    }
}

/// Whether an artefact ingested as `media_type` can have a referrer attached: an image, or one
/// recorded before its media type was named, as only images were then.
fn has_referrers(media_type: &str) -> bool {
    media_type.is_empty() || IMAGE_MANIFESTS.contains(&media_type)
}
