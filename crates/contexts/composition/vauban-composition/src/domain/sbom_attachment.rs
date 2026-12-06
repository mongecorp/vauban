//! From a recorded composition to its canonical SBOM, attached to the artefact as a referrer.

use vauban_registry::contract::{AttachReferrer, ReferrerDocument};
use vauban_storage::contract::Digest;

use crate::application::port::{AttachSbom, SbomFailure};
use crate::contract::ArtefactCompositions;
use crate::domain::Sbom;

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
    async fn attach(&self, repository: &str, digest: &str) -> Result<(), SbomFailure> {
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
        };
        self.attachment.attach(&document).await?;
        Ok(())
    }
}
