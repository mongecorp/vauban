//! From `artefact.ingested` to a recorded composition: the analysis ingest never waits for.

use vauban_registry::contract::ArtefactIngested;
use vauban_storage::contract::Digest;

use crate::application::port::{
    ComposeArtefact, CompositionFailure, CompositionRecords, ExtractComposition, ImageManifests,
};

pub struct Composer<M, E, R> {
    manifests: M,
    extractor: E,
    records: R,
}

impl<M, E, R> Composer<M, E, R> {
    pub fn new(manifests: M, extractor: E, records: R) -> Self {
        Self {
            manifests,
            extractor,
            records,
        }
    }
}

impl<M, E, R> ComposeArtefact for Composer<M, E, R>
where
    M: ImageManifests,
    E: ExtractComposition,
    R: CompositionRecords,
{
    async fn compose(&self, ingested: &ArtefactIngested) -> Result<(), CompositionFailure> {
        let digest: Digest = ingested.digest.parse()?;
        if self.records.is_recorded(&digest).await? {
            return Ok(());
        }
        let Some(layers) = self.manifests.layers(&digest, &ingested.media_type).await? else {
            return Ok(());
        };
        let composition = self.extractor.extract(&layers).await?;
        self.records
            .record(&ingested.repository, &digest, &composition)
            .await?;
        Ok(())
    }
}
