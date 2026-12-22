//! From `artefact.ingested` to a recorded composition: the analysis ingest never waits for.

use vauban_identity_contract::PrincipalId;
use vauban_registry::contract::{ArtefactIngested, MAVEN_JAR, NPM_TARBALL};
use vauban_storage::contract::Digest;

use super::SuppliedClaims;
use crate::application::port::{
    ComposeArtefact, CompositionFailure, CompositionRecords, ExtractComposition, ImageManifests,
    SuppliedDocument,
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
        let supplied = self
            .manifests
            .supplied_sbom(&digest, &ingested.media_type)
            .await?;
        if let Some(document) = supplied {
            return self.record_supplied(ingested, &digest, document).await;
        }
        if self.records.is_recorded(&digest).await? {
            return Ok(());
        }
        let composition = match ingested.media_type.as_str() {
            MAVEN_JAR => self.extractor.extract_java_archive(&digest).await?,
            NPM_TARBALL => {
                self.extractor
                    .extract(std::slice::from_ref(&digest))
                    .await?
            }
            media_type => match self.manifests.layers(&digest, media_type).await? {
                Some(layers) => self.extractor.extract(&layers).await?,
                None => return Ok(()),
            },
        };
        self.records
            .record(
                &ingested.repository,
                &ingested.media_type,
                &digest,
                &composition,
            )
            .await?;
        Ok(())
    }
}

impl<M, E, R: CompositionRecords> Composer<M, E, R> {
    /// An SBOM Vauban attached itself, or one nobody can be named for, supplies nothing; one
    /// that cannot be read claims nothing.
    async fn record_supplied(
        &self,
        ingested: &ArtefactIngested,
        sbom: &Digest,
        document: SuppliedDocument,
    ) -> Result<(), CompositionFailure> {
        let vauban = PrincipalId::SYSTEM.as_uuid().to_string();
        let Some(supplier) = ingested.pushed_by.as_deref().filter(|by| *by != vauban) else {
            return Ok(());
        };
        let Ok(claims) = SuppliedClaims::read(&document.content) else {
            return Ok(());
        };
        self.records
            .record_supplied(&document.subject, sbom, supplier, &claims)
            .await?;
        Ok(())
    }
}
