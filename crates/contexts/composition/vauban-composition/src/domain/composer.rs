//! From `artefact.ingested` to a recorded composition: the analysis ingest never waits for.

use vauban_identity_contract::PrincipalId;
use vauban_registry::contract::{ArtefactIngested, HeldMediaTypes, NPM_TARBALL};
use vauban_storage::contract::Digest;

use super::SuppliedClaims;
use crate::application::port::{
    ComposeArtefact, CompositionFailure, CompositionRecords, ExtractComposition, ImageManifests,
    SuppliedDocument,
};

pub struct Composer<M, E, R, H> {
    manifests: M,
    extractor: E,
    records: R,
    held: H,
}

impl<M, E, R, H> Composer<M, E, R, H> {
    pub fn new(manifests: M, extractor: E, records: R, held: H) -> Self {
        Self {
            manifests,
            extractor,
            records,
            held,
        }
    }
}

impl<M, E, R, H> ComposeArtefact for Composer<M, E, R, H>
where
    M: ImageManifests,
    E: ExtractComposition,
    R: CompositionRecords,
    H: HeldMediaTypes,
{
    /// An artefact no repository holds any longer, its documents gone, is left uncomposed.
    async fn compose(&self, ingested: &ArtefactIngested) -> Result<(), CompositionFailure> {
        let digest: Digest = ingested.digest.parse()?;
        match self.composed(ingested, &digest).await {
            Err(failure) if failure.is_permanent() && !self.is_held(&digest).await? => Ok(()),
            outcome => outcome,
        }
    }
}

impl<M, E, R, H> Composer<M, E, R, H>
where
    M: ImageManifests,
    E: ExtractComposition,
    R: CompositionRecords,
    H: HeldMediaTypes,
{
    async fn is_held(&self, digest: &Digest) -> Result<bool, CompositionFailure> {
        Ok(!self.held.media_types_of(digest).await?.is_empty())
    }

    async fn composed(
        &self,
        ingested: &ArtefactIngested,
        digest: &Digest,
    ) -> Result<(), CompositionFailure> {
        let supplied = self
            .manifests
            .supplied_sbom(digest, &ingested.media_type)
            .await?;
        if let Some(document) = supplied {
            return self.record_supplied(ingested, digest, document).await;
        }
        if self.records.is_recorded(digest).await? {
            return Ok(());
        }
        let layers = match ingested.media_type == NPM_TARBALL {
            true => vec![digest.clone()],
            false => match self.manifests.layers(digest, &ingested.media_type).await? {
                Some(layers) => layers,
                None => return Ok(()),
            },
        };
        let composition = self.extractor.extract(&layers).await?;
        self.records
            .record(
                &ingested.repository,
                &ingested.media_type,
                digest,
                &composition,
            )
            .await?;
        Ok(())
    }
}

impl<M, E, R: CompositionRecords, H> Composer<M, E, R, H> {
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
