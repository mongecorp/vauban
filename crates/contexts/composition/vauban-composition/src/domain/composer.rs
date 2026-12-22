//! From `artefact.ingested` to a recorded composition: the analysis ingest never waits for.

use vauban_identity_contract::PrincipalId;
use vauban_registry::contract::{
    ArtefactHeldAs, ArtefactIngested, HeldAs, HeldEcosystem, MAVEN_JAR, NPM_TARBALL,
};
use vauban_storage::contract::Digest;

use super::{Component, Occurrence, Package, PackageType, SuppliedClaims};
use crate::application::port::{
    ComposeArtefact, CompositionFailure, CompositionRecords, ExtractComposition, ImageManifests,
    SuppliedDocument,
};
use crate::contract::Licence;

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
        let held_as = ingested
            .held_as
            .as_ref()
            .map(|held_as| held_as_occurrence(held_as, &digest));
        let supplied = self
            .manifests
            .supplied_sbom(&digest, &ingested.media_type)
            .await?;
        if let Some(document) = supplied {
            return self.record_supplied(ingested, &digest, document).await;
        }
        if self.records.is_recorded(&digest).await? {
            if let Some(held_as) = &held_as {
                self.records
                    .add_held_as(&ingested.repository, &ingested.media_type, &digest, held_as)
                    .await?;
            }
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
        let composition = composition.holding_as(held_as.clone());
        self.records
            .record(
                &ingested.repository,
                &ingested.media_type,
                &digest,
                &composition,
                held_as.as_ref(),
            )
            .await?;
        Ok(())
    }

    async fn hold_as(&self, held: &ArtefactHeldAs) -> Result<(), CompositionFailure> {
        let digest: Digest = held.digest.parse()?;
        let occurrence = held_as_occurrence(&held.held_as, &digest);
        let is_composed = self
            .records
            .add_held_as(&held.repository, &held.media_type, &digest, &occurrence)
            .await?;
        if !is_composed {
            return Err(CompositionFailure::NotComposedYet);
        }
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

/// The package an artefact is held as, found at its own digest.
fn held_as_occurrence(held_as: &HeldAs, digest: &Digest) -> Occurrence {
    let package_type = match held_as.ecosystem {
        HeldEcosystem::Npm => PackageType::Npm,
        HeldEcosystem::Maven => PackageType::Maven,
    };
    let package = Package {
        package_type,
        namespace: held_as.namespace.clone(),
        name: held_as.name.clone(),
        version: held_as.version.clone(),
        architecture: None,
        licence: Licence::Undetermined,
        source: None,
    };
    Occurrence {
        component: Component::of(package, None),
        path: digest.to_string(),
        layer: digest.clone(),
    }
}
