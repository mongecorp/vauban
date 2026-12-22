//! From `artefact.ingested` to a recorded composition: the analysis ingest never waits for.

use vauban_identity_contract::PrincipalId;
use vauban_registry::contract::{ArtefactIngested, DeclaredPackage, NPM_TARBALL};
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
        let declared = ingested
            .declared
            .as_ref()
            .and_then(|declared| declared_occurrence(declared, &digest));
        let supplied = self
            .manifests
            .supplied_sbom(&digest, &ingested.media_type)
            .await?;
        if let Some(document) = supplied {
            return self.record_supplied(ingested, &digest, document).await;
        }
        if self.records.is_recorded(&digest).await? {
            if let Some(declared) = &declared {
                self.records
                    .add_declared(
                        &ingested.repository,
                        &ingested.media_type,
                        &digest,
                        declared,
                    )
                    .await?;
            }
            return Ok(());
        }
        let layers = match ingested.media_type == NPM_TARBALL {
            true => vec![digest.clone()],
            false => match self.manifests.layers(&digest, &ingested.media_type).await? {
                Some(layers) => layers,
                None => return Ok(()),
            },
        };
        let composition = self.extractor.extract(&layers).await?;
        let composition = composition.declaring(declared);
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

/// The package an artefact is held as, found at its own digest; none for an ecosystem not read.
fn declared_occurrence(declared: &DeclaredPackage, digest: &Digest) -> Option<Occurrence> {
    let (package_type, separator) = match declared.ecosystem.as_str() {
        "npm" => (PackageType::Npm, '/'),
        "maven" => (PackageType::Maven, ':'),
        _ => return None,
    };
    let (namespace, name) = match declared.name.split_once(separator) {
        Some((namespace, name)) => (Some(namespace.to_owned()), name.to_owned()),
        None => (None, declared.name.clone()),
    };
    let package = Package {
        package_type,
        namespace,
        name,
        version: declared.version.clone(),
        architecture: None,
        licence: Licence::Undetermined,
        source: None,
    };
    Some(Occurrence {
        component: Component::of(package, None),
        path: digest.to_string(),
        layer: digest.clone(),
    })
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
