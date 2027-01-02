//! From `artefact.ingested` to a recorded composition: the analysis ingest never waits for.

use vauban_identity_contract::PrincipalId;
use vauban_registry::contract::HeldMediaTypes;
use vauban_registry::contract::{
    ArtefactHeldAs, ArtefactIngested, CARGO_CRATE, HeldAs, HeldEcosystem, MAVEN_JAR,
    MavenSbomSupplied, NPM_TARBALL,
};
use vauban_storage::contract::Digest;

use super::{Component, Composition, Occurrence, Package, PackageType, SuppliedClaims};
use crate::application::port::{
    ComposeArtefact, CompositionFailure, CompositionRecords, ExtractComposition, ImageManifests,
    LearntComposability, ManifestError, SuppliedDocument,
};
use crate::contract::{Licence, UnknownReason};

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
    R: CompositionRecords + LearntComposability,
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

    /// A name held for bytes no repository holds any longer is let go, never composed.
    async fn hold_as(&self, held: &ArtefactHeldAs) -> Result<(), CompositionFailure> {
        let digest: Digest = held.digest.parse()?;
        let occurrence = held_as_occurrence(&held.held_as, &digest);
        let is_composed = self
            .records
            .add_held_as(&held.repository, &held.media_type, &digest, &occurrence)
            .await?;
        if !is_composed && self.is_held(&digest).await? {
            return Err(CompositionFailure::NotComposedYet);
        }
        Ok(())
    }

    async fn supply(&self, supplied: &MavenSbomSupplied) -> Result<(), CompositionFailure> {
        let subject: Digest = supplied.subject.parse()?;
        let sbom: Digest = supplied.sbom.parse()?;
        let document = match self.manifests.supplied_document(&sbom).await {
            Ok(content) => SuppliedDocument { subject, content },
            Err(ManifestError::Missing(_)) => return Ok(()),
            Err(error) => return Err(error.into()),
        };
        self.record_supplied(
            &supplied.repository,
            Some(&supplied.supplied_by),
            false,
            &sbom,
            document,
        )
        .await
    }
}

impl<M, E, R, H> Composer<M, E, R, H>
where
    M: ImageManifests,
    E: ExtractComposition,
    R: CompositionRecords + LearntComposability,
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
        let held_as = ingested
            .held_as
            .as_ref()
            .map(|held_as| held_as_occurrence(held_as, digest));
        let supplied = self
            .manifests
            .supplied_sbom(digest, &ingested.media_type)
            .await?;
        if let Some(document) = supplied {
            self.record_supplied(
                &ingested.repository,
                ingested.pushed_by.as_deref(),
                ingested.is_pulled_through,
                digest,
                document,
            )
            .await?;
            if self
                .manifests
                .is_supplied_sbom(digest, &ingested.media_type)
                .await?
            {
                return Ok(self
                    .records
                    .learn(digest, &ingested.media_type, false)
                    .await?);
            }
        }
        if self.records.is_recorded(digest).await? {
            if let Some(held_as) = &held_as {
                self.records
                    .add_held_as(&ingested.repository, &ingested.media_type, digest, held_as)
                    .await?;
            }
            return Ok(());
        }
        let composition = match ingested.media_type.as_str() {
            MAVEN_JAR => {
                self.records
                    .learn(digest, &ingested.media_type, true)
                    .await?;
                self.extractor.extract_java_archive(digest).await?
            }
            NPM_TARBALL => {
                self.records
                    .learn(digest, &ingested.media_type, true)
                    .await?;
                self.extractor.extract_npm_tarball(digest).await?
            }
            CARGO_CRATE => {
                self.records
                    .learn(digest, &ingested.media_type, true)
                    .await?;
                self.extractor.extract_crate(digest).await?
            }
            media_type => match self.manifests.layers(digest, media_type).await {
                Ok(Some(layers)) => {
                    self.records
                        .learn(digest, &ingested.media_type, true)
                        .await?;
                    self.extractor.extract(&layers).await?
                }
                Ok(None) => {
                    return Ok(self
                        .records
                        .record_never_composed(&ingested.repository, media_type, digest)
                        .await?);
                }
                Err(ManifestError::Unreadable { detail, .. }) => {
                    self.records
                        .learn(digest, &ingested.media_type, true)
                        .await?;
                    Composition::unknown(UnknownReason::UnreadableManifest { detail })
                }
                Err(error) => return Err(error.into()),
            },
        };
        let composition = composition.holding_as(held_as.clone());
        self.records
            .record(
                &ingested.repository,
                &ingested.media_type,
                digest,
                &composition,
                held_as.as_ref(),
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
        repository: &str,
        supplied_by: Option<&str>,
        is_pulled_through: bool,
        sbom: &Digest,
        document: SuppliedDocument,
    ) -> Result<(), CompositionFailure> {
        let vauban = PrincipalId::SYSTEM.as_uuid().to_string();
        let Some(supplier) = supplied_by.filter(|by| is_pulled_through || *by != vauban) else {
            return Ok(());
        };
        let Ok(claims) = SuppliedClaims::read(&document.content) else {
            return Ok(());
        };
        self.records
            .record_supplied(repository, &document.subject, sbom, supplier, &claims)
            .await?;
        Ok(())
    }
}

/// The package an artefact is held as, found at its own digest.
fn held_as_occurrence(held_as: &HeldAs, digest: &Digest) -> Occurrence {
    let package_type = match held_as.ecosystem {
        HeldEcosystem::Npm => PackageType::Npm,
        HeldEcosystem::Maven => PackageType::Maven,
        HeldEcosystem::Cargo => PackageType::Cargo,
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
        path: held_path(held_as),
        layer: digest.clone(),
    }
}

/// Where the client put the bytes in their repository, the path the identity was read from.
fn held_path(held_as: &HeldAs) -> String {
    let (name, version) = (&held_as.name, &held_as.version);
    match (held_as.ecosystem, &held_as.namespace) {
        (HeldEcosystem::Maven, group) => {
            let group = group.as_deref().unwrap_or_default().replace('.', "/");
            format!("{group}/{name}/{version}/{name}-{version}.jar")
        }
        (HeldEcosystem::Npm, Some(scope)) => format!("{scope}/{name}/-/{name}-{version}.tgz"),
        (HeldEcosystem::Npm, None) => format!("{name}/-/{name}-{version}.tgz"),
        (HeldEcosystem::Cargo, _) => format!("{name}/{version}/download"),
    }
}
