mod artefact_activity;
mod artefact_attachments;
mod artefact_holdings;
mod artefact_placements;
mod artefact_tags;
mod attach_referrer;
mod attached_manifests;
mod held_artefacts;
mod image_manifest;
mod images_of_indexes;
mod ingest_activity;
mod listing_indexes;
mod promotion_targets;
mod readable_authorities;
mod referenced_blobs;
mod registry_progress;

use serde::{Deserialize, Serialize};

pub use artefact_activity::{ActivityError, ArtefactActivity};
pub use artefact_attachments::{
    ArtefactAttachments, HeldReferrers, MOST_ATTACHMENTS, SIGNED_KINDS,
};
pub use artefact_holdings::{
    ArtefactHoldings, EnforcedHoldings, Holding, HoldingCursor, HoldingsByRepository,
    HoldingsError, ReleasedHoldings, RepositoryHoldings,
};
pub use artefact_placements::{
    ArtefactPlacements, HeldMediaTypes, HeldPackage, Placement, PlacementsAmong, PlacementsError,
    Pulled, PulledPlacements,
};
pub use artefact_tags::{ArtefactTags, ManifestTags};
pub use attach_referrer::{AttachError, AttachReferrer, ReferrerDocument};
pub use attached_manifests::{AttachedManifest, AttachedManifests, AttachedPage, ManifestCursor};
pub use held_artefacts::{HeldArtefact, HeldArtefactsUnavailable, HeldUnder};
pub use image_manifest::{Descriptor, ImageManifest, UnreadableManifest};
pub use images_of_indexes::{ImagesOfIndexes, ListedImage, ListedPlatform};
pub use ingest_activity::{IngestActivity, IngestActivityUnavailable};
pub use listing_indexes::ListingIndexes;
pub use promotion_targets::{PROMOTION_TARGETS, PromotionTargets, PromotionTargetsError};
pub use readable_authorities::{ReadableAuthorities, ReadableAuthoritiesUnavailable};
pub use referenced_blobs::{ReferencedBlobs, ReferencedBlobsError};
pub use registry_progress::{Progress, ProgressUnavailable, RegistryProgress};

/// The outbox topic of [`EnforcementEnabled`].
pub const ENFORCEMENT_ENABLED: &str = "repository.enforcement_enabled";

/// A declared repository began enforcing policy on every pull.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnforcementEnabled {
    pub repository: String,
}

/// The outbox topic of [`RepositoryDeclaredItself`].
pub const REPOSITORY_DECLARED_ITSELF: &str = "repository.declared_itself";

/// A repository reached below a declared one answers to a declaration of its own from now on.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RepositoryDeclaredItself {
    pub repository: String,
}

/// The manifest media types the registry pulls through and promotes: OCI's and Docker's.
pub const OCI_MANIFEST_TYPES: [&str; 4] = [
    "application/vnd.oci.image.index.v1+json",
    "application/vnd.oci.image.manifest.v1+json",
    "application/vnd.docker.distribution.manifest.list.v2+json",
    "application/vnd.docker.distribution.manifest.v2+json",
];

/// Those of them that list images: OCI's index and Docker's manifest list.
pub const OCI_INDEX_TYPES: [&str; 2] = [
    "application/vnd.oci.image.index.v1+json",
    "application/vnd.docker.distribution.manifest.list.v2+json",
];

/// The media type an npm version's tarball is ingested as: npm registers none of its own.
pub const NPM_TARBALL: &str = "application/vnd.vauban.npm.tarball+gzip";

/// The media type a Maven release's main jar is ingested as.
pub const MAVEN_JAR: &str = "application/java-archive";

/// The media type a Maven release that holds only its pom is listed as; never ingested nor judged.
pub const MAVEN_POM: &str = "application/vnd.vauban.maven.pom+xml";

/// The media type a crate is ingested as: Cargo registers none of its own.
pub const CARGO_CRATE: &str = "application/vnd.vauban.cargo.crate+gzip";

/// The media types of what one file packs whole: a package's version, never an image.
pub const PACKAGE_TYPES: [&str; 3] = [NPM_TARBALL, MAVEN_JAR, CARGO_CRATE];

/// The outbox topic of [`ArtefactIngested`].
pub const ARTEFACT_INGESTED: &str = "artefact.ingested";

/// A manifest was pushed and is durable: analysis may begin.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArtefactIngested {
    pub repository: String,
    pub digest: String,
    pub media_type: String,
    /// The principal whose push it was, by id; Vauban's own when it pulled through or attached.
    #[serde(default)]
    pub pushed_by: Option<String>,
    /// Whether it was pulled through from an upstream, rather than pushed or attached.
    #[serde(default)]
    pub is_pulled_through: bool,
    /// The package the registry holds these bytes as, from the name they were published, deployed
    /// or fetched under, not what they say of themselves; none for an image.
    #[serde(default)]
    pub held_as: Option<HeldAs>,
}

/// The outbox topic of [`ArtefactHeldAs`].
pub const ARTEFACT_HELD_AS: &str = "artefact.held_as";

/// Bytes ingested before the package they are held as was named with them: composition adds it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArtefactHeldAs {
    pub repository: String,
    pub digest: String,
    pub media_type: String,
    pub held_as: HeldAs,
}

/// A package as a repository holds it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HeldAs {
    pub ecosystem: HeldEcosystem,
    /// An npm scope with its `@`, or a Maven group.
    pub namespace: Option<String>,
    pub name: String,
    pub version: String,
}

/// The ecosystems a repository holds packages of.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum HeldEcosystem {
    Npm,
    Maven,
    Cargo,
}

impl HeldAs {
    /// An npm package, its scope taken from a scoped name.
    pub fn npm(package: &str, version: &str) -> Self {
        let (namespace, name) = match package.split_once('/') {
            Some((scope, name)) => (Some(scope.to_owned()), name.to_owned()),
            None => (None, package.to_owned()),
        };
        Self {
            ecosystem: HeldEcosystem::Npm,
            namespace,
            name,
            version: version.to_owned(),
        }
    }

    /// A crate, by its name as published.
    pub fn cargo(crate_name: &str, version: &str) -> Self {
        Self {
            ecosystem: HeldEcosystem::Cargo,
            namespace: None,
            name: crate_name.to_owned(),
            version: version.to_owned(),
        }
    }

    /// A Maven artefact, its group as its namespace.
    pub fn maven(group: &str, artifact: &str, version: &str) -> Self {
        Self {
            ecosystem: HeldEcosystem::Maven,
            namespace: Some(group.to_owned()),
            name: artifact.to_owned(),
            version: version.to_owned(),
        }
    }
}

/// The outbox topic of [`AttachmentsWanted`].
pub const ATTACHMENTS_WANTED: &str = "registry.attachments_wanted";

/// An image a remote repository holds was refused for want of a signature or a provenance: a worker
/// asks its upstream again what is attached to it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttachmentsWanted {
    pub repository: String,
    pub digest: String,
}

/// The outbox topic of [`UpstreamPackumentStale`].
pub const UPSTREAM_PACKUMENT_STALE: &str = "registry.upstream_packument_stale";

/// A remote repository read a package's upstream document older than the interval: a worker
/// reads it again.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpstreamPackumentStale {
    pub repository: String,
    pub package: String,
}

/// The outbox topic of [`MavenSbomSupplied`].
pub const MAVEN_SBOM_SUPPLIED: &str = "maven.sbom_supplied";

/// A release holds both its main archive and a CycloneDX SBOM its deployer supplied for it:
/// composition reconciles the SBOM's claims with what it read of the archive.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MavenSbomSupplied {
    pub repository: String,
    /// The digest of the release's main archive.
    pub subject: String,
    /// The digest of the SBOM.
    pub sbom: String,
    /// The principal who deployed the SBOM.
    pub supplied_by: String,
}

/// The outbox topic of [`HoldingsChanged`].
pub const HOLDINGS_CHANGED: &str = "artefact.holdings_changed";

/// A repository began or stopped holding the artefact.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HoldingsChanged {
    pub digest: String,
}

/// The outbox topic of [`RepositoryHoldingsChanged`].
pub const REPOSITORY_HOLDINGS_CHANGED: &str = "repository.holdings_changed";

/// Every holding under the repository changed at once: it became, or stopped being, immutable, or
/// was declared itself.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RepositoryHoldingsChanged {
    pub repository: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_an_ingestion_an_earlier_release_wrote_as_held_as_nothing() {
        let ingested: ArtefactIngested = serde_json::from_value(serde_json::json!({
            "repository": "npm/team",
            "digest": "sha256:00",
            "media_type": NPM_TARBALL,
        }))
        .expect("an event of an earlier release");

        assert_eq!(ingested.held_as, None);
    }

    #[test]
    fn reads_an_ingestion_a_later_release_wrote_with_what_it_does_not_know() {
        let ingested: Result<ArtefactIngested, _> = serde_json::from_value(serde_json::json!({
            "repository": "npm/team",
            "digest": "sha256:00",
            "media_type": NPM_TARBALL,
            "held_as": { "ecosystem": "npm", "namespace": "@acme", "name": "pad", "version": "1.0.0" },
            "named_later": true,
        }));

        assert!(ingested.is_ok(), "{ingested:?}");
    }

    #[test]
    fn holds_a_scoped_npm_package_under_its_scope() {
        assert_eq!(
            HeldAs::npm("@acme/pad", "1.0.0").namespace.as_deref(),
            Some("@acme")
        );
    }
}
