use std::collections::HashMap;
use std::future::Future;
use time::OffsetDateTime;
pub use vauban_composition_contract::{
    ReadModelError, RecordedCompositions, UndeterminedCompositions,
};
use vauban_storage::contract::Digest;

use super::{Component, CompositionQuality, Occurrence};

/// What composition has recorded about an artefact, by manifest digest.
pub trait ArtefactCompositions: Send + Sync {
    /// `None` until the artefact's composition is recorded.
    fn quality(
        &self,
        digest: &str,
    ) -> impl Future<Output = Result<Option<CompositionQuality>, ReadModelError>> + Send;

    fn occurrences(
        &self,
        digest: &str,
    ) -> impl Future<Output = Result<Vec<Occurrence>, ReadModelError>> + Send;

    /// `artefact_facts_version`: bumped by every composition or provenance write.
    fn facts_version(
        &self,
        digest: &str,
    ) -> impl Future<Output = Result<i64, ReadModelError>> + Send;

    /// The quality recorded of each of a page of digests; a digest absent from the answer is
    /// not composed yet.
    fn quality_among(
        &self,
        digests: &[String],
    ) -> impl Future<Output = Result<HashMap<String, CompositionQuality>, ReadModelError>> + Send;

    /// The occurrences of each of a page of digests, each in `occurrences`' order; a digest absent
    /// from the answer has none recorded, composed or not.
    fn occurrences_among(
        &self,
        digests: &[String],
    ) -> impl Future<Output = Result<HashMap<String, Vec<Occurrence>>, ReadModelError>> + Send;
}

/// What kinds of package artefacts are made of.
pub trait PackageKinds: Send + Sync {
    /// Each kind recorded of each of a page of digests, once, with how many components are of it;
    /// a digest absent from the answer has none recorded.
    fn kinds_among(
        &self,
        digests: &[String],
    ) -> impl Future<Output = Result<HashMap<String, Vec<PackageKind>>, ReadModelError>> + Send;
}

/// The packages of one type and, where their purl states it, one distribution's release.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PackageKind {
    pub purl_type: String,
    /// `<distribution>-<VERSION_ID>`, as the purl's `distro` qualifier reads.
    pub distro: Option<String>,
    pub components: u64,
}

/// Why composition has recorded nothing of an artefact, asked of one it has nothing of.
pub trait AwaitedCompositions: Send + Sync {
    fn why_uncomposed(
        &self,
        digest: &Digest,
    ) -> impl Future<Output = Result<Uncomposed, ReadModelError>> + Send;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Uncomposed {
    /// An image or an npm tarball still to be recorded.
    Awaited,
    /// One that nothing will record until an operator acts.
    GivenUp,
    /// What composition records nothing of: an image index, or anything attached to an image.
    Never,
}

/// Whether composition is done with each of artefacts it recorded nothing of: composing it was
/// given up on, or there was nothing to compose.
pub trait CompositionsEnded: Send + Sync {
    /// One per digest, in the order asked.
    fn have_ended(
        &self,
        digests: &[String],
    ) -> impl Future<Output = Result<Vec<bool>, ReadModelError>> + Send;
}

/// The `artefact_facts_version` of many artefacts at once, as verdicts are keyed on it.
pub trait FactsVersions: Send + Sync {
    /// One version per digest, in the order asked; 0 for an artefact nothing was recorded of.
    fn facts_versions(
        &self,
        digests: &[String],
    ) -> impl Future<Output = Result<Vec<i64>, ReadModelError>> + Send;
}

/// Composition's part in how far an install has come: whether any artefact's composition is
/// recorded, as Get started ticks "review its composition".
pub trait CompositionProgress: Send + Sync {
    fn has_recorded_composition(&self)
    -> impl Future<Output = Result<bool, ReadModelError>> + Send;
}

/// Where named packages occur across every recorded artefact: re-matching's candidates.
pub trait PackageOccurrences: Send + Sync {
    fn named(
        &self,
        packages: &[PackageName],
    ) -> impl Future<Output = Result<Vec<ArtefactOccurrence>, ReadModelError>> + Send;
}

/// The view where each component occurs in each artefact (`component_id`, `artefact_digest`, `path`,
/// `purl`), joined by the handles [`ComponentsNamed`] gives. A migration that reshapes the tables
/// behind it replaces it, with the same columns, in the same migration.
pub const ARTEFACT_OCCURRENCE_VIEW: &str = "artefact_occurrence";

/// The component versions of named packages recorded in any artefact, each once: what a full
/// re-match decides containment for before fanning out through [`ARTEFACT_OCCURRENCE_VIEW`].
pub trait ComponentsNamed: Send + Sync {
    fn components_named(
        &self,
        packages: &[PackageName],
    ) -> impl Future<Output = Result<Vec<NamedComponent>, ReadModelError>> + Send;
}

/// A component version, and the handle [`ARTEFACT_OCCURRENCE_VIEW`] joins it by: valid for the
/// read that gave it, never kept.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NamedComponent {
    pub handle: i64,
    pub component: Component,
}

/// A package as purls name it. Without a namespace, any namespace answers; a distribution's
/// binary is also named by the source package it was built from.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct PackageName {
    pub purl_type: String,
    pub namespace: Option<String>,
    pub name: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArtefactOccurrence {
    pub artefact_digest: String,
    pub occurrence: Occurrence,
}

/// How many artefacts had their composition recorded undetermined, partial or unknown, since a
/// moment.
pub trait CompositionActivity: Send + Sync {
    fn undetermined_since(
        &self,
        since: OffsetDateTime,
    ) -> impl Future<Output = Result<u64, ReadModelError>> + Send;
}

/// Which artefacts have a complete composition: every package database read. One of partial or
/// unknown composition, or not yet analysed, is not among them.
pub trait CompleteCompositions: Send + Sync {
    /// How many artefacts have one.
    fn complete(&self) -> impl Future<Output = Result<u64, ReadModelError>> + Send;

    /// How many of `digests` have one.
    fn complete_among(
        &self,
        digests: &[String],
    ) -> impl Future<Output = Result<u64, ReadModelError>> + Send;

    /// Each artefact whose composition is recorded partial or unknown, with why.
    fn incomplete(
        &self,
    ) -> impl Future<Output = Result<Vec<IncompleteComposition>, ReadModelError>> + Send;
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IncompleteComposition {
    pub artefact_digest: String,
    pub quality: CompositionQuality,
}
