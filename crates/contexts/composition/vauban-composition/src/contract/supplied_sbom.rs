use std::future::Future;

use serde::{Deserialize, Serialize};
use vauban_storage::contract::Digest;

use super::ReadModelError;

/// An SBOM pushed as a referrer of an artefact, attributed to whoever pushed it, Vauban's own when
/// it was pulled through, and reconciled against the extracted composition rather than trusted.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SuppliedSbom {
    pub sbom_digest: String,
    pub supplier: String,
    pub claimed: Vec<String>,
    /// `None` until the artefact's own composition is recorded.
    pub divergence: Option<Divergence>,
}

/// Where a supplied SBOM and extraction disagree, by purl: recorded, never resolved.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum Divergence {
    None,
    SuppliedSubset {
        only_extracted: Vec<String>,
    },
    SuppliedSuperset {
        only_supplied: Vec<String>,
    },
    Different {
        only_extracted: Vec<String>,
        only_supplied: Vec<String>,
    },
}

/// Where an artefact's composition comes from: what extraction read, or, where it read nothing,
/// what a supplier claims.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "source", rename_all = "snake_case")]
pub enum CompositionSource {
    Extracted,
    Supplied { supplier: String },
}

/// The image an SBOM its publisher pushed as a referrer is about, read from the SBOM's manifest.
pub trait SuppliedSbomSubjects: Send + Sync {
    /// `None` for a manifest that is no such SBOM.
    fn subject_of(
        &self,
        manifest: &Digest,
    ) -> impl Future<Output = Result<Option<Digest>, ReadModelError>> + Send;
}

/// The SBOMs supplied for an artefact, by manifest digest.
pub trait SuppliedSboms: Send + Sync {
    fn supplied(
        &self,
        digest: &str,
    ) -> impl Future<Output = Result<Vec<SuppliedSbom>, ReadModelError>> + Send;

    /// `None` until the artefact's composition is recorded.
    fn source(
        &self,
        digest: &str,
    ) -> impl Future<Output = Result<Option<CompositionSource>, ReadModelError>> + Send;
}

/// How far composition is in reading what was pushed, the SBOMs supplied for an artefact among it.
pub trait SupplyReading: Send + Sync {
    /// Whether composition is yet to read one of `manifests`, or a change of its provenance; one
    /// whose reading was given up on is read.
    fn is_any_unread(
        &self,
        manifests: &[Digest],
    ) -> impl Future<Output = Result<bool, ReadModelError>> + Send;
}
