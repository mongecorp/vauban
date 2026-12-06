use std::future::Future;

use super::{CompositionQuality, Occurrence};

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

    /// `artefact_facts_version`: bumped by every composition or provenance write (G-9).
    fn facts_version(
        &self,
        digest: &str,
    ) -> impl Future<Output = Result<i64, ReadModelError>> + Send;
}

#[derive(Debug, thiserror::Error)]
#[error("the composition read model is unavailable: {0}")]
pub struct ReadModelError(#[source] pub Box<dyn std::error::Error + Send + Sync>);
