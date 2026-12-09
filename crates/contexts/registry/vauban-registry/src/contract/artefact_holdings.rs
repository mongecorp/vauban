use std::future::Future;

use vauban_storage::contract::Digest;

/// Which repositories hold each of a set of artefacts.
pub trait ArtefactHoldings: Send + Sync {
    /// One holding per repository that holds a digest; none for a digest no repository holds.
    fn held(
        &self,
        digests: &[Digest],
    ) -> impl Future<Output = Result<Vec<Holding>, HoldingsError>> + Send;
}

/// What a declared repository holds, the repositories reached below it included.
pub trait RepositoryHoldings: Send + Sync {
    /// Every holding whose authority is the repository declared as `authority`, whole: what a
    /// preview of enforcing it judges; none under a name nothing is declared as.
    fn held_under(
        &self,
        authority: &str,
    ) -> impl Future<Output = Result<Vec<Holding>, HoldingsError>> + Send;
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Holding {
    pub digest: Digest,
    pub repository: String,
    /// The declared repository whose grants decide who may read it: itself, unless it was reached
    /// below a declared remote or virtual repository.
    pub authority: uuid::Uuid,
    /// Held by a repository declared `immutable`.
    pub is_released: bool,
    /// When that repository received it.
    pub pushed_at: time::OffsetDateTime,
}

#[derive(Debug, thiserror::Error)]
#[error("the registry's holdings are unavailable: {0}")]
pub struct HoldingsError(#[source] pub Box<dyn std::error::Error + Send + Sync>);
