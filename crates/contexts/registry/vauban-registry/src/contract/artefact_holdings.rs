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

    /// Up to `limit` holdings under any declared repository after `after`, repository by
    /// repository in order of name, each in an order that stays the same between pages.
    fn held_after(
        &self,
        after: Option<&HoldingCursor>,
        limit: usize,
    ) -> impl Future<Output = Result<Vec<Holding>, HoldingsError>> + Send;
}

/// What one repository holds, itself only.
pub trait HoldingsByRepository: Send + Sync {
    /// Up to `limit` of what the repository named `repository` holds after the artefact `after`,
    /// in an order that stays the same between pages.
    fn held_in(
        &self,
        repository: &str,
        after: Option<&str>,
        limit: usize,
    ) -> impl Future<Output = Result<Vec<Holding>, HoldingsError>> + Send;
}

/// What repositories that enforce policy hold, the repositories reached below them included.
/// What repositories declared `immutable` hold: the released artefacts.
pub trait ReleasedHoldings: Send + Sync {
    /// Up to `limit` released holdings after `after`, in order of repository and digest.
    fn released_after(
        &self,
        after: Option<&HoldingCursor>,
        limit: usize,
    ) -> impl Future<Output = Result<Vec<Holding>, HoldingsError>> + Send;
}

pub trait EnforcedHoldings: Send + Sync {
    /// Up to `limit` holdings after `after`, in order of repository and digest.
    fn enforced_after(
        &self,
        after: Option<&HoldingCursor>,
        limit: usize,
    ) -> impl Future<Output = Result<Vec<Holding>, HoldingsError>> + Send;

    /// Up to `limit` holdings after `after` whose authority is `repository`, while it enforces
    /// policy, in order of repository and digest.
    fn enforced_in(
        &self,
        repository: &str,
        after: Option<&HoldingCursor>,
        limit: usize,
    ) -> impl Future<Output = Result<Vec<Holding>, HoldingsError>> + Send;

    /// Where repositories that enforce policy hold the artefact.
    fn enforced_holding(
        &self,
        digest: &str,
    ) -> impl Future<Output = Result<Vec<Holding>, HoldingsError>> + Send;
}

/// Where a reading of holdings in order of repository and digest left off.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct HoldingCursor {
    pub repository: String,
    pub digest: String,
}

impl From<&Holding> for HoldingCursor {
    fn from(holding: &Holding) -> Self {
        Self {
            repository: holding.repository.clone(),
            digest: holding.digest.to_string(),
        }
    }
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
    /// When its age is counted from there: when it was pushed or published, or when a remote
    /// repository first fetched it, for an image.
    pub aged_from: time::OffsetDateTime,
}

#[derive(Debug, thiserror::Error)]
#[error("the registry's holdings are unavailable: {0}")]
pub struct HoldingsError(#[source] pub Box<dyn std::error::Error + Send + Sync>);
