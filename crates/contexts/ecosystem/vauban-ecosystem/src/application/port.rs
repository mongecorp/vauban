use std::future::Future;

use vauban_identity_contract::Caller;

use crate::domain::Publication;

/// A declared npm repository, by the name its requests address it under.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NpmRepository {
    pub name: String,
}

/// The declared npm repositories a caller may read.
pub trait NpmRepositories: Send + Sync {
    /// None alike for a repository nobody declared, one the caller may not read and one of
    /// another ecosystem.
    fn find(
        &self,
        caller: &Caller,
        name: &str,
    ) -> impl Future<Output = Result<Option<NpmRepository>, NpmRepositoriesUnavailable>> + Send;
}

#[derive(Debug, thiserror::Error)]
#[error("the npm repositories are unavailable: {0}")]
pub struct NpmRepositoriesUnavailable(#[source] pub Box<dyn std::error::Error + Send + Sync>);

/// Where a published npm version is kept, in the repository it was published to.
pub trait NpmPackages: Send + Sync {
    /// Keeps `publication` on `caller`'s account; publishing a version already kept with the
    /// same tarball is published already.
    fn publish(
        &self,
        caller: &Caller,
        repository: &NpmRepository,
        publication: Publication,
    ) -> impl Future<Output = Result<(), PublishRefused>> + Send;
}

#[derive(Debug, thiserror::Error)]
pub enum PublishRefused {
    #[error("the caller may not publish to the repository")]
    NotPermitted,
    #[error("the repository is retired")]
    Retired,
    #[error("the version is already published, with another tarball")]
    VersionTaken,
    #[error("the version would take the repository past its quota")]
    QuotaExceeded,
    #[error("publishing is unavailable: {0}")]
    Unavailable(#[source] Box<dyn std::error::Error + Send + Sync>),
}
