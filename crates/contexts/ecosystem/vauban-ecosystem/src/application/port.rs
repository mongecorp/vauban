use std::future::Future;
use std::pin::Pin;

use tokio::io::AsyncRead;
use vauban_identity_contract::Caller;

use crate::domain::{NpmVersion, Publication};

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
    /// Keeps `publication` on `caller`'s account; a version already kept is refused, whatever its
    /// tarball, as npm refuses it.
    fn publish(
        &self,
        caller: &Caller,
        repository: &NpmRepository,
        publication: Publication,
    ) -> impl Future<Output = Result<(), PublishRefused>> + Send;

    /// Every version of `package` in `repository`, in the order they were published; none alike
    /// for a package never published and one the caller may not read.
    fn versions(
        &self,
        caller: &Caller,
        repository: &NpmRepository,
        package: &str,
    ) -> impl Future<Output = Result<Vec<NpmVersion>, NpmPackagesUnavailable>> + Send;

    /// The tarball of `package` at `version` in `repository`, as far as the caller may read it
    /// and policy lets it pass.
    fn tarball(
        &self,
        caller: &Caller,
        repository: &NpmRepository,
        package: &str,
        version: &str,
    ) -> impl Future<Output = Result<NpmTarball, NpmPackagesUnavailable>> + Send;
}

/// What a download of a version's tarball comes to.
pub enum NpmTarball {
    Served {
        size: u64,
        content: Pin<Box<dyn AsyncRead + Send>>,
    },
    /// Refused by policy, under `rule`; `denial` is the reference people look the refusal up by.
    Refused { rule: String, denial: String },
    /// Alike for a repository the caller may not read and a version it does not hold.
    NotKept,
}

#[derive(Debug, thiserror::Error)]
#[error("the npm packages are unavailable: {0}")]
pub struct NpmPackagesUnavailable(#[source] pub Box<dyn std::error::Error + Send + Sync>);

#[derive(Debug, thiserror::Error)]
pub enum PublishRefused {
    #[error("the caller may not publish to the repository")]
    NotPermitted,
    #[error("the repository is retired")]
    Retired,
    #[error("the version is already published")]
    VersionTaken,
    #[error("the version would take the repository past its quota")]
    QuotaExceeded,
    #[error("publishing is unavailable: {0}")]
    Unavailable(#[source] Box<dyn std::error::Error + Send + Sync>),
}
