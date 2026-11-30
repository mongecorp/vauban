use std::future::Future;

use crate::domain::{PushedManifest, Repository, RepositoryName};

/// Where repositories are kept, found by name.
pub trait Repositories: Send + Sync {
    /// Refuses a repository whose name another already holds.
    fn create(
        &self,
        repository: &Repository,
    ) -> impl Future<Output = Result<(), RepositoriesError>> + Send;

    fn find(
        &self,
        name: &RepositoryName,
    ) -> impl Future<Output = Result<Option<Repository>, RepositoriesError>> + Send;
}

#[derive(Debug, thiserror::Error)]
pub enum RepositoriesError {
    #[error("a repository named `{0}` already exists")]
    NameTaken(RepositoryName),
    #[error("the repositories are unavailable: {0}")]
    Unavailable(#[source] Box<dyn std::error::Error + Send + Sync>),
}

/// Where pushed manifests and their tags are recorded.
pub trait Manifests: Send + Sync {
    /// Records the manifest, its tag if it has one, and `artefact.ingested`: all of them or none.
    fn record(
        &self,
        manifest: &PushedManifest,
    ) -> impl Future<Output = Result<(), ManifestsError>> + Send;
}

#[derive(Debug, thiserror::Error)]
#[error("the manifests are unavailable: {0}")]
pub struct ManifestsError(#[source] pub Box<dyn std::error::Error + Send + Sync>);
