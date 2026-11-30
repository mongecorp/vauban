use std::future::Future;

use crate::domain::{Repository, RepositoryName};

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
