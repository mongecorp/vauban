use std::future::Future;

use vauban_identity_contract::Caller;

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
