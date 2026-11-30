use vauban_ecosystem::contract::Ecosystem;

use super::port::{Repositories, RepositoriesError};
use crate::domain::{Repository, RepositoryName};

/// Makes every configured name a local OCI repository, leaving those already kept as they are.
pub async fn declare_repositories(
    repositories: &impl Repositories,
    names: &[RepositoryName],
) -> Result<(), RepositoriesError> {
    for name in names {
        if repositories.find(name).await?.is_some() {
            continue;
        }
        let repository = Repository::local(name.clone(), Ecosystem::Oci);
        match repositories.create(&repository).await {
            Ok(()) | Err(RepositoriesError::NameTaken(_)) => {}
            Err(error) => return Err(error),
        }
    }
    Ok(())
}
