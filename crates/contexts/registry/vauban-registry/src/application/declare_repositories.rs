use vauban_ecosystem::contract::Ecosystem;

use super::port::{Repositories, RepositoriesError};
use crate::domain::{Repository, RepositoryDeclaration};

/// Makes every declared repository an OCI repository, leaving those already kept as they are.
pub async fn declare_repositories(
    repositories: &impl Repositories,
    declarations: &[RepositoryDeclaration],
) -> Result<(), RepositoriesError> {
    for declared in declarations {
        if repositories.find(&declared.name).await?.is_some() {
            continue;
        }
        let name = declared.name.clone();
        let repository = match &declared.upstream {
            Some(upstream) => Repository::remote(name, Ecosystem::Oci, upstream.clone()),
            None => Repository::local(name, Ecosystem::Oci),
        };
        match repositories.create(&repository).await {
            Ok(()) | Err(RepositoriesError::NameTaken(_)) => {}
            Err(error) => return Err(error),
        }
    }
    Ok(())
}
