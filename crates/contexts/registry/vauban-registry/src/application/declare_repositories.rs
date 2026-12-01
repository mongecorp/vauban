use vauban_ecosystem::contract::Ecosystem;

use super::port::{Repositories, RepositoriesError};
use crate::domain::{DeclaredKind, Repository, RepositoryDeclaration};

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
        let repository = match &declared.kind {
            DeclaredKind::Local => Repository::local(name, Ecosystem::Oci),
            DeclaredKind::Remote(upstream) => {
                Repository::remote(name, Ecosystem::Oci, upstream.clone())
            }
            DeclaredKind::Virtual(members) => {
                Repository::virtual_over(name, Ecosystem::Oci, members.clone())
            }
        };
        match repositories.create(&repository).await {
            Ok(()) | Err(RepositoriesError::NameTaken(_)) => {}
            Err(error) => return Err(error),
        }
    }
    Ok(())
}
