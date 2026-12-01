use vauban_ecosystem::contract::Ecosystem;

use super::port::{Repositories, RepositoriesError};
use crate::domain::{DeclaredKind, Repository, RepositoryDeclaration};

/// Makes every declared repository an OCI repository; one already kept keeps its kind and takes
/// the rules declared now.
pub async fn declare_repositories(
    repositories: &impl Repositories,
    declarations: &[RepositoryDeclaration],
) -> Result<(), RepositoriesError> {
    for declared in declarations {
        if let Some(kept) = repositories.find(&declared.name).await? {
            if kept.rules() != declared.rules {
                repositories
                    .set_rules(&declared.name, declared.rules)
                    .await?;
            }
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
        match repositories
            .create(&repository.with_rules(declared.rules))
            .await
        {
            Ok(()) | Err(RepositoriesError::NameTaken(_)) => {}
            Err(error) => return Err(error),
        }
    }
    Ok(())
}
