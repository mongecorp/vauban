use vauban_ecosystem::contract::Ecosystem;

use super::port::{AuditTrail, Repositories, RepositoriesError};
use crate::domain::{DeclaredKind, Repository, RepositoryDeclaration};

/// Makes every declared repository an OCI repository; one already kept keeps its kind and takes
/// the rules declared now. Enforcement declared is applied, on the declaration's account; left
/// undeclared, it stays as it is.
pub async fn declare_repositories(
    repositories: &impl Repositories,
    trail: &impl AuditTrail,
    declarations: &[RepositoryDeclaration],
) -> Result<(), RepositoriesError> {
    for declared in declarations {
        if let Some(kept) = repositories.find(&declared.name).await? {
            if kept.rules() != declared.rules {
                repositories
                    .set_rules(&declared.name, declared.rules)
                    .await?;
            }
            apply_enforcement(repositories, trail, &kept, declared.rules.enforcement).await?;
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
        let repository = repository.with_rules(declared.rules);
        match repositories.create(&repository).await {
            Ok(()) => {
                apply_enforcement(repositories, trail, &repository, declared.rules.enforcement)
                    .await?
            }
            Err(RepositoriesError::NameTaken(_)) => {}
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

/// Makes `repository` enforce policy, or stop, as declared, accounting for a change only.
async fn apply_enforcement(
    repositories: &impl Repositories,
    trail: &impl AuditTrail,
    repository: &Repository,
    declared: Option<bool>,
) -> Result<(), RepositoriesError> {
    let Some(is_enforced) = declared else {
        return Ok(());
    };
    if repository.is_enforcement_enabled() == is_enforced {
        return Ok(());
    }
    match is_enforced {
        true => repositories.enable_enforcement(repository.name()).await?,
        false => repositories.disable_enforcement(repository.name()).await?,
    }
    trail.enforcement_declared(repository, is_enforced).await;
    Ok(())
}
