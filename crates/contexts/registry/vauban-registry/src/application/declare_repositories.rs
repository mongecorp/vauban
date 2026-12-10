use vauban_ecosystem::contract::Ecosystem;

use super::port::{AuditTrail, Repositories, RepositoriesError};
use crate::domain::{
    DeclaredKind, Repository, RepositoryDeclaration, RepositoryKind, RepositoryName,
};

#[derive(Debug, thiserror::Error)]
pub enum DeclarationError {
    /// Turning a kept repository into another kind would touch what it holds; refused rather
    /// than ignored.
    #[error("`{repository}` is kept as a {kept:?} repository and declared as a {declared:?} one")]
    KindChanged {
        repository: RepositoryName,
        kept: RepositoryKind,
        declared: RepositoryKind,
    },
    #[error(transparent)]
    Repositories(#[from] RepositoriesError),
}

/// Makes every declared repository an OCI repository; one already kept takes the rules, the
/// upstream and the members declared now, and is refused another kind. Enforcement declared is applied, on the
/// declaration's account; left undeclared, it stays as it is.
pub async fn declare_repositories(
    repositories: &impl Repositories,
    trail: &impl AuditTrail,
    declarations: &[RepositoryDeclaration],
) -> Result<(), DeclarationError> {
    for declared in declarations {
        if let Some(kept) = repositories.find(&declared.name).await? {
            same_kind(&kept, &declared.kind)?;
            if let DeclaredKind::Remote(upstream) = &declared.kind
                && kept.upstream() != Some(upstream)
            {
                repositories.set_upstream(&declared.name, upstream).await?;
                trail.upstream_declared(&kept, upstream).await;
            }
            if let DeclaredKind::Virtual(members) = &declared.kind
                && kept.members() != members.as_slice()
            {
                repositories.set_members(&declared.name, members).await?;
                trail.members_declared(&kept, members).await;
            }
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
            Err(error) => return Err(error.into()),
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

fn same_kind(kept: &Repository, declared: &DeclaredKind) -> Result<(), DeclarationError> {
    let declared = match declared {
        DeclaredKind::Local => RepositoryKind::Local,
        DeclaredKind::Remote(_) => RepositoryKind::Remote,
        DeclaredKind::Virtual(_) => RepositoryKind::Virtual,
    };
    match kept.kind() == declared {
        true => Ok(()),
        false => Err(DeclarationError::KindChanged {
            repository: kept.name().clone(),
            kept: kept.kind(),
            declared,
        }),
    }
}
