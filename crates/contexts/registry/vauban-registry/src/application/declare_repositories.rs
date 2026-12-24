use vauban_ecosystem::contract::Ecosystem;

use super::port::{AuditTrail, Repositories, RepositoriesError};
use crate::domain::{
    DeclaredKind, Repository, RepositoryDeclaration, RepositoryKind, RepositoryName,
};

#[derive(Debug, thiserror::Error)]
pub enum DeclarationError {
    /// Turning a kept repository into another kind would touch what it holds; refused rather
    /// than ignored.
    #[error("`{repository}` is kept as a {kept} repository and declared as a {declared} one")]
    KindChanged {
        repository: RepositoryName,
        kept: RepositoryKind,
        declared: RepositoryKind,
    },
    #[error("`{repository}` is kept as an {} repository and declared as an {} one", kept.as_str(), declared.as_str())]
    EcosystemChanged {
        repository: RepositoryName,
        kept: Ecosystem,
        declared: Ecosystem,
    },
    #[error("`{repository}` is an {} group over `{member}`, an {} repository", ecosystem.as_str(), member_ecosystem.as_str())]
    MemberOfAnotherEcosystem {
        repository: RepositoryName,
        ecosystem: Ecosystem,
        member: RepositoryName,
        member_ecosystem: Ecosystem,
    },
    #[error(transparent)]
    Repositories(#[from] RepositoriesError),
}

/// Makes every declared repository a repository of its ecosystem; one already kept takes the rules, the
/// upstream and the members declared now, and is refused another kind. Enforcement declared is applied, on the
/// declaration's account; left undeclared, it stays as it was before any of `declarations` applied.
pub async fn declare_repositories(
    repositories: &impl Repositories,
    trail: &impl AuditTrail,
    declarations: &[RepositoryDeclaration],
) -> Result<(), DeclarationError> {
    for declared in declarations {
        declare_itself(repositories, trail, declared).await?;
    }
    for declared in declarations {
        same_ecosystem_as_members(repositories, declarations, declared).await?;
        if let Some(kept) = repositories.find(&declared.name).await? {
            declare_again(repositories, trail, &kept, declared).await?;
            continue;
        }
        let repository = declared_anew(declared);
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

/// Has a repository reached below a declared one answer to its own declaration alone.
async fn declare_itself(
    repositories: &impl Repositories,
    trail: &impl AuditTrail,
    declared: &RepositoryDeclaration,
) -> Result<(), DeclarationError> {
    let Some(kept) = repositories.find(&declared.name).await? else {
        return Ok(());
    };
    if kept.declared_by().is_none() {
        return Ok(());
    }
    same_kind(&kept, &declared.kind)?;
    same_ecosystem(&kept, declared.ecosystem)?;
    repositories.declare_itself(&declared.name).await?;
    trail.declared_itself(&kept.with_declared_by(None)).await;
    Ok(())
}

async fn declare_again(
    repositories: &impl Repositories,
    trail: &impl AuditTrail,
    kept: &Repository,
    declared: &RepositoryDeclaration,
) -> Result<(), DeclarationError> {
    same_kind(kept, &declared.kind)?;
    same_ecosystem(kept, declared.ecosystem)?;
    if let DeclaredKind::Remote(upstream) = &declared.kind
        && kept.upstream() != Some(upstream)
    {
        repositories.set_upstream(&declared.name, upstream).await?;
        trail.upstream_declared(kept, upstream).await;
    }
    if let DeclaredKind::Virtual(members) = &declared.kind
        && kept.members() != members.as_slice()
    {
        repositories.set_members(&declared.name, members).await?;
        trail.members_declared(kept, members).await;
    }
    if kept.rules() != declared.rules {
        repositories
            .set_rules(&declared.name, declared.rules)
            .await?;
    }
    apply_enforcement(repositories, trail, kept, declared.rules.enforcement).await?;
    Ok(())
}

fn declared_anew(declared: &RepositoryDeclaration) -> Repository {
    let name = declared.name.clone();
    let repository = match &declared.kind {
        DeclaredKind::Local => Repository::local(name, declared.ecosystem),
        DeclaredKind::Remote(upstream) => {
            Repository::remote(name, declared.ecosystem, upstream.clone())
        }
        DeclaredKind::Virtual(members) => {
            Repository::virtual_over(name, declared.ecosystem, members.clone())
        }
    };
    repository.with_rules(declared.rules)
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

fn same_ecosystem(kept: &Repository, declared: Ecosystem) -> Result<(), DeclarationError> {
    match kept.ecosystem() == declared {
        true => Ok(()),
        false => Err(DeclarationError::EcosystemChanged {
            repository: kept.name().clone(),
            kept: kept.ecosystem(),
            declared,
        }),
    }
}

/// Refuses a group over a repository, declared or kept, of another ecosystem than its own.
async fn same_ecosystem_as_members(
    repositories: &impl Repositories,
    declarations: &[RepositoryDeclaration],
    group: &RepositoryDeclaration,
) -> Result<(), DeclarationError> {
    let DeclaredKind::Virtual(members) = &group.kind else {
        return Ok(());
    };
    for member in members {
        let Some(member_ecosystem) = ecosystem_of(repositories, declarations, member).await? else {
            continue;
        };
        if member_ecosystem != group.ecosystem {
            return Err(DeclarationError::MemberOfAnotherEcosystem {
                repository: group.name.clone(),
                ecosystem: group.ecosystem,
                member: member.clone(),
                member_ecosystem,
            });
        }
    }
    Ok(())
}

async fn ecosystem_of(
    repositories: &impl Repositories,
    declarations: &[RepositoryDeclaration],
    name: &RepositoryName,
) -> Result<Option<Ecosystem>, RepositoriesError> {
    if let Some(declared) = declarations.iter().find(|declared| &declared.name == name) {
        return Ok(Some(declared.ecosystem));
    }
    Ok(repositories.find(name).await?.map(|kept| kept.ecosystem()))
}
