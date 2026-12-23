use super::port::{AuditTrail, Repositories, RepositoriesError};
use crate::domain::{Repository, RepositoryDeclaration, RepositoryName};

/// The repositories a declaration took out of service, and those it returned to it.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Retirements {
    pub retired: Vec<RepositoryName>,
    pub returned: Vec<RepositoryName>,
}

/// Retires every repository kept that the declaration no longer names, and returns to service
/// a retired one it names again; nothing is deleted. Each change is accounted for.
pub async fn retire_undeclared_repositories(
    repositories: &impl Repositories,
    trail: &impl AuditTrail,
    declarations: &[RepositoryDeclaration],
) -> Result<Retirements, RepositoriesError> {
    let mut retirements = Retirements::default();
    for kept in repositories.listed().await? {
        let is_declared = declarations
            .iter()
            .any(|declared| &declared.name == kept.name());
        if kept.is_retired() == !is_declared {
            continue;
        }
        settle(repositories, trail, &kept, !is_declared).await?;
        match is_declared {
            true => retirements.returned.push(kept.name().clone()),
            false => retirements.retired.push(kept.name().clone()),
        }
    }
    Ok(retirements)
}

async fn settle(
    repositories: &impl Repositories,
    trail: &impl AuditTrail,
    repository: &Repository,
    is_retired: bool,
) -> Result<(), RepositoriesError> {
    match is_retired {
        true => repositories.retire(repository.name()).await?,
        false => repositories.unretire(repository.name()).await?,
    }
    trail.retirement_declared(repository, is_retired).await;
    Ok(())
}
