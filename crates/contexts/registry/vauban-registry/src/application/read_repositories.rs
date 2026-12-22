//! The repositories a caller may read, and one repository's settings.

use std::collections::HashSet;

use vauban_identity_contract::Caller;

use super::port::{
    PolicySetting, ReadingError, Repositories, RepositoriesError, RepositoryReading,
    RepositoryUsage, UsageError,
};
use crate::domain::{
    Repository, RepositoryFilter, RepositoryKind, RepositoryName, ResolutionOrder, UpstreamStanding,
};

#[derive(Debug, thiserror::Error)]
pub enum ReadRepositoriesError {
    #[error(transparent)]
    Repositories(#[from] RepositoriesError),
    #[error(transparent)]
    Reading(#[from] ReadingError),
    #[error(transparent)]
    Usage(#[from] UsageError),
}

/// One repository as the list shows it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListedRepository {
    pub repository: Repository,
    /// A virtual repository's members, in the order a pull resolves through them.
    pub resolution_order: Vec<RepositoryName>,
    /// A remote's upstream standing; none for another kind.
    pub upstream_standing: Option<UpstreamStanding>,
}

/// One repository as its settings page shows it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RepositorySettings {
    pub repository: Repository,
    /// Bytes held against the quota; none without a quota.
    pub used_bytes: Option<u64>,
    /// A virtual repository's members, in the order a pull resolves through them.
    pub resolution_order: Vec<RepositoryName>,
    /// Whether the caller may make it enforce policy: they may set its policy, its configuration
    /// leaves enforcement to the screen, and it does not yet.
    pub can_enable_enforcement: bool,
    /// Whether the caller may make it stop: as for enabling, while it enforces.
    pub can_disable_enforcement: bool,
    /// Whether only the set-policy permission keeps the caller from switching its enforcement.
    pub is_set_policy_missing_to_switch: bool,
    /// A remote's upstream standing; none for another kind.
    pub upstream_standing: Option<UpstreamStanding>,
}

/// The declared repositories the caller may read that the filter admits, by name, as read on
/// each repository's authority.
pub async fn readable_repositories(
    repositories: &impl Repositories,
    reading: &impl RepositoryReading,
    caller: &Caller,
    filter: &RepositoryFilter,
) -> Result<Vec<ListedRepository>, ReadRepositoriesError> {
    let readable: HashSet<_> = reading.readable(caller).await?.into_iter().collect();
    let declared = repositories.listed().await?;
    let standings = repositories.upstream_standings().await?;
    Ok(declared
        .iter()
        .filter(|repository| readable.contains(&repository.authority()))
        .filter(|repository| filter.admits(repository))
        .map(|repository| ListedRepository {
            resolution_order: resolved_among(&declared, repository),
            upstream_standing: standings.get(&repository.id()).copied(),
            repository: repository.clone(),
        })
        .collect())
}

/// The members of `repository` found in `declared`, in the order a pull resolves through them.
fn resolved_among(declared: &[Repository], repository: &Repository) -> Vec<RepositoryName> {
    let members = repository
        .members()
        .iter()
        .filter_map(|member| declared.iter().find(|kept| kept.name() == member))
        .cloned()
        .collect();
    names_in(&ResolutionOrder::new(members))
}

/// One declared repository's settings, or none when it was never declared or the caller may
/// not read it, alike.
pub async fn readable_repository(
    repositories: &impl Repositories,
    reading: &impl RepositoryReading,
    usage: &impl RepositoryUsage,
    setting: &impl PolicySetting,
    caller: &Caller,
    name: &RepositoryName,
) -> Result<Option<RepositorySettings>, ReadRepositoriesError> {
    let Some(repository) = repositories.find(name).await? else {
        return Ok(None);
    };
    if !reading.may_read(caller, repository.authority()).await? {
        return Ok(None);
    }
    let used_bytes = match repository.rules().quota {
        Some(_) => Some(usage.usage(name).await?),
        None => None,
    };
    let resolution_order = resolution_order(repositories, &repository).await?;
    let is_left_to_the_screen =
        repository.declared_by().is_none() && repository.rules().enforcement.is_none();
    let may_set_policy = setting.may_set_policy(caller, repository.id()).await?;
    let is_switchable = is_left_to_the_screen && may_set_policy;
    let can_enable_enforcement = is_switchable && !repository.is_enforcement_enabled();
    let can_disable_enforcement = is_switchable && repository.is_enforcement_enabled();
    let is_set_policy_missing_to_switch = is_left_to_the_screen && !may_set_policy;
    let upstream_standing = match repository.kind() {
        RepositoryKind::Remote => Some(repositories.upstream_standing(repository.id()).await?),
        _ => None,
    };
    Ok(Some(RepositorySettings {
        repository,
        used_bytes,
        resolution_order,
        can_enable_enforcement,
        can_disable_enforcement,
        is_set_policy_missing_to_switch,
        upstream_standing,
    }))
}

async fn resolution_order(
    repositories: &impl Repositories,
    repository: &Repository,
) -> Result<Vec<RepositoryName>, ReadRepositoriesError> {
    if repository.kind() != RepositoryKind::Virtual {
        return Ok(Vec::new());
    }
    let mut members = Vec::new();
    for member in repository.members() {
        members.extend(repositories.find(member).await?);
    }
    Ok(names_in(&ResolutionOrder::new(members)))
}

fn names_in(order: &ResolutionOrder) -> Vec<RepositoryName> {
    order
        .repositories()
        .iter()
        .map(|member| member.name().clone())
        .collect()
}
