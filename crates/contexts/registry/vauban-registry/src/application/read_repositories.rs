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
    /// A virtual repository's members the caller may read, in the order a pull resolves through
    /// them.
    pub resolution_order: Vec<RepositoryName>,
    /// How many of its members the caller may not read, and so are not named.
    pub withheld_members: usize,
    /// A remote's upstream standing; none for another kind.
    pub upstream_standing: Option<UpstreamStanding>,
}

/// One repository as its settings page shows it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RepositorySettings {
    pub repository: Repository,
    /// Bytes held against the quota; none without a quota.
    pub used_bytes: Option<u64>,
    /// A virtual repository's members the caller may read, in the order a pull resolves through
    /// them.
    pub resolution_order: Vec<RepositoryName>,
    /// How many of its members the caller may not read, and so are not named.
    pub withheld_members: usize,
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
        .map(|repository| {
            let members = members_among(&declared, repository);
            let (shown, withheld): (Vec<_>, Vec<_>) = members
                .into_iter()
                .partition(|member| readable.contains(&member.authority()));
            ListedRepository {
                resolution_order: names_in(&ResolutionOrder::new(shown)),
                withheld_members: withheld.len(),
                upstream_standing: standings.get(&repository.id()).copied(),
                repository: repository.clone(),
            }
        })
        .collect())
}

/// The members of `repository` found in `declared`.
fn members_among(declared: &[Repository], repository: &Repository) -> Vec<Repository> {
    repository
        .members()
        .iter()
        .filter_map(|member| declared.iter().find(|kept| kept.name() == member))
        .cloned()
        .collect()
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
    let (resolution_order, withheld_members) =
        resolution_order(repositories, reading, caller, &repository).await?;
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
        withheld_members,
        can_enable_enforcement,
        can_disable_enforcement,
        is_set_policy_missing_to_switch,
        upstream_standing,
    }))
}

/// The members the caller may read, in the order a pull resolves through them, and how many
/// others there are.
async fn resolution_order(
    repositories: &impl Repositories,
    reading: &impl RepositoryReading,
    caller: &Caller,
    repository: &Repository,
) -> Result<(Vec<RepositoryName>, usize), ReadRepositoriesError> {
    if repository.kind() != RepositoryKind::Virtual {
        return Ok((Vec::new(), 0));
    }
    let (mut shown, mut withheld) = (Vec::new(), 0);
    for member in repository.members() {
        let Some(member) = repositories.find(member).await? else {
            continue;
        };
        if reading.may_read(caller, member.authority()).await? {
            shown.push(member);
        } else {
            withheld += 1;
        }
    }
    Ok((names_in(&ResolutionOrder::new(shown)), withheld))
}

fn names_in(order: &ResolutionOrder) -> Vec<RepositoryName> {
    order
        .repositories()
        .iter()
        .map(|member| member.name().clone())
        .collect()
}
