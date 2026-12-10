//! Enforcing policy on a declared repository, and what it would refuse, asked first.

use vauban_identity_contract::Caller;
use vauban_policy_contract::{Impact, ImpactPreview, PreviewUnavailable};

use super::port::{
    AuditTrail, PolicySetting, ReadingError, Repositories, RepositoriesError, RepositoryReading,
};
use crate::domain::{Repository, RepositoryName};

#[derive(Debug, thiserror::Error)]
pub enum EnforcePolicyError {
    #[error(transparent)]
    Repositories(#[from] RepositoriesError),
    #[error(transparent)]
    Reading(#[from] ReadingError),
    #[error(transparent)]
    Preview(#[from] PreviewUnavailable),
}

/// What asking to enforce policy on a repository came to.
#[derive(Debug, PartialEq, Eq)]
pub enum Enforcing<T> {
    /// Never declared, or not one the caller may read, alike.
    Unknown,
    /// Readable, but the caller may not set its policy.
    NotPermitted,
    /// Its declaration names its enforcement, which only the declaration changes.
    Declared,
    Answered(T),
}

/// The declared repository the caller may set the policy of.
async fn settable(
    repositories: &impl Repositories,
    reading: &impl RepositoryReading,
    setting: &impl PolicySetting,
    caller: &Caller,
    name: &RepositoryName,
) -> Result<Enforcing<Repository>, EnforcePolicyError> {
    let Some(repository) = repositories.find(name).await? else {
        return Ok(Enforcing::Unknown);
    };
    if repository.declared_by().is_some() || !reading.may_read(caller, repository.id()).await? {
        return Ok(Enforcing::Unknown);
    }
    if !setting.may_set_policy(caller, repository.id()).await? {
        return Ok(Enforcing::NotPermitted);
    }
    if repository.rules().enforcement.is_some() {
        return Ok(Enforcing::Declared);
    }
    Ok(Enforcing::Answered(repository))
}

/// What enforcing policy on the repository would refuse among what it holds now.
pub async fn enforcement_impact(
    repositories: &impl Repositories,
    reading: &impl RepositoryReading,
    setting: &impl PolicySetting,
    preview: &impl ImpactPreview,
    caller: &Caller,
    name: &RepositoryName,
) -> Result<Enforcing<Impact>, EnforcePolicyError> {
    Ok(
        match settable(repositories, reading, setting, caller, name).await? {
            Enforcing::Answered(repository) => {
                Enforcing::Answered(preview.of_enforcing(&repository.name().to_string()).await?)
            }
            Enforcing::Unknown => Enforcing::Unknown,
            Enforcing::NotPermitted => Enforcing::NotPermitted,
            Enforcing::Declared => Enforcing::Declared,
        },
    )
}

/// Makes the repository enforce policy, accounting for it once: enabling it again changes nothing.
pub async fn enable_enforcement(
    repositories: &impl Repositories,
    reading: &impl RepositoryReading,
    setting: &impl PolicySetting,
    trail: &impl AuditTrail,
    caller: &Caller,
    name: &RepositoryName,
) -> Result<Enforcing<()>, EnforcePolicyError> {
    Ok(
        match settable(repositories, reading, setting, caller, name).await? {
            Enforcing::Answered(repository) => {
                if !repository.is_enforcement_enabled() {
                    repositories.enable_enforcement(name).await?;
                    trail.enforcement_enabled(caller, &repository).await;
                }
                Enforcing::Answered(())
            }
            Enforcing::Unknown => Enforcing::Unknown,
            Enforcing::NotPermitted => Enforcing::NotPermitted,
            Enforcing::Declared => Enforcing::Declared,
        },
    )
}

/// Makes the repository stop enforcing policy, accounting for it once: disabling it again changes
/// nothing.
pub async fn disable_enforcement(
    repositories: &impl Repositories,
    reading: &impl RepositoryReading,
    setting: &impl PolicySetting,
    trail: &impl AuditTrail,
    caller: &Caller,
    name: &RepositoryName,
) -> Result<Enforcing<()>, EnforcePolicyError> {
    Ok(
        match settable(repositories, reading, setting, caller, name).await? {
            Enforcing::Answered(repository) => {
                if repository.is_enforcement_enabled() {
                    repositories.disable_enforcement(name).await?;
                    trail.enforcement_disabled(caller, &repository).await;
                }
                Enforcing::Answered(())
            }
            Enforcing::Unknown => Enforcing::Unknown,
            Enforcing::NotPermitted => Enforcing::NotPermitted,
            Enforcing::Declared => Enforcing::Declared,
        },
    )
}
