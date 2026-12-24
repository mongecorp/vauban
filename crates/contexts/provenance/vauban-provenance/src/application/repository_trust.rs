//! A repository's trust policy, read by whoever may read the repository and declared, over the
//! version read, by whoever may set its policy.

use uuid::Uuid;
use vauban_identity_contract::{
    Action, Audit, AuditCode, AuditError, AuditEvent, Authorisation, AuthorisationError, Caller,
    Decision, Outcome, PrincipalId, Resource,
};

use super::port::{
    RepositoriesUnavailable, RepositoryAuthorities, TrustPolicies, TrustPoliciesError,
};
use crate::domain::{TrustDeclaration, TrustPolicy, UntrustworthyDeclaration};

#[derive(Debug, thiserror::Error)]
pub enum RepositoryTrustError {
    #[error("no repository the caller may read goes by that name")]
    Unknown,
    #[error("the caller may not set the repository's policy")]
    Refused,
    #[error("the trust policy changed since it was read")]
    Stale,
    #[error(transparent)]
    Untrustworthy(#[from] UntrustworthyDeclaration),
    #[error(transparent)]
    Policies(TrustPoliciesError),
    #[error(transparent)]
    Repositories(#[from] RepositoriesUnavailable),
    #[error(transparent)]
    Authorisation(#[from] AuthorisationError),
    #[error(transparent)]
    Audit(#[from] AuditError),
}

impl From<TrustPoliciesError> for RepositoryTrustError {
    fn from(error: TrustPoliciesError) -> Self {
        match error {
            TrustPoliciesError::Superseded => Self::Stale,
            unavailable => Self::Policies(unavailable),
        }
    }
}

/// A repository's trust policy, and whether the caller may declare another.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RepositoryTrust {
    pub policy: TrustPolicy,
    pub can_declare: bool,
}

/// The trust policy of the repository named `name`.
pub async fn repository_trust(
    policies: &impl TrustPolicies,
    repositories: &impl RepositoryAuthorities,
    authorisation: &impl Authorisation,
    caller: &Caller,
    name: &str,
) -> Result<RepositoryTrust, RepositoryTrustError> {
    let repository = readable(repositories, authorisation, caller, name).await?;
    let policy = policies.current(repository).await?;
    let can_declare = permitted(authorisation, caller, Action::SetPolicy, repository)
        .await?
        .is_some();
    Ok(RepositoryTrust {
        policy,
        can_declare,
    })
}

/// Puts `declaration` in force over version `read` of the repository's trust policy, as a new
/// version only if it changes whom the repository trusts, accounted for once; the version in force
/// after.
#[allow(clippy::too_many_arguments)]
pub async fn declare_trust(
    policies: &impl TrustPolicies,
    repositories: &impl RepositoryAuthorities,
    authorisation: &impl Authorisation,
    audit: &impl Audit,
    caller: &Caller,
    name: &str,
    declaration: TrustDeclaration,
    read: i64,
) -> Result<i64, RepositoryTrustError> {
    let repository = readable(repositories, authorisation, caller, name).await?;
    let Some(decision) = decided(authorisation, caller, Action::SetPolicy, repository).await?
    else {
        return Err(RepositoryTrustError::Refused);
    };
    if decision.outcome() != Outcome::Permitted {
        audit.record(&decision, declared_event(caller)).await?;
        return Err(RepositoryTrustError::Refused);
    }
    let in_force = policies.current(repository).await?;
    if in_force.version != read {
        return Err(RepositoryTrustError::Stale);
    }
    let declared = in_force.declared(declaration)?;
    if declared.trusts_alike(&in_force) {
        return Ok(in_force.version);
    }
    policies.keep(&declared, name).await?;
    audit.record(&decision, declared_event(caller)).await?;
    Ok(declared.version)
}

/// Has `repository`, named `name`, trust whom `declaring` does, on the declaration's account: as a new
/// version only if that changes whom it trusts.
pub async fn take_over_trust(
    policies: &impl TrustPolicies,
    authorisation: &impl Authorisation,
    audit: &impl Audit,
    declaring: Uuid,
    repository: Uuid,
    name: &str,
) -> Result<(), RepositoryTrustError> {
    let own = policies.current(repository).await?;
    let taken_over = TrustPolicy {
        repository,
        version: own.version + 1,
        ..policies.current(declaring).await?
    };
    if taken_over.trusts_alike(&own) {
        return Ok(());
    }
    let system = Caller::unscoped(PrincipalId::SYSTEM);
    let decision = authorisation
        .check(
            system.principal(),
            Action::SetPolicy,
            Resource::repository(repository),
        )
        .await?;
    policies.keep(&taken_over, name).await?;
    audit.record(&decision, declared_event(&system)).await?;
    Ok(())
}

/// The declared repository named `name`, if the caller may read it.
async fn readable(
    repositories: &impl RepositoryAuthorities,
    authorisation: &impl Authorisation,
    caller: &Caller,
    name: &str,
) -> Result<Uuid, RepositoryTrustError> {
    let Some(repository) = repositories.authority_named(name).await? else {
        return Err(RepositoryTrustError::Unknown);
    };
    match permitted(authorisation, caller, Action::Read, repository).await? {
        Some(_) => Ok(repository),
        None => Err(RepositoryTrustError::Unknown),
    }
}

/// The decision permitting the caller `action` on `repository`; none when their credential does
/// not reach it or the decision denies it.
async fn permitted(
    authorisation: &impl Authorisation,
    caller: &Caller,
    action: Action,
    repository: Uuid,
) -> Result<Option<Decision>, RepositoryTrustError> {
    let decision = decided(authorisation, caller, action, repository).await?;
    Ok(decision.filter(|decision| decision.outcome() == Outcome::Permitted))
}

/// The decision on the caller doing `action` on `repository`, whichever it is; none when their
/// credential does not reach it.
async fn decided(
    authorisation: &impl Authorisation,
    caller: &Caller,
    action: Action,
    repository: Uuid,
) -> Result<Option<Decision>, RepositoryTrustError> {
    let resource = Resource::repository(repository);
    if !caller.reaches(action, resource) {
        return Ok(None);
    }
    Ok(Some(
        authorisation
            .check(caller.principal(), action, resource)
            .await?,
    ))
}

fn declared_event(caller: &Caller) -> AuditEvent {
    AuditEvent {
        code: AuditCode::TrustPolicyDeclared,
        artefact: None,
        principal: None,
        waiver: None,
        token: caller.token(),
        package: None,
        tag: None,
        version: None,
    }
}
