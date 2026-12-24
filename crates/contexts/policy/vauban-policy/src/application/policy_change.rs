//! The policy in force, read by anyone signed in and replaced only by whoever may set policy,
//! over the version they read.

use time::OffsetDateTime;
use vauban_identity_contract::{
    Action, Audit, AuditCode, AuditError, AuditEvent, Authorisation, AuthorisationError, Caller,
    Decision, IdentityError, Outcome, PrincipalNames, Resource,
};

use super::author_names::{AuthorNames, author_names, authors_of};
use super::port::{InheritedPolicies, Policies, PoliciesError, ReachedRepositories};
use crate::domain::{AuthoredRule, InvalidPolicy, Policy};

#[derive(Debug, thiserror::Error)]
pub enum PolicyChangeError {
    #[error("the caller may not set policy")]
    Refused,
    #[error("the policy changed since the draft was read")]
    Stale,
    #[error(transparent)]
    Invalid(#[from] InvalidPolicy),
    #[error(transparent)]
    Policies(PoliciesError),
    #[error(transparent)]
    Authorisation(#[from] AuthorisationError),
    #[error(transparent)]
    Audit(#[from] AuditError),
    #[error(transparent)]
    Identity(#[from] IdentityError),
}

impl From<PoliciesError> for PolicyChangeError {
    fn from(error: PoliciesError) -> Self {
        match error {
            PoliciesError::Superseded => Self::Stale,
            unavailable => Self::Policies(unavailable),
        }
    }
}

/// The policy in force, its version, and whether the caller may replace it.
#[derive(Debug, Clone, PartialEq)]
pub struct PolicyInForce {
    pub version: i64,
    /// As kept: each rule's author by principal id.
    pub policy: Policy,
    pub author_names: AuthorNames,
    pub can_change: bool,
}

/// The policy in force, and what each rule's author is called now.
pub async fn policy_in_force(
    policies: &impl Policies,
    authorisation: &impl Authorisation,
    names: &impl PrincipalNames,
    caller: &Caller,
) -> Result<PolicyInForce, PolicyChangeError> {
    let (version, policy) = policies.current().await?;
    let author_names = author_names(names, authors_of(policy.rules())).await?;
    let can_change = permitted(authorisation, caller).await?.is_some();
    Ok(PolicyInForce {
        version,
        policy,
        author_names,
        can_change,
    })
}

/// The rules of the policy in force that `repository` inherits; those one declared so would, when it
/// names none.
pub async fn rules_inherited_by(
    policies: &impl InheritedPolicies,
    repositories: &impl ReachedRepositories,
    repository: &str,
) -> Result<Vec<AuthoredRule>, PolicyChangeError> {
    let authority = repositories.authority_of(repository).await;
    let authority = authority.map_err(|error| PoliciesError::Unavailable(Box::new(error)))?;
    let (_, policy) = policies.current().await?;
    let inherited = match authority {
        Some(authority) => policy.by_reached(repository, authority),
        None => policy.by_declared(repository),
    };
    Ok(inherited.rules().to_vec())
}

/// Puts `draft` in force over version `read`, as a new version only if it changes the policy,
/// accounted for once; the version in force after.
pub async fn change_policy(
    policies: &impl Policies,
    authorisation: &impl Authorisation,
    audit: &impl Audit,
    caller: &Caller,
    draft: &str,
    read: i64,
    at: OffsetDateTime,
) -> Result<i64, PolicyChangeError> {
    let Some(decision) = permitted(authorisation, caller).await? else {
        return Err(PolicyChangeError::Refused);
    };
    let (version, in_force) = policies.current().await?;
    if version != read {
        return Err(PolicyChangeError::Stale);
    }
    let author = caller.principal().as_uuid().to_string();
    let changed = in_force.import(draft, &author, at)?;
    if changed == in_force {
        return Ok(version);
    }
    let superseding = policies.supersede(version, &changed).await?;
    let event = AuditEvent {
        code: AuditCode::PolicyImported,
        artefact: None,
        principal: None,
        waiver: None,
        token: caller.token(),
        package: None,
        tag: None,
        version: None,
    };
    audit.record(&decision, event).await?;
    Ok(superseding)
}

/// The decision permitting the caller to set the install's policy; none when their credential
/// does not reach it or the decision denies it.
async fn permitted(
    authorisation: &impl Authorisation,
    caller: &Caller,
) -> Result<Option<Decision>, PolicyChangeError> {
    let (action, resource) = (Action::SetPolicy, Resource::install());
    if !caller.reaches(action, resource) {
        return Ok(None);
    }
    let decision = authorisation
        .check(caller.principal(), action, resource)
        .await?;
    Ok((decision.outcome() == Outcome::Permitted).then_some(decision))
}
