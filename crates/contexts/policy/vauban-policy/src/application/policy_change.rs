//! The policy in force, read by anyone signed in and replaced only by whoever may set policy,
//! over the version they read.

use std::collections::HashMap;

use time::OffsetDateTime;
use vauban_identity_contract::{
    Action, Audit, AuditCode, AuditError, AuditEvent, Authorisation, AuthorisationError, Caller,
    Decision, IdentityError, Outcome, PrincipalId, PrincipalNames, Resource,
};

use super::port::{Policies, PoliciesError};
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
    pub policy: Policy,
    pub can_change: bool,
}

/// The policy in force, each rule's author named as they sign in.
pub async fn policy_in_force(
    policies: &impl Policies,
    authorisation: &impl Authorisation,
    names: &impl PrincipalNames,
    caller: &Caller,
) -> Result<PolicyInForce, PolicyChangeError> {
    let (version, kept) = policies.current().await?;
    let policy = kept.with_authors_named(&authors_named(names, &kept).await?);
    let can_change = permitted(authorisation, caller).await?.is_some();
    Ok(PolicyInForce {
        version,
        policy,
        can_change,
    })
}

/// The authors of `policy` that are principals, by id, and the names they sign in with.
async fn authors_named(
    names: &impl PrincipalNames,
    policy: &Policy,
) -> Result<HashMap<String, String>, IdentityError> {
    let principals: Vec<PrincipalId> = policy
        .rules()
        .iter()
        .filter_map(|rule| rule.author.parse().ok().map(PrincipalId::from_uuid))
        .collect();
    let named = names.names(&principals).await?;
    Ok(named
        .into_iter()
        .map(|(principal, name)| (principal.as_uuid().to_string(), name))
        .collect())
}

/// The rules of the policy in force that `repository` inherits.
pub async fn rules_inherited_by(
    policies: &impl Policies,
    repository: &str,
) -> Result<Vec<AuthoredRule>, PolicyChangeError> {
    let (_, policy) = policies.current().await?;
    Ok(policy.for_repository(repository).rules().to_vec())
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
