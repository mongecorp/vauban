use vauban_identity_contract::{
    Action, Authorisation, AuthorisationError, Decision, PrincipalId, Reach, Resource,
};

use super::{Grants, IdentityStoreError, Principals};
use crate::domain::{AccessDeclaration, Grant, InvalidAccess, PrincipalName};

/// Authorisation standalone: a check is permitted when a grant says so, and denied otherwise
///. What anyone may read, every principal may read; the system does its housekeeping
/// by rule, and a principal writes its own credentials by rule.
pub struct LocalAuthorisation<G> {
    grants: G,
}

impl<G> LocalAuthorisation<G> {
    pub fn new(grants: G) -> Self {
        Self { grants }
    }
}

impl<G: Grants> Authorisation for LocalAuthorisation<G> {
    async fn check(
        &self,
        actor: PrincipalId,
        action: Action,
        resource: Resource,
    ) -> Result<Decision, AuthorisationError> {
        let decisions = self.check_among(actor, action, &[resource]).await?;
        Ok(decisions
            .into_iter()
            .next()
            .expect("one decision is reached per resource asked about"))
    }

    /// Every resource a rule does not permit is asked about in one read of the grants.
    async fn check_among(
        &self,
        actor: PrincipalId,
        action: Action,
        resources: &[Resource],
    ) -> Result<Vec<Decision>, AuthorisationError> {
        let mut is_permitted: Vec<bool> = resources
            .iter()
            .map(|resource| is_permitted_by_rule(actor, action, *resource))
            .collect();
        let is_denied_by_rule = self.denied_by_rule(actor, action, resources).await?;
        let asked: Vec<(usize, Grant)> = resources
            .iter()
            .enumerate()
            .filter(|(at, _)| !is_permitted[*at] && !is_denied_by_rule[*at])
            .flat_map(|(at, resource)| {
                [actor, PrincipalId::ANONYMOUS]
                    .into_iter()
                    .filter_map(move |holder| Grant::new(holder, action, *resource).ok())
                    .map(move |grant| (at, grant))
            })
            .collect();
        if !asked.is_empty() {
            let grants: Vec<Grant> = asked.iter().map(|(_, grant)| *grant).collect();
            let held = self
                .grants
                .held(&grants)
                .await
                .map_err(|error| AuthorisationError::Unavailable(Box::new(error)))?;
            for ((at, _), is_held) in asked.iter().zip(held) {
                is_permitted[*at] |= is_held;
            }
        }
        Ok(resources
            .iter()
            .zip(is_permitted)
            .map(|(resource, is_permitted)| {
                if is_permitted {
                    Decision::permitted(actor, action, *resource)
                } else {
                    Decision::denied(actor, action, *resource)
                }
            })
            .collect())
    }
}

impl<G: Grants> LocalAuthorisation<G> {
    /// Whether each resource is denied whatever is held: the install's administration and its
    /// policy are a person's, never a service account's.
    async fn denied_by_rule(
        &self,
        actor: PrincipalId,
        action: Action,
        resources: &[Resource],
    ) -> Result<Vec<bool>, AuthorisationError> {
        let is_a_person_s = |resource: &Resource| {
            matches!(action, Action::Administer | Action::SetPolicy)
                && *resource == Resource::install()
        };
        let is_service_account = resources.iter().any(is_a_person_s)
            && self
                .grants
                .is_service_account(actor)
                .await
                .map_err(|error| AuthorisationError::Unavailable(Box::new(error)))?;
        Ok(resources
            .iter()
            .map(|resource| is_service_account && is_a_person_s(resource))
            .collect())
    }
}

fn is_permitted_by_rule(actor: PrincipalId, action: Action, resource: Resource) -> bool {
    is_housekeeping(actor, action, resource) || is_own_credentials(actor, action, resource)
}

/// By grant alone, held by the actor or by anyone: what is permitted by rule is not reached.
impl<G: Grants> Reach for LocalAuthorisation<G> {
    async fn reached(
        &self,
        actor: PrincipalId,
        action: Action,
    ) -> Result<Vec<uuid::Uuid>, AuthorisationError> {
        self.grants
            .repositories_granted(&[actor, PrincipalId::ANONYMOUS], action)
            .await
            .map_err(|error| AuthorisationError::Unavailable(Box::new(error)))
    }
}

/// What Vauban does on its own — retention writing to a repository, a repository's expired
/// waivers lapsing, the install's settings setting its policy, the access declaration
/// administering the install, a repository's configuration setting whether it enforces policy —
/// permitted by rule, since the system principal never signs in and holds no grant.
fn is_housekeeping(actor: PrincipalId, action: Action, resource: Resource) -> bool {
    let is_retention = action == Action::Write && resource.repository_id().is_some();
    let is_waiver_lapse = action == Action::Waive && resource.repository_id().is_some();
    let is_install_setting = action == Action::SetPolicy && resource == Resource::install();
    let is_declared_access = action == Action::Administer && resource == Resource::install();
    let is_repository_setting = action == Action::SetPolicy && resource.repository_id().is_some();
    actor == PrincipalId::SYSTEM
        && (is_retention
            || is_waiver_lapse
            || is_install_setting
            || is_declared_access
            || is_repository_setting)
}

/// A principal enrolling or removing its own second factors, permitted by rule: no grant is
/// needed, and none could reach another's. Neither the anonymous nor the system principal holds
/// credentials of its own.
fn is_own_credentials(actor: PrincipalId, action: Action, resource: Resource) -> bool {
    action == Action::Write
        && resource.principal_id() == Some(actor)
        && actor != PrincipalId::ANONYMOUS
        && actor != PrincipalId::SYSTEM
}

/// Makes the person named the install's administrator: they administer the install and set its
/// policy, each by a grant of their own, and by that alone read no repository.
pub async fn appoint_install_administrator(
    principals: &impl Principals,
    grants: &impl Grants,
    name: &PrincipalName,
) -> Result<(), IdentityStoreError> {
    if principals.service_named(name).await?.is_some() {
        return Err(IdentityStoreError(format!(
            "`{name}` is a service account, and the install's administrator is a person"
        )));
    }
    let Some(principal) = principals.named(name).await? else {
        return Err(IdentityStoreError(format!(
            "no principal is named `{name}`"
        )));
    };
    let administrator = Grant::new(principal, Action::Administer, Resource::install())
        .expect("a principal can be granted administering the install");
    grants.give(&administrator).await?;
    let policy_setter = Grant::new(principal, Action::SetPolicy, Resource::install())
        .expect("a principal can be granted setting the install's policy");
    grants.give(&policy_setter).await
}

/// Who a declaration names: anyone, without a credential, or a principal by name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Holder {
    Anyone,
    Named(String),
}

/// Who may do what on the repositories, as the access declaration `text` says it.
pub fn declared_access(text: &str) -> Result<AccessDeclaration, InvalidAccess> {
    AccessDeclaration::read(text)
}

/// Each group `holders` name that `access` does not declare, once, in order.
pub fn undeclared_groups<'a>(
    access: &AccessDeclaration,
    holders: impl IntoIterator<Item = &'a Holder>,
) -> Vec<String> {
    access
        .groups()
        .undeclared(holders.into_iter().filter_map(|holder| match holder {
            Holder::Named(name) => Some(name.as_str()),
            Holder::Anyone => None,
        }))
}

/// `holders`, each group named standing for each of its members.
pub fn expanded(access: &AccessDeclaration, holders: &[(Action, Holder)]) -> Vec<(Action, Holder)> {
    holders
        .iter()
        .flat_map(|(action, holder)| match holder {
            Holder::Anyone => vec![(*action, Holder::Anyone)],
            Holder::Named(name) => access
                .groups()
                .expanded(name)
                .into_iter()
                .map(|member| (*action, Holder::Named(member.to_owned())))
                .collect(),
        })
        .collect()
}

/// Makes the grants held on `repository` exactly those declared: gives what is new, takes back
/// what is no longer declared, and keeps what is declared to a name no account in use holds until
/// one does. Answers the names nobody holds.
pub async fn declare_repository_grants(
    grants: &impl Grants,
    repository: Resource,
    declared: &[(Action, Holder)],
) -> Result<Vec<String>, IdentityStoreError> {
    let id = repository
        .repository_id()
        .ok_or_else(|| IdentityStoreError("grants are declared on a repository".to_owned()))?;
    for (action, holder) in declared {
        if *holder == Holder::Anyone {
            Grant::new(PrincipalId::ANONYMOUS, *action, repository)
                .map_err(|error| IdentityStoreError(error.to_string()))?;
        }
    }
    grants.declare(id, declared).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_anonymous_principal_holds_no_credentials_of_its_own() {
        let anonymous = PrincipalId::ANONYMOUS;
        let resource = Resource::principal(anonymous);
        assert!(!is_own_credentials(anonymous, Action::Write, resource));
    }

    #[test]
    fn the_system_principal_holds_no_credentials_of_its_own() {
        let system = PrincipalId::SYSTEM;
        let resource = Resource::principal(system);
        assert!(!is_own_credentials(system, Action::Write, resource));
    }

    #[test]
    fn the_system_sets_the_install_s_policy_by_rule() {
        let system = PrincipalId::SYSTEM;
        assert!(is_housekeeping(
            system,
            Action::SetPolicy,
            Resource::install()
        ));
    }

    #[test]
    fn the_system_sets_a_repository_s_enforcement_from_its_configuration_by_rule() {
        let system = PrincipalId::SYSTEM;
        let repository = Resource::repository(uuid::Uuid::nil());
        assert!(is_housekeeping(system, Action::SetPolicy, repository));
    }

    #[test]
    fn nobody_but_the_system_sets_a_repository_s_policy_by_rule() {
        let anonymous = PrincipalId::ANONYMOUS;
        let repository = Resource::repository(uuid::Uuid::nil());
        assert!(!is_housekeeping(anonymous, Action::SetPolicy, repository));
    }

    #[test]
    fn the_system_administers_the_install_by_rule() {
        let system = PrincipalId::SYSTEM;
        assert!(is_housekeeping(
            system,
            Action::Administer,
            Resource::install()
        ));
    }

    #[test]
    fn the_system_does_not_administer_a_repository_by_rule() {
        let system = PrincipalId::SYSTEM;
        let repository = Resource::repository(uuid::Uuid::nil());
        assert!(!is_housekeeping(system, Action::Administer, repository));
    }

    #[test]
    fn nobody_but_the_system_administers_the_install_by_rule() {
        let anonymous = PrincipalId::ANONYMOUS;
        assert!(!is_housekeeping(
            anonymous,
            Action::Administer,
            Resource::install()
        ));
    }

    #[test]
    fn the_system_lapses_a_repository_s_expired_waivers_by_rule() {
        let system = PrincipalId::SYSTEM;
        let repository = Resource::repository(uuid::Uuid::nil());
        assert!(is_housekeeping(system, Action::Waive, repository));
    }

    #[test]
    fn nobody_but_the_system_waives_by_rule() {
        let anonymous = PrincipalId::ANONYMOUS;
        let repository = Resource::repository(uuid::Uuid::nil());
        assert!(!is_housekeeping(anonymous, Action::Waive, repository));
    }

    #[test]
    fn nobody_but_the_system_sets_the_install_s_policy_by_rule() {
        let anonymous = PrincipalId::ANONYMOUS;
        assert!(!is_housekeeping(
            anonymous,
            Action::SetPolicy,
            Resource::install()
        ));
    }
}
