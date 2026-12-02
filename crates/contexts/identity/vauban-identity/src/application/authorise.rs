use vauban_identity_contract::{
    Action, Authorisation, AuthorisationError, Decision, PrincipalId, Resource,
};

use super::{Grants, IdentityStoreError, Principals};
use crate::domain::{Grant, PrincipalName};

/// Authorisation standalone: a check is permitted when a grant says so, and denied otherwise
/// (VADR-017). What anyone may read, every principal may read; the system writes for its
/// housekeeping by rule.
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
        if is_housekeeping(actor, action, resource) {
            return Ok(Decision::permitted(actor, action, resource));
        }
        let sufficient: Vec<Grant> = [actor, PrincipalId::ANONYMOUS]
            .into_iter()
            .filter_map(|holder| Grant::new(holder, action, resource).ok())
            .collect();
        let is_granted = self
            .grants
            .hold_any(&sufficient)
            .await
            .map_err(|error| AuthorisationError::Unavailable(Box::new(error)))?;
        Ok(if is_granted {
            Decision::permitted(actor, action, resource)
        } else {
            Decision::denied(actor, action, resource)
        })
    }
}

/// What Vauban does on its own schedule — retention writing to a repository — permitted by rule,
/// since the system principal never signs in and holds no grant (VADR-029).
fn is_housekeeping(actor: PrincipalId, action: Action, resource: Resource) -> bool {
    actor == PrincipalId::SYSTEM && action == Action::Write && resource.repository_id().is_some()
}

/// Makes the principal named the install's administrator: it administers the install, and by
/// that alone reads no repository (VADR-028).
pub async fn appoint_install_administrator(
    principals: &impl Principals,
    grants: &impl Grants,
    name: &PrincipalName,
) -> Result<(), IdentityStoreError> {
    let Some(credential) = principals.credential(name).await? else {
        return Err(IdentityStoreError(format!(
            "no principal is named `{name}`"
        )));
    };
    let administrator = Grant::new(
        credential.principal,
        Action::Administer,
        Resource::install(),
    )
    .expect("a principal can be granted administering the install");
    grants.give(&administrator).await
}

/// Who a declaration names: anyone, without a credential, or a principal by name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Holder {
    Anyone,
    Named(String),
}

/// Makes the grants held on `repository` exactly those declared: gives what is new, takes back
/// what is no longer declared. Answers the names no principal holds, which are skipped.
pub async fn declare_repository_grants(
    principals: &impl Principals,
    grants: &impl Grants,
    repository: Resource,
    declared: &[(Action, Holder)],
) -> Result<Vec<String>, IdentityStoreError> {
    let mut wanted = Vec::new();
    let mut unknown = Vec::new();
    for (action, holder) in declared {
        let principal = match holder {
            Holder::Anyone => Some(PrincipalId::ANONYMOUS),
            Holder::Named(name) => match name.parse::<PrincipalName>() {
                Ok(name) => principals.named(&name).await?,
                Err(_) => None,
            },
        };
        let Some(principal) = principal else {
            if let Holder::Named(name) = holder {
                unknown.push(name.clone());
            }
            continue;
        };
        let grant = Grant::new(principal, *action, repository)
            .map_err(|error| IdentityStoreError(error.to_string()))?;
        wanted.push(grant);
    }
    let held = grants.on(repository).await?;
    for grant in held.iter().filter(|grant| !wanted.contains(grant)) {
        grants.take_back(grant).await?;
    }
    for grant in wanted.iter().filter(|grant| !held.contains(grant)) {
        grants.give(grant).await?;
    }
    Ok(unknown)
}
