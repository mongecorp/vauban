use vauban_identity_contract::{Action, PrincipalId, Resource};

/// One permission held: *(principal, action, resource)*, the triple the core calls a relation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Grant {
    principal: PrincipalId,
    action: Action,
    resource: Resource,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum InvalidGrant {
    #[error("without a credential, only reading a repository can be granted")]
    AnonymousBeyondRead,
    /// A principal's own credentials are its own by rule, never by a grant.
    #[error("nothing on a principal's own credentials is granted")]
    OwnCredentials,
}

impl Grant {
    pub fn new(
        principal: PrincipalId,
        action: Action,
        resource: Resource,
    ) -> Result<Self, InvalidGrant> {
        if resource.principal_id().is_some() {
            return Err(InvalidGrant::OwnCredentials);
        }
        let is_reading_a_repository = action == Action::Read && resource.repository_id().is_some();
        if principal == PrincipalId::ANONYMOUS && !is_reading_a_repository {
            return Err(InvalidGrant::AnonymousBeyondRead);
        }
        Ok(Self {
            principal,
            action,
            resource,
        })
    }

    pub fn principal(&self) -> PrincipalId {
        self.principal
    }

    pub fn action(&self) -> Action {
        self.action
    }

    pub fn resource(&self) -> Resource {
        self.resource
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn repository() -> Resource {
        Resource::repository(uuid::Uuid::now_v7())
    }

    fn someone() -> PrincipalId {
        PrincipalId::from_uuid(uuid::Uuid::now_v7())
    }

    #[test]
    fn a_principal_may_be_granted_any_action_on_a_repository_or_the_install() {
        assert!(Grant::new(someone(), Action::Promote, repository()).is_ok());
        assert!(Grant::new(someone(), Action::Administer, Resource::install()).is_ok());
    }

    #[test]
    fn nothing_on_a_principal_s_own_credentials_is_granted() {
        let grant = Grant::new(someone(), Action::Write, Resource::principal(someone()));
        assert_eq!(grant, Err(InvalidGrant::OwnCredentials));
    }

    #[test]
    fn anyone_may_be_granted_reading_a_repository() {
        assert!(Grant::new(PrincipalId::ANONYMOUS, Action::Read, repository()).is_ok());
    }

    #[test]
    fn without_a_credential_nothing_but_reading_a_repository_is_granted() {
        assert_eq!(
            Grant::new(PrincipalId::ANONYMOUS, Action::Write, repository()),
            Err(InvalidGrant::AnonymousBeyondRead)
        );
        assert_eq!(
            Grant::new(PrincipalId::ANONYMOUS, Action::Read, Resource::install()),
            Err(InvalidGrant::AnonymousBeyondRead)
        );
    }
}
