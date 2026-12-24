/// A principal, by reference only: display values are resolved when the record is read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct PrincipalId(uuid::Uuid);

impl PrincipalId {
    /// Whoever acts without a credential, until identity guards the registry (epic 4).
    pub const ANONYMOUS: Self = Self(uuid::Uuid::nil());

    /// Vauban itself, acting on its own schedule: retention, collection.
    pub const SYSTEM: Self = Self(uuid::Uuid::max());

    pub fn from_uuid(uuid: uuid::Uuid) -> Self {
        Self(uuid)
    }

    pub fn as_uuid(&self) -> uuid::Uuid {
        self.0
    }
}

/// The closed set of things a principal may be permitted to do.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Action {
    Read,
    Write,
    Promote,
    Administer,
    Waive,
    SetPolicy,
}

impl Action {
    pub fn code(&self) -> &'static str {
        match self {
            Self::Read => "read",
            Self::Write => "write",
            Self::Promote => "promote",
            Self::Administer => "administer",
            Self::Waive => "waive",
            Self::SetPolicy => "set_policy",
        }
    }
}

/// What authority binds to, by reference: one repository, one principal's own credentials, or
/// the install as a whole.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Resource {
    repository: Option<uuid::Uuid>,
    principal: Option<PrincipalId>,
}

impl Resource {
    pub fn repository(repository: uuid::Uuid) -> Self {
        Self {
            repository: Some(repository),
            principal: None,
        }
    }

    /// A principal's own credentials, such as its second factors.
    pub fn principal(principal: PrincipalId) -> Self {
        Self {
            repository: None,
            principal: Some(principal),
        }
    }

    /// The install itself: who may invite, approve and set install-wide policy.
    pub fn install() -> Self {
        Self {
            repository: None,
            principal: None,
        }
    }

    /// The repository this resource is; none for the install or a principal.
    pub fn repository_id(&self) -> Option<uuid::Uuid> {
        self.repository
    }

    /// The principal whose credentials this resource is; none for the install or a repository.
    pub fn principal_id(&self) -> Option<PrincipalId> {
        self.principal
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    Permitted,
    Denied,
}

impl Outcome {
    pub fn code(&self) -> &'static str {
        match self {
            Self::Permitted => "permitted",
            Self::Denied => "denied",
        }
    }
}

/// The core's opaque reference for a decision it made; none for a local one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecisionReference(String);

impl DecisionReference {
    pub fn new(reference: String) -> Self {
        Self(reference)
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// An authorisation decision: the outcome, and what it was about. Only an authorisation
/// adapter makes one, which is what lets an audit record demand it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Decision {
    actor: PrincipalId,
    action: Action,
    resource: Resource,
    outcome: Outcome,
    reference: Option<DecisionReference>,
}

impl Decision {
    pub fn permitted(actor: PrincipalId, action: Action, resource: Resource) -> Self {
        Self {
            actor,
            action,
            resource,
            outcome: Outcome::Permitted,
            reference: None,
        }
    }

    pub fn denied(actor: PrincipalId, action: Action, resource: Resource) -> Self {
        Self {
            outcome: Outcome::Denied,
            ..Self::permitted(actor, action, resource)
        }
    }

    /// The same decision, as the core made it under `reference`.
    pub fn referenced(self, reference: DecisionReference) -> Self {
        Self {
            reference: Some(reference),
            ..self
        }
    }

    /// The same decision, refused by policy under `refusal` where the grants permitted it; one they
    /// denied stays as they denied it.
    pub fn refused_by(self, refusal: DecisionReference) -> Self {
        if self.outcome == Outcome::Denied {
            return self;
        }
        Self {
            outcome: Outcome::Denied,
            reference: Some(refusal),
            ..self
        }
    }

    pub fn actor(&self) -> PrincipalId {
        self.actor
    }

    pub fn action(&self) -> Action {
        self.action
    }

    pub fn resource(&self) -> Resource {
        self.resource
    }

    pub fn outcome(&self) -> Outcome {
        self.outcome
    }

    pub fn reference(&self) -> Option<&DecisionReference> {
        self.reference.as_ref()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_repository_resource_names_its_repository() {
        let id = uuid::Uuid::now_v7();
        assert_eq!(Resource::repository(id).repository_id(), Some(id));
    }

    #[test]
    fn the_install_is_no_repository() {
        assert_eq!(Resource::install().repository_id(), None);
    }

    #[test]
    fn a_principal_resource_names_its_principal_and_no_repository() {
        let principal = PrincipalId::from_uuid(uuid::Uuid::now_v7());
        let resource = Resource::principal(principal);
        assert_eq!(
            (resource.principal_id(), resource.repository_id()),
            (Some(principal), None)
        );
    }

    #[test]
    fn a_principal_is_never_mistaken_for_the_install() {
        let principal = PrincipalId::from_uuid(uuid::Uuid::nil());
        assert_ne!(Resource::install(), Resource::principal(principal));
    }

    fn read_permitted() -> Decision {
        let reader = PrincipalId::from_uuid(uuid::Uuid::now_v7());
        Decision::permitted(
            reader,
            Action::Read,
            Resource::repository(uuid::Uuid::now_v7()),
        )
    }

    #[test]
    fn a_decision_refused_by_policy_is_denied_under_the_refusal() {
        let refused = read_permitted().refused_by(DecisionReference::new("dn_1".to_owned()));
        assert_eq!(
            (
                refused.outcome(),
                refused.reference().map(DecisionReference::as_str)
            ),
            (Outcome::Denied, Some("dn_1"))
        );
    }

    #[test]
    fn a_decision_refused_by_policy_keeps_who_asked_what_of_which_resource() {
        let permitted = read_permitted();
        let refused = permitted
            .clone()
            .refused_by(DecisionReference::new("dn_1".to_owned()));
        assert_eq!(
            (refused.actor(), refused.action(), refused.resource()),
            (permitted.actor(), permitted.action(), permitted.resource())
        );
    }

    #[test]
    fn a_decision_the_grants_denied_keeps_its_own_outcome_and_reference_when_refused_by_policy() {
        let reader = PrincipalId::from_uuid(uuid::Uuid::now_v7());
        let denied = Decision::denied(
            reader,
            Action::Read,
            Resource::repository(uuid::Uuid::now_v7()),
        )
        .referenced(DecisionReference::new("core-1".to_owned()));
        let refused = denied
            .clone()
            .refused_by(DecisionReference::new("dn_1".to_owned()));
        assert_eq!(refused, denied);
    }

    #[test]
    fn the_install_is_never_mistaken_for_a_repository() {
        assert_ne!(Resource::install(), Resource::repository(uuid::Uuid::nil()));
    }
}
