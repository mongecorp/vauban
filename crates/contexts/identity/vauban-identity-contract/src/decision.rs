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

/// The closed set of things a principal may be permitted to do (SAD §4.6.1).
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

/// What authority binds to: a repository, always, by reference.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Resource {
    repository: uuid::Uuid,
}

impl Resource {
    pub fn repository(repository: uuid::Uuid) -> Self {
        Self { repository }
    }

    pub fn repository_id(&self) -> uuid::Uuid {
        self.repository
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
