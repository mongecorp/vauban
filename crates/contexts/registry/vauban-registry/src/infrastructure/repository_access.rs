//! Who is asking and what they may do, from the identity and authorisation ports.

use vauban_identity_contract::{Action, Authorisation, Caller, Identity, Outcome, Resource};

use crate::application::port::{Access, Asking, RepositoryAccess};
use crate::domain::Repository;

pub struct AuthorisedAccess<I, Z> {
    identity: I,
    authorisation: Z,
}

impl<I, Z> AuthorisedAccess<I, Z> {
    pub fn new(identity: I, authorisation: Z) -> Self {
        Self {
            identity,
            authorisation,
        }
    }
}

impl<I: Identity, Z: Authorisation> RepositoryAccess for AuthorisedAccess<I, Z> {
    async fn caller(&self, bearer: Option<&str>) -> Asking {
        let Some(bearer) = bearer else {
            return Asking::As(Caller::anonymous());
        };
        match self.identity.resolve(bearer).await {
            Ok(Some(caller)) => Asking::As(caller),
            Ok(None) => Asking::Nobody,
            Err(error) => {
                tracing::error!(%error, "who is asking could not be decided");
                Asking::Undecidable
            }
        }
    }

    /// Decided on the repository's authority, within what the caller's token reaches.
    async fn decide(&self, caller: &Caller, action: Action, repository: &Repository) -> Access {
        let resource = Resource::repository(repository.authority().as_uuid());
        if !caller.reaches(action, resource) {
            return Access::Refused;
        }
        match self
            .authorisation
            .check(caller.principal(), action, resource)
            .await
        {
            Ok(decision) if decision.outcome() == Outcome::Permitted => Access::Granted,
            Ok(_) => Access::Refused,
            Err(error) => {
                tracing::error!(%error, "access could not be decided");
                Access::Undecidable
            }
        }
    }
}
