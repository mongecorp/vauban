//! Read access, decided by the authorisation port on the repository's authority.

use vauban_identity_contract::{Action, Authorisation, Outcome, PrincipalId, Resource};

use crate::application::port::{Access, ReadAccess};
use crate::domain::Repository;

pub struct AuthorisedReads<Z> {
    authorisation: Z,
}

impl<Z> AuthorisedReads<Z> {
    pub fn new(authorisation: Z) -> Self {
        Self { authorisation }
    }
}

impl<Z: Authorisation> ReadAccess for AuthorisedReads<Z> {
    async fn to(&self, reader: PrincipalId, repository: &Repository) -> Access {
        let resource = Resource::repository(repository.authority().as_uuid());
        match self
            .authorisation
            .check(reader, Action::Read, resource)
            .await
        {
            Ok(decision) if decision.outcome() == Outcome::Permitted => Access::Granted,
            Ok(_) => Access::Refused,
            Err(error) => {
                tracing::error!(%error, "read access could not be decided");
                Access::Undecidable
            }
        }
    }
}
