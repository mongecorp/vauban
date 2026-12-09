//! Which repositories a caller may read, as the authorisation port decides it.

use vauban_identity_contract::{Action, Authorisation, Caller, Outcome, Reach, Resource};

use crate::application::port::{ReadingError, RepositoryReading};
use crate::domain::RepositoryId;

pub struct AuthorisedReading<Z> {
    authorisation: Z,
}

impl<Z> AuthorisedReading<Z> {
    pub fn new(authorisation: Z) -> Self {
        Self { authorisation }
    }
}

impl<Z: Authorisation + Reach> RepositoryReading for AuthorisedReading<Z> {
    /// Reached by grant, within what the caller's credential reaches.
    async fn readable(&self, caller: &Caller) -> Result<Vec<RepositoryId>, ReadingError> {
        let reached = self
            .authorisation
            .reached(caller.principal(), Action::Read)
            .await
            .map_err(|error| ReadingError(Box::new(error)))?;
        Ok(reached
            .into_iter()
            .filter(|authority| caller.reaches(Action::Read, Resource::repository(*authority)))
            .map(RepositoryId::from_uuid)
            .collect())
    }

    /// Decided on the repository's authority, within what the caller's credential reaches.
    async fn may_read(
        &self,
        caller: &Caller,
        authority: RepositoryId,
    ) -> Result<bool, ReadingError> {
        let resource = Resource::repository(authority.as_uuid());
        if !caller.reaches(Action::Read, resource) {
            return Ok(false);
        }
        let decision = self
            .authorisation
            .check(caller.principal(), Action::Read, resource)
            .await
            .map_err(|error| ReadingError(Box::new(error)))?;
        Ok(decision.outcome() == Outcome::Permitted)
    }
}
