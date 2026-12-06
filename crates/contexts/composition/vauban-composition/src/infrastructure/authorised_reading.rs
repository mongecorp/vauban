//! Whether a caller may read a repository, from the authorisation port, as registry decides a pull.

use vauban_identity_contract::{Action, Authorisation, Caller, Outcome, Resource};

use crate::application::port::{ReadingError, RepositoryReading};

pub struct AuthorisedReading<Z> {
    authorisation: Z,
}

impl<Z> AuthorisedReading<Z> {
    pub fn new(authorisation: Z) -> Self {
        Self { authorisation }
    }
}

impl<Z: Authorisation> RepositoryReading for AuthorisedReading<Z> {
    /// Decided on the repository's authority, within what the caller's credential reaches.
    async fn may_read(&self, caller: &Caller, authority: uuid::Uuid) -> Result<bool, ReadingError> {
        let resource = Resource::repository(authority);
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
