use uuid::Uuid;
use vauban_identity_contract::{Action, Authorisation, Caller, Outcome, Resource};

use crate::application::port::{DenialAccess, DenialAccessError};

/// Who may read a denial, as the authorisation port decides: read on the repository it was made
/// in, within what the caller's token reaches; administering the install for one kept before
/// authorities were recorded (D-41).
pub struct AuthorisedDenialAccess<A> {
    authorisation: A,
}

impl<A> AuthorisedDenialAccess<A> {
    pub fn new(authorisation: A) -> Self {
        Self { authorisation }
    }
}

impl<A: Authorisation> DenialAccess for AuthorisedDenialAccess<A> {
    async fn may_read(
        &self,
        caller: &Caller,
        authority: Option<Uuid>,
    ) -> Result<bool, DenialAccessError> {
        let (action, resource) = match authority {
            Some(authority) => (Action::Read, Resource::repository(authority)),
            None => (Action::Administer, Resource::install()),
        };
        if !caller.reaches(action, resource) {
            return Ok(false);
        }
        let decision = self
            .authorisation
            .check(caller.principal(), action, resource)
            .await
            .map_err(|error| DenialAccessError::Undecidable(Box::new(error)))?;
        Ok(decision.outcome() == Outcome::Permitted)
    }
}
