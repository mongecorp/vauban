use vauban_identity_contract::{Action, Authorisation, Caller, Outcome, Resource};

use crate::application::port::{AdministrationUndecidable, InstallAdministration};

/// Who administers the install, as the authorisation port decides, within what the caller's
/// credential reaches.
pub struct AuthorisedAdministration<A> {
    authorisation: A,
}

impl<A> AuthorisedAdministration<A> {
    pub fn new(authorisation: A) -> Self {
        Self { authorisation }
    }
}

impl<A: Authorisation> InstallAdministration for AuthorisedAdministration<A> {
    async fn is_administering(&self, caller: &Caller) -> Result<bool, AdministrationUndecidable> {
        if !caller.reaches(Action::Administer, Resource::install()) {
            return Ok(false);
        }
        let decision = self
            .authorisation
            .check(caller.principal(), Action::Administer, Resource::install())
            .await
            .map_err(|error| AdministrationUndecidable(Box::new(error)))?;
        Ok(decision.outcome() == Outcome::Permitted)
    }
}
