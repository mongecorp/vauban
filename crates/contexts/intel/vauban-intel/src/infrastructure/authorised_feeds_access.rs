use vauban_identity_contract::{Action, Authorisation, Caller, Outcome, Resource};

use crate::application::port::{AffectedAccess, FeedsAccess, FeedsAccessError, FindingsAccess};

/// Who may read the feeds and the findings register, as the authorisation port decides:
/// administering the install, within what the caller's credential reaches.
pub struct AuthorisedFeedsAccess<A> {
    authorisation: A,
}

impl<A> AuthorisedFeedsAccess<A> {
    pub fn new(authorisation: A) -> Self {
        Self { authorisation }
    }
}

impl<A: Authorisation> FeedsAccess for AuthorisedFeedsAccess<A> {
    async fn may_read(&self, caller: &Caller) -> Result<bool, FeedsAccessError> {
        if !caller.reaches(Action::Administer, Resource::install()) {
            return Ok(false);
        }
        let decision = self
            .authorisation
            .check(caller.principal(), Action::Administer, Resource::install())
            .await
            .map_err(|error| FeedsAccessError::Undecidable(Box::new(error)))?;
        Ok(decision.outcome() == Outcome::Permitted)
    }
}

impl<A: Authorisation> FindingsAccess for AuthorisedFeedsAccess<A> {
    async fn may_read(&self, caller: &Caller) -> Result<bool, FeedsAccessError> {
        FeedsAccess::may_read(self, caller).await
    }
}

impl<A: Authorisation> AffectedAccess for AuthorisedFeedsAccess<A> {
    async fn may_ask(&self, caller: &Caller) -> Result<bool, FeedsAccessError> {
        FeedsAccess::may_read(self, caller).await
    }
}
