//! Which repositories a caller may read, whose policy they may set and where they may promote,
//! as the authorisation port decides it.

use vauban_identity_contract::{Action, Authorisation, Caller, Outcome, Reach, Resource};

use crate::application::port::{
    PolicySetting, Promoting, ReadingError, RepositoryReading, Writing,
};
use crate::contract::{ReadableAuthorities, ReadableAuthoritiesUnavailable};
use crate::domain::RepositoryId;

pub struct AuthorisedReading<Z> {
    authorisation: Z,
}

impl<Z> AuthorisedReading<Z> {
    pub fn new(authorisation: Z) -> Self {
        Self { authorisation }
    }
}

impl<Z: Authorisation> AuthorisedReading<Z> {
    /// Decided on the repository's authority, within what the caller's credential reaches.
    async fn may(
        &self,
        caller: &Caller,
        action: Action,
        authority: RepositoryId,
    ) -> Result<bool, ReadingError> {
        let resource = Resource::repository(authority.as_uuid());
        if !caller.reaches(action, resource) {
            return Ok(false);
        }
        let decision = self
            .authorisation
            .check(caller.principal(), action, resource)
            .await
            .map_err(|error| ReadingError(Box::new(error)))?;
        Ok(decision.outcome() == Outcome::Permitted)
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

    async fn may_read(
        &self,
        caller: &Caller,
        authority: RepositoryId,
    ) -> Result<bool, ReadingError> {
        self.may(caller, Action::Read, authority).await
    }
}

impl<Z: Authorisation + Reach> PolicySetting for AuthorisedReading<Z> {
    async fn may_set_policy(
        &self,
        caller: &Caller,
        authority: RepositoryId,
    ) -> Result<bool, ReadingError> {
        self.may(caller, Action::SetPolicy, authority).await
    }
}

impl<Z: Authorisation + Reach> Writing for AuthorisedReading<Z> {
    async fn may_write(
        &self,
        caller: &Caller,
        authority: RepositoryId,
    ) -> Result<bool, ReadingError> {
        self.may(caller, Action::Write, authority).await
    }
}

impl<Z: Authorisation + Reach> Promoting for AuthorisedReading<Z> {
    async fn may_promote(
        &self,
        caller: &Caller,
        authority: RepositoryId,
    ) -> Result<bool, ReadingError> {
        self.may(caller, Action::Promote, authority).await
    }
}

impl<Z: Authorisation + Reach> ReadableAuthorities for AuthorisedReading<Z> {
    async fn readable(
        &self,
        caller: &Caller,
    ) -> Result<Vec<uuid::Uuid>, ReadableAuthoritiesUnavailable> {
        let readable = RepositoryReading::readable(self, caller)
            .await
            .map_err(|error| ReadableAuthoritiesUnavailable(Box::new(error)))?;
        Ok(readable.iter().map(RepositoryId::as_uuid).collect())
    }
}
