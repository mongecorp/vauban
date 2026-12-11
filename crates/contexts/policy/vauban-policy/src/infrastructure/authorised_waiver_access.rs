//! Who may read or waive in a repository, from the authorisation port, on its authority.

use std::collections::HashSet;

use uuid::Uuid;
use vauban_identity_contract::{Action, Authorisation, Caller, Outcome, Reach, Resource};

use crate::application::port::{WaiverAccess, WaiverAccessError};

pub struct AuthorisedWaiverAccess<A> {
    authorisation: A,
}

impl<A> AuthorisedWaiverAccess<A> {
    pub fn new(authorisation: A) -> Self {
        Self { authorisation }
    }
}

impl<A: Authorisation> AuthorisedWaiverAccess<A> {
    /// Decided within what the caller's credential reaches.
    async fn may(
        &self,
        caller: &Caller,
        action: Action,
        authority: Uuid,
    ) -> Result<bool, WaiverAccessError> {
        let resource = Resource::repository(authority);
        if !caller.reaches(action, resource) {
            return Ok(false);
        }
        let decision = self
            .authorisation
            .check(caller.principal(), action, resource)
            .await
            .map_err(|error| WaiverAccessError(Box::new(error)))?;
        Ok(decision.outcome() == Outcome::Permitted)
    }

    /// Decided together, within what the caller's credential reaches.
    async fn may_among(
        &self,
        caller: &Caller,
        action: Action,
        authorities: &[Uuid],
    ) -> Result<HashSet<Uuid>, WaiverAccessError> {
        let reached: Vec<Resource> = authorities
            .iter()
            .map(|authority| Resource::repository(*authority))
            .filter(|resource| caller.reaches(action, *resource))
            .collect();
        let decisions = self
            .authorisation
            .check_among(caller.principal(), action, &reached)
            .await
            .map_err(|error| WaiverAccessError(Box::new(error)))?;
        Ok(decisions
            .iter()
            .filter(|decision| decision.outcome() == Outcome::Permitted)
            .filter_map(|decision| decision.resource().repository_id())
            .collect())
    }
}

impl<A: Authorisation + Reach> WaiverAccess for AuthorisedWaiverAccess<A> {
    async fn may_read(&self, caller: &Caller, authority: Uuid) -> Result<bool, WaiverAccessError> {
        self.may(caller, Action::Read, authority).await
    }

    async fn may_waive(&self, caller: &Caller, authority: Uuid) -> Result<bool, WaiverAccessError> {
        self.may(caller, Action::Waive, authority).await
    }

    async fn readable_among(
        &self,
        caller: &Caller,
        authorities: &[Uuid],
    ) -> Result<HashSet<Uuid>, WaiverAccessError> {
        self.may_among(caller, Action::Read, authorities).await
    }

    async fn waivable_among(
        &self,
        caller: &Caller,
        authorities: &[Uuid],
    ) -> Result<HashSet<Uuid>, WaiverAccessError> {
        self.may_among(caller, Action::Waive, authorities).await
    }

    /// Reached within what the caller's credential reaches.
    async fn waivable(&self, caller: &Caller) -> Result<Vec<Uuid>, WaiverAccessError> {
        let reached = self
            .authorisation
            .reached(caller.principal(), Action::Waive)
            .await
            .map_err(|error| WaiverAccessError(Box::new(error)))?;
        Ok(reached
            .into_iter()
            .filter(|authority| caller.reaches(Action::Waive, Resource::repository(*authority)))
            .collect())
    }
}
