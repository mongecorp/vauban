//! The verdict states of a page, asking for the verdicts it finds pending to be judged.

use vauban_policy_contract::{HeldArtefact, VerdictState, VerdictStates, VerdictStatesUnavailable};

use super::port::VerdictRequests;

/// How many pending verdicts one page asks for, of those not asked for already: the next page
/// read asks for the rest.
pub const VERDICTS_WANTED_AT_ONCE: usize = 25;

pub struct PendingAskedFor<S, R> {
    pub states: S,
    pub requests: R,
}

impl<S: VerdictStates, R: VerdictRequests> VerdictStates for PendingAskedFor<S, R> {
    /// A page whose pending verdicts cannot be asked for is still answered.
    async fn of(
        &self,
        held: &[HeldArtefact],
    ) -> Result<Vec<VerdictState>, VerdictStatesUnavailable> {
        let states = self.states.of(held).await?;
        let pending: Vec<HeldArtefact> = held
            .iter()
            .zip(&states)
            .filter(|(_, state)| **state == VerdictState::Pending)
            .map(|(held, _)| held.clone())
            .collect();
        if pending.is_empty() {
            return Ok(states);
        }
        if let Err(error) = self.requests.want(&pending, VERDICTS_WANTED_AT_ONCE).await {
            tracing::warn!(%error, "the pending verdicts of a page could not be asked for");
        }
        Ok(states)
    }
}
