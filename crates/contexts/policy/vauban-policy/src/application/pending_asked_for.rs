//! The verdict states of held artefacts, asking for the verdicts missing among them to be judged.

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
        ask_for(&self.requests, held, &states, &[VerdictState::Pending]).await;
        Ok(states)
    }
}

/// As [`PendingAskedFor`], where a verdict is waited for: what Vauban reads nothing inside shows as
/// given up until it is judged, which no page asks for.
pub struct UnjudgedAskedFor<S, R> {
    pub states: S,
    pub requests: R,
}

impl<S: VerdictStates, R: VerdictRequests> VerdictStates for UnjudgedAskedFor<S, R> {
    async fn of(
        &self,
        held: &[HeldArtefact],
    ) -> Result<Vec<VerdictState>, VerdictStatesUnavailable> {
        let states = self.states.of(held).await?;
        let unjudged = [VerdictState::Pending, VerdictState::GivenUp];
        ask_for(&self.requests, held, &states, &unjudged).await;
        Ok(states)
    }
}

/// Asks for the verdict of each of `held` whose state is one of `missing`.
async fn ask_for(
    requests: &impl VerdictRequests,
    held: &[HeldArtefact],
    states: &[VerdictState],
    missing: &[VerdictState],
) {
    let wanted: Vec<HeldArtefact> = held
        .iter()
        .zip(states)
        .filter(|(_, state)| missing.contains(state))
        .map(|(held, _)| held.clone())
        .collect();
    if wanted.is_empty() {
        return;
    }
    if let Err(error) = requests.want(&wanted, VERDICTS_WANTED_AT_ONCE).await {
        tracing::warn!(%error, "the verdicts missing could not be asked for");
    }
}
