//! The verdict states of held artefacts, asking for the verdicts pending among them to be judged.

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
        ask_for_pending(&self.requests, held, &states).await;
        Ok(states)
    }
}

/// Asks for the verdict of each of `held` whose state is pending.
async fn ask_for_pending(
    requests: &impl VerdictRequests,
    held: &[HeldArtefact],
    states: &[VerdictState],
) {
    let wanted: Vec<HeldArtefact> = held
        .iter()
        .zip(states)
        .filter(|(_, state)| **state == VerdictState::Pending)
        .map(|(held, _)| held.clone())
        .collect();
    if wanted.is_empty() {
        return;
    }
    if let Err(error) = requests.want(&wanted, VERDICTS_WANTED_AT_ONCE).await {
        tracing::warn!(%error, "the verdicts pending could not be asked for");
    }
}
