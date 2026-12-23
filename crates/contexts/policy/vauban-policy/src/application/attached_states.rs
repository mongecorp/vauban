use vauban_policy_contract::{HeldArtefact, VerdictState, VerdictStates, VerdictStatesUnavailable};
use vauban_storage::contract::Digest;

use super::port::HeldAttachments;

/// The verdict states of held artefacts, those served beside their image told apart: whatever
/// verdict was kept for one as if it were an image does not count.
pub struct AttachedStates<S, B> {
    pub states: S,
    pub attachments: B,
}

impl<S: VerdictStates, B: HeldAttachments> VerdictStates for AttachedStates<S, B> {
    async fn of(
        &self,
        held: &[HeldArtefact],
    ) -> Result<Vec<VerdictState>, VerdictStatesUnavailable> {
        let states = self.states.of(held).await?;
        let digests = held
            .iter()
            .map(|held| held.digest.parse::<Digest>())
            .collect::<Result<Vec<_>, _>>()
            .map_err(unavailable)?;
        let asked: Vec<_> = held
            .iter()
            .map(|held| held.repository.as_str())
            .zip(&digests)
            .collect();
        let attached = self
            .attachments
            .are_attached(&asked)
            .await
            .map_err(unavailable)?;
        Ok(states
            .into_iter()
            .zip(attached)
            .map(|(state, is_attached)| {
                if is_attached {
                    VerdictState::Attached
                } else {
                    state
                }
            })
            .collect())
    }
}

fn unavailable(error: impl std::error::Error + Send + Sync + 'static) -> VerdictStatesUnavailable {
    VerdictStatesUnavailable(Box::new(error))
}
