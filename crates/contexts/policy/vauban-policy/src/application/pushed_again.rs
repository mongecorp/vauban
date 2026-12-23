use vauban_registry::contract::ArtefactHoldings;

use super::RejudgingError;
use super::port::KeptRefusals;

/// Ends the refusals of `artefact` that a push has outdated: one deleted, then pushed again, starts
/// its age anew in the repository it was pushed to. Answers how many.
pub async fn judge_afresh_what_was_pushed_again(
    holdings: &impl ArtefactHoldings,
    refusals: &impl KeptRefusals,
    artefact: &str,
) -> Result<u64, RejudgingError> {
    let digest = artefact.parse().map_err(failed)?;
    let held = holdings.held(&[digest]).await.map_err(failed)?;
    refusals.end_those_before_the_push(&held).await
}

fn failed(error: impl std::error::Error + Send + Sync + 'static) -> RejudgingError {
    RejudgingError(Box::new(error))
}
