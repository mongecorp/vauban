use time::OffsetDateTime;
use vauban_policy_contract::WantedVerdict;
use vauban_registry::contract::{ArtefactHoldings, Holding};
use vauban_storage::contract::Digest;

use super::RejudgingError;
use super::port::{JudgeArtefact, VerdictRequests};

/// Judges each wanted verdict as its artefact is held in the repository asked, keeping it, and
/// forgets each request answered: judged, or no longer held. Fails while one cannot be judged.
pub async fn judge_what_is_wanted(
    holdings: &impl ArtefactHoldings,
    judging: &impl JudgeArtefact,
    requests: &impl VerdictRequests,
    wanted: &[WantedVerdict],
    now: OffsetDateTime,
) -> Result<(), RejudgingError> {
    let digests = wanted
        .iter()
        .map(|wanted| wanted.digest.parse::<Digest>())
        .collect::<Result<Vec<_>, _>>()
        .map_err(failed)?;
    let held = holdings.held(&digests).await.map_err(failed)?;
    let asked: Vec<Holding> = held
        .into_iter()
        .filter(|holding| wanted.iter().any(|wanted| is_asked(wanted, holding)))
        .collect();
    let judged = judging.judge_among(&asked, now).await;
    let unjudged: Vec<&Holding> = asked
        .iter()
        .zip(&judged)
        .filter(|(_, verdict)| verdict.is_err())
        .map(|(holding, _)| holding)
        .collect();
    let answered: Vec<WantedVerdict> = wanted
        .iter()
        .filter(|wanted| !unjudged.iter().any(|holding| is_asked(wanted, holding)))
        .cloned()
        .collect();
    requests.forget(&answered).await.map_err(failed)?;
    match judged.into_iter().find_map(Result::err) {
        Some(error) => Err(failed(error)),
        None => Ok(()),
    }
}

fn is_asked(wanted: &WantedVerdict, holding: &Holding) -> bool {
    wanted.repository == holding.repository && wanted.digest == holding.digest.to_string()
}

fn failed(error: impl std::error::Error + Send + Sync + 'static) -> RejudgingError {
    RejudgingError(Box::new(error))
}
