//! The verdict a pull of a reference, a tag or a digest, from one repository would meet.

use time::OffsetDateTime;
use vauban_identity_contract::Caller;
use vauban_policy_contract::PullDecision;
use vauban_registry::contract::{PromotionTargets, PulledPlacements};

use super::artefact_verdicts::{VerdictReading, verdict_in};
use super::port::{ForeseeJudgement, WaiverAccess};
use super::{ArtefactVerdictsError, RepositoryVerdict};

/// The verdict a pull of `reference` from `repository` would meet, the first refusing it where it
/// is judged in more than one; none alike for a reference the repository does not hold and one
/// in a repository the caller may not read.
pub async fn verdict_by_reference<J, A, T>(
    placements: &impl PulledPlacements,
    reading: &VerdictReading<'_, J, A, T>,
    caller: &Caller,
    repository: &str,
    reference: &str,
    now: OffsetDateTime,
) -> Result<Option<RepositoryVerdict>, ArtefactVerdictsError>
where
    J: ForeseeJudgement,
    A: WaiverAccess,
    T: PromotionTargets,
{
    let Some(pulled) = placements.pulled(caller, repository, reference).await? else {
        return Ok(None);
    };
    let mut answered = None;
    for placement in pulled.judged_in {
        let verdict = verdict_in(reading, caller, placement, &pulled.digest, now).await?;
        if is_refused(&verdict.decision) {
            return Ok(Some(verdict));
        }
        answered.get_or_insert(verdict);
    }
    Ok(answered)
}

fn is_refused(decision: &PullDecision) -> bool {
    !matches!(
        decision,
        PullDecision::Serve | PullDecision::ServeUnevaluated
    )
}
