//! The verdict a pull of a reference, a tag or a digest, from one repository would meet.

use time::OffsetDateTime;
use vauban_identity_contract::Caller;
use vauban_intel::contract::ComparedComponents;
use vauban_policy_contract::PullDecision;
use vauban_registry::contract::{PromotionTargets, PulledPlacements};

use super::artefact_verdicts::{VerdictReading, verdict_in};
use super::port::{Attachments, ForeseeJudgement, WaiverAccess};
use super::{ArtefactVerdictsError, RepositoryVerdict};

/// The verdict a pull of `reference` from `repository` would meet: the first refusal where policy
/// is enforced on it, else the repository's own verdict; none alike for a reference the
/// repository does not hold and one in a repository the caller may not read.
pub async fn verdict_by_reference<J, B, A, T, C>(
    placements: &impl PulledPlacements,
    reading: &VerdictReading<'_, J, B, A, T, C>,
    caller: &Caller,
    repository: &str,
    reference: &str,
    now: OffsetDateTime,
) -> Result<Option<RepositoryVerdict>, ArtefactVerdictsError>
where
    J: ForeseeJudgement,
    B: Attachments,
    A: WaiverAccess,
    T: PromotionTargets,
    C: ComparedComponents,
{
    let Some(pulled) = placements.pulled(caller, repository, reference).await? else {
        return Ok(None);
    };
    let comparison = reading
        .compared
        .comparison(&pulled.digest.to_string())
        .await?;
    let mut named = None;
    for placement in pulled.enforced_in {
        let is_named = placement.repository == pulled.named.repository;
        let verdict = verdict_in(reading, caller, placement, &pulled.digest, now).await?;
        if is_refused(&verdict.decision) {
            return Ok(Some(verdict.answering_for(comparison)));
        }
        if is_named {
            named = Some(verdict);
        }
    }
    let verdict = match named {
        Some(verdict) => verdict,
        None => verdict_in(reading, caller, pulled.named, &pulled.digest, now).await?,
    };
    Ok(Some(verdict.answering_for(comparison)))
}

fn is_refused(decision: &PullDecision) -> bool {
    !matches!(
        decision,
        PullDecision::Serve | PullDecision::ServeUnevaluated
    )
}
