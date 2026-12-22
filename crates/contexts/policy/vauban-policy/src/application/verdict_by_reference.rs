//! The verdict a pull of a reference, a tag or a digest, from one repository would meet.

use time::OffsetDateTime;
use vauban_identity_contract::Caller;
use vauban_registry::contract::{PromotionTargets, PulledPlacements};

use super::artefact_verdicts::{VerdictReading, verdict_in};
use super::port::{ForeseeJudgement, WaiverAccess};
use super::{ArtefactVerdictsError, RepositoryVerdict};

/// The verdict a pull of `reference` from `repository` would meet; none alike for a reference
/// the repository does not hold and one in a repository the caller may not read.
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
    let Some((digest, placement)) = placements.pulled(caller, repository, reference).await? else {
        return Ok(None);
    };
    Ok(Some(
        verdict_in(reading, caller, placement, &digest, now).await?,
    ))
}
