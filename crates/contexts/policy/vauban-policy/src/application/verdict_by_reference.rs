//! The verdict a pull of a reference, a tag or a digest, from one repository would meet.

use time::OffsetDateTime;
use vauban_identity_contract::Caller;
use vauban_registry::contract::{
    ArtefactPlacements, ArtefactTags, PlacementsError, PromotionTargets,
};
use vauban_storage::contract::Digest;

use super::artefact_verdicts::verdict_in;
use super::port::{ForeseeJudgement, WaiverAccess};
use super::{ArtefactVerdictsError, RepositoryVerdict};

/// The verdict a pull of `reference` from `repository` would meet; none alike for a reference
/// the repository does not hold and one in a repository the caller may not read.
pub async fn verdict_by_reference(
    placements: &(impl ArtefactPlacements + ArtefactTags),
    (judging, access, targets): (
        &impl ForeseeJudgement,
        &impl WaiverAccess,
        &impl PromotionTargets,
    ),
    caller: &Caller,
    repository: &str,
    reference: &str,
    now: OffsetDateTime,
) -> Result<Option<RepositoryVerdict>, ArtefactVerdictsError> {
    let Some(digest) = digest_of(placements, caller, repository, reference).await? else {
        return Ok(None);
    };
    let held_there = placements
        .readable(caller, &digest)
        .await?
        .into_iter()
        .find(|placement| placement.repository == repository);
    let Some(placement) = held_there else {
        return Ok(None);
    };
    Ok(Some(
        verdict_in((judging, access, targets), caller, placement, &digest, now).await?,
    ))
}

/// The digest `reference` names: itself when it is one, else what the tag points at.
async fn digest_of(
    tags: &impl ArtefactTags,
    caller: &Caller,
    repository: &str,
    reference: &str,
) -> Result<Option<Digest>, PlacementsError> {
    match reference.parse::<Digest>() {
        Ok(digest) => Ok(Some(digest)),
        Err(_) => tags.tagged(caller, repository, reference).await,
    }
}
