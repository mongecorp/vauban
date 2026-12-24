//! The verdict a pull of a reference, a tag or a digest, from one repository would meet.

use time::OffsetDateTime;
use vauban_identity_contract::Caller;
use vauban_intel::contract::ComparedComponents;
use vauban_policy_contract::{HeldArtefact, PullDecision, VerdictState, VerdictStates};
use vauban_registry::contract::{
    ImagesOfIndexes, ListedImage, PromotionTargets, Pulled, PulledPlacements,
};

use super::artefact_verdicts::{VerdictReading, verdict_in};
use super::port::{Attachments, ForeseeJudgement, WaiverAccess};
use super::{ArtefactVerdictsError, RepositoryVerdict};
use crate::domain::{UnevaluableReason, Verdict};

/// The verdict a pull of a reference would meet, and for an index, the verdict a pull of each image
/// it lists would meet.
#[derive(Debug, Clone, PartialEq)]
pub struct ReferenceVerdict {
    pub verdict: RepositoryVerdict,
    pub images: Option<Vec<ImageVerdict>>,
}

impl ReferenceVerdict {
    /// An index with no verdict of its own: nothing composes it, and each image it lists is judged
    /// on its own.
    pub fn is_judged_by_image(&self) -> bool {
        self.images.is_some()
            && matches!(
                self.verdict.verdict,
                Verdict::Unevaluable {
                    reason: UnevaluableReason::CompositionUnknown,
                    ..
                }
            )
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct ImageVerdict {
    pub image: ListedImage,
    pub state: VerdictState,
}

/// Where the images an index lists are read, and their verdicts.
pub struct ListedReading<'a, L, V> {
    pub images: &'a L,
    pub states: &'a V,
}

/// The verdict a pull of `reference` from `repository` would meet: the first refusal where policy
/// is enforced on it, else the repository's own verdict; none alike for a reference the
/// repository does not hold and one in a repository the caller may not read.
pub async fn verdict_by_reference<J, B, A, T, C, L, V>(
    placements: &impl PulledPlacements,
    reading: &VerdictReading<'_, J, B, A, T, C>,
    listed: &ListedReading<'_, L, V>,
    caller: &Caller,
    repository: &str,
    reference: &str,
    now: OffsetDateTime,
) -> Result<Option<ReferenceVerdict>, ArtefactVerdictsError>
where
    J: ForeseeJudgement,
    B: Attachments,
    A: WaiverAccess,
    T: PromotionTargets,
    C: ComparedComponents,
    L: ImagesOfIndexes,
    V: VerdictStates,
{
    let Some(pulled) = placements.pulled(caller, repository, reference).await? else {
        return Ok(None);
    };
    let verdict = decisive_verdict(reading, caller, pulled.clone(), now).await?;
    let comparison = reading
        .compared
        .comparison(&pulled.digest.to_string())
        .await?;
    let images = if pulled.named.is_index() {
        image_verdicts(listed, caller, &pulled).await?
    } else {
        None
    };
    Ok(Some(ReferenceVerdict {
        verdict: verdict.answering_for(comparison),
        images,
    }))
}

/// The verdict a pull of each image the index pulled lists would meet, all read at once.
async fn image_verdicts<L: ImagesOfIndexes, V: VerdictStates>(
    listed: &ListedReading<'_, L, V>,
    caller: &Caller,
    pulled: &Pulled,
) -> Result<Option<Vec<ImageVerdict>>, ArtefactVerdictsError> {
    let Some(images) = listed.images.images_of(caller, &pulled.digest).await? else {
        return Ok(None);
    };
    let judged_in: Vec<_> = pulled.enforced_in.iter().chain([&pulled.named]).collect();
    let held: Vec<HeldArtefact> = images
        .iter()
        .flat_map(|image| {
            judged_in.iter().map(|placement| HeldArtefact {
                repository: placement.repository.clone(),
                authority: placement.authority,
                digest: image.digest.to_string(),
            })
        })
        .collect();
    let states = listed.states.of(&held).await?;
    let verdicts = images
        .into_iter()
        .zip(states.chunks(judged_in.len()))
        .map(|(image, states)| ImageVerdict {
            image,
            state: decisive_state(states),
        })
        .collect();
    Ok(Some(verdicts))
}

/// As [`decisive_verdict`] decides: the first refusal where policy is enforced, else the state
/// where the image is read, last.
fn decisive_state(states: &[VerdictState]) -> VerdictState {
    let (named, enforced) = states
        .split_last()
        .expect("each image is read where the index is named");
    enforced
        .iter()
        .copied()
        .find(|state| matches!(state, VerdictState::NonCompliant | VerdictState::Pending))
        .unwrap_or(*named)
}

/// The verdict that decides the pull: the first refusal among those enforced on it, else that of
/// where it reads the artefact.
async fn decisive_verdict<J, B, A, T, C>(
    reading: &VerdictReading<'_, J, B, A, T, C>,
    caller: &Caller,
    pulled: Pulled,
    now: OffsetDateTime,
) -> Result<RepositoryVerdict, ArtefactVerdictsError>
where
    J: ForeseeJudgement,
    B: Attachments,
    A: WaiverAccess,
    T: PromotionTargets,
    C: ComparedComponents,
{
    let mut named = None;
    for placement in pulled.enforced_in {
        let is_named = placement.repository == pulled.named.repository;
        let verdict = verdict_in(reading, caller, placement, &pulled.digest, now).await?;
        if is_refused(&verdict.decision) {
            return Ok(verdict);
        }
        if is_named {
            named = Some(verdict);
        }
    }
    match named {
        Some(verdict) => Ok(verdict),
        None => verdict_in(reading, caller, pulled.named, &pulled.digest, now).await,
    }
}

fn is_refused(decision: &PullDecision) -> bool {
    !matches!(
        decision,
        PullDecision::Serve | PullDecision::ServeUnevaluated
    )
}
