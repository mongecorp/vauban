//! An artefact's verdict in each repository the caller may read, as a pull there would meet it.

use time::OffsetDateTime;
use vauban_identity_contract::Caller;
use vauban_policy_contract::PullDecision;
use vauban_registry::contract::{
    ArtefactPlacements, Placement, PlacementsError, PromotionTargets, PromotionTargetsError,
};
use vauban_storage::contract::Digest;

use super::JudgingError;
use super::WaivableFinding;
use super::port::{ForeseeJudgement, Judgement, WaiverAccess, WaiverAccessError};
use super::pull_enforcement::pull_decision;
use crate::domain::{JudgedFinding, Verdict};

#[derive(Debug, thiserror::Error)]
pub enum ArtefactVerdictsError {
    #[error(transparent)]
    Placements(#[from] PlacementsError),
    #[error(transparent)]
    Judging(#[from] JudgingError),
    #[error(transparent)]
    WaiverAccess(#[from] WaiverAccessError),
    #[error(transparent)]
    PromotionTargets(#[from] PromotionTargetsError),
}

/// The verdict a pull from `repository` would meet, and what that pull would decide of it.
#[derive(Debug, Clone, PartialEq)]
pub struct RepositoryVerdict {
    pub repository: String,
    pub verdict: Verdict,
    /// Decided as a pull decides it, so the two never disagree on what fails open.
    pub decision: PullDecision,
    /// The findings it was judged on.
    pub findings: Vec<JudgedFinding>,
    /// Kept, so a refusal's denial resolves at its reference.
    pub is_kept: bool,
    /// The refusal's finding, where the caller may waive it there.
    pub waivable: Option<WaivableFinding>,
    /// The caller may promote it from there into some target, judged there by its own policy.
    pub is_promotable: bool,
}

/// One verdict per repository the caller may read that holds the artefact; none alike when it
/// may read none of them and when none holds it.
pub async fn artefact_verdicts(
    placements: &impl ArtefactPlacements,
    judging: &impl ForeseeJudgement,
    access: &impl WaiverAccess,
    targets: &impl PromotionTargets,
    caller: &Caller,
    digest: &Digest,
    now: OffsetDateTime,
) -> Result<Option<Vec<RepositoryVerdict>>, ArtefactVerdictsError> {
    let readable = placements.readable(caller, digest).await?;
    if readable.is_empty() {
        return Ok(None);
    }
    let mut verdicts = Vec::new();
    for placement in readable {
        verdicts
            .push(verdict_in((judging, access, targets), caller, placement, digest, now).await?);
    }
    Ok(Some(verdicts))
}

/// The verdict a pull of `digest` from where `placement` holds it would meet.
pub(super) async fn verdict_in(
    (judging, access, targets): (
        &impl ForeseeJudgement,
        &impl WaiverAccess,
        &impl PromotionTargets,
    ),
    caller: &Caller,
    placement: Placement,
    digest: &Digest,
    now: OffsetDateTime,
) -> Result<RepositoryVerdict, ArtefactVerdictsError> {
    let Judgement {
        verdict,
        findings,
        is_kept,
    } = judging
        .foresee_judgement(
            &placement.repository,
            placement.authority,
            digest,
            placement.pushed_at,
            now,
        )
        .await?;
    let waivable = waivable(access, caller, &placement, &verdict, digest).await?;
    let is_promotable = targets
        .has_target(caller, digest, &placement.repository)
        .await?;
    let decision = pull_decision(Some(verdict.clone().decision()));
    Ok(RepositoryVerdict {
        repository: placement.repository,
        verdict,
        decision,
        findings,
        is_kept,
        waivable,
        is_promotable,
    })
}

/// The finding a refusal names, where the caller may waive it in the repository judged.
async fn waivable(
    access: &impl WaiverAccess,
    caller: &Caller,
    placement: &Placement,
    verdict: &Verdict,
    digest: &Digest,
) -> Result<Option<WaivableFinding>, WaiverAccessError> {
    let Verdict::NonCompliant { denial, .. } = verdict else {
        return Ok(None);
    };
    let (Some(advisory), Some(component)) = (&denial.advisory, &denial.component) else {
        return Ok(None);
    };
    if !access.may_waive(caller, placement.authority).await? {
        return Ok(None);
    }
    Ok(Some(WaivableFinding {
        advisory: advisory.clone(),
        artefact: digest.to_string(),
        component: component.clone(),
        repository: placement.repository.clone(),
    }))
}
