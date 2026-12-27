//! An artefact's verdict in each repository the caller may read, as a pull there would meet it.

use time::OffsetDateTime;
use vauban_identity_contract::Caller;
use vauban_intel::contract::{ComparedComponents, Comparison, FindingsUnavailable};
use vauban_policy_contract::{PullDecision, VerdictStatesUnavailable};
use vauban_provenance::contract::SignatureStanding;
use vauban_registry::contract::{ArtefactPlacements, Placement, PlacementsError, PromotionTargets};
use vauban_storage::contract::Digest;

use super::JudgingError;
use super::WaivableFinding;
use super::port::{
    Attachment, Attachments, AttachmentsUnavailable, ForeseeJudgement, Judgement, WaiverAccess,
    WaiverAccessError,
};
use super::pull_enforcement::pull_decision;
use crate::domain::{JudgedFinding, SupplyStanding, UnevaluableReason, Verdict};

#[derive(Debug, thiserror::Error)]
pub enum ArtefactVerdictsError {
    #[error(transparent)]
    Placements(#[from] PlacementsError),
    #[error(transparent)]
    Judging(#[from] JudgingError),
    #[error(transparent)]
    Attachments(#[from] AttachmentsUnavailable),
    #[error(transparent)]
    Comparison(#[from] FindingsUnavailable),
    #[error(transparent)]
    States(#[from] VerdictStatesUnavailable),
}

/// What reading a verdict asks: judging, what is an attachment, who may waive, where the
/// artefact may be promoted, and how many of its components were not compared.
pub struct VerdictReading<'a, J, B, A, T, C> {
    pub judging: &'a J,
    pub attachments: &'a B,
    pub access: &'a A,
    pub targets: &'a T,
    pub compared: &'a C,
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
    /// How many of its components those findings answer for; none where no component is recorded.
    pub comparison: Option<Comparison>,
    /// The signed SBOM standing in for a composition Vauban could not read, where one did.
    pub supplied: Option<SupplyStanding>,
    /// How its signatures stood when judged.
    pub signature: Option<SignatureStanding>,
    /// The index whose signature counted for it, where its own did not.
    pub signed_index: Option<String>,
    /// The index whose provenance it was judged on, where that was not its own.
    pub provenance_index: Option<String>,
    /// Kept, so a refusal's denial resolves at its reference.
    pub is_kept: bool,
    /// The refusal's finding, where the caller may waive it there.
    pub waivable: Option<WaivableFinding>,
    /// The caller may promote it from there into some target, judged there by its own policy.
    pub is_promotable: bool,
    /// An index with no verdict of its own: nothing composes it, and each image it lists is judged
    /// on its own.
    pub is_judged_by_image: bool,
    /// The image it is served beside, not judged: the verdict is not to be read then.
    pub attached_to: Option<Digest>,
}

impl RepositoryVerdict {
    /// The verdict with how much of the artefact it answers for; an attachment is not judged.
    pub(super) fn answering_for(self, comparison: Option<Comparison>) -> Self {
        Self {
            comparison: comparison.filter(|_| self.attached_to.is_none()),
            ..self
        }
    }
}

/// One verdict per repository the caller may read that holds the artefact; none alike when it
/// may read none of them and when none holds it.
pub async fn artefact_verdicts<J, B, A, T, C>(
    placements: &impl ArtefactPlacements,
    reading: &VerdictReading<'_, J, B, A, T, C>,
    caller: &Caller,
    digest: &Digest,
    now: OffsetDateTime,
) -> Result<Option<Vec<RepositoryVerdict>>, ArtefactVerdictsError>
where
    J: ForeseeJudgement,
    B: Attachments,
    A: WaiverAccess,
    T: PromotionTargets,
    C: ComparedComponents,
{
    let readable = placements.readable(caller, digest).await?;
    if readable.is_empty() {
        return Ok(None);
    }
    let mut verdicts = Vec::new();
    for placement in readable {
        verdicts.push(verdict_in(reading, caller, placement, digest, now).await?);
    }
    let comparison = reading.compared.comparison(&digest.to_string()).await?;
    Ok(Some(
        verdicts
            .into_iter()
            .map(|verdict| verdict.answering_for(comparison.clone()))
            .collect(),
    ))
}

/// The verdict a pull of `digest` from where `placement` holds it would meet, before it is told how
/// much of the artefact it answers for.
pub(super) async fn verdict_in<J, B, A, T, C>(
    reading: &VerdictReading<'_, J, B, A, T, C>,
    caller: &Caller,
    placement: Placement,
    digest: &Digest,
    now: OffsetDateTime,
) -> Result<RepositoryVerdict, ArtefactVerdictsError>
where
    J: ForeseeJudgement,
    B: Attachments,
    A: WaiverAccess,
    T: PromotionTargets,
    C: ComparedComponents,
{
    let attachment = reading
        .attachments
        .standing(&placement.repository, digest)
        .await?;
    let Judgement {
        verdict,
        findings,
        is_kept,
        signature,
        signed_index,
        supplied,
        provenance_index,
    } = reading
        .judging
        .foresee_judgement(
            &placement.repository,
            placement.authority,
            digest,
            placement.aged_from,
            now,
        )
        .await?;
    if let Attachment::BesideItsSubject(image) = attachment {
        return Ok(RepositoryVerdict {
            repository: placement.repository,
            verdict,
            decision: PullDecision::Serve,
            findings: Vec::new(),
            comparison: None,
            supplied: None,
            signature: None,
            signed_index: None,
            provenance_index: None,
            is_kept: false,
            waivable: None,
            is_promotable: false,
            is_judged_by_image: false,
            attached_to: Some(image),
        });
    }
    let waivable = waivable(reading.access, caller, &placement, &verdict, digest)
        .await
        .unwrap_or_else(|error| {
            tracing::warn!(%error, "a verdict offers no waiver: who may waive cannot be told");
            None
        });
    let is_promotable = reading
        .targets
        .has_target(caller, digest, &placement.repository)
        .await
        .unwrap_or_else(|error| {
            tracing::warn!(%error, "a verdict offers no promotion: where it may go cannot be told");
            false
        });
    let decision = match pull_decision(verdict.clone().decision()) {
        PullDecision::Refuse(_) if attachment == Attachment::NotReadYet => {
            PullDecision::RefuseUnjudged
        }
        decision => decision,
    };
    let is_judged_by_image = placement.is_index()
        && matches!(
            verdict,
            Verdict::Unevaluable {
                reason: UnevaluableReason::CompositionUnknown,
                ..
            }
        );
    Ok(RepositoryVerdict {
        repository: placement.repository,
        verdict,
        decision,
        findings,
        comparison: None,
        supplied,
        signature,
        signed_index,
        provenance_index,
        is_kept,
        waivable,
        is_promotable,
        is_judged_by_image,
        attached_to: None,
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
