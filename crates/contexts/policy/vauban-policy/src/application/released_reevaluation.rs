use time::OffsetDateTime;
use uuid::Uuid;
use vauban_registry::contract::ArtefactHoldings;
use vauban_storage::contract::Digest;

use super::port::{
    BecameNonCompliant, JudgeArtefact, ReevaluateReleased, Reevaluations, ReevaluationsError,
};
use super::{Rejudged, RejudgingError};
use crate::domain::Verdict;

/// A released artefact whose findings a sync changed, as its repository holds it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReleasedArtefact {
    pub repository: String,
    pub authority: Uuid,
    pub digest: Digest,
    pub pushed_at: OffsetDateTime,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reevaluated {
    /// Those whose inputs could not be read: left unjudged, and not in the set.
    pub unjudged: Vec<ReleasedArtefact>,
}

/// Judges each released artefact now, and keeps those that became non-compliant: refused now,
/// where the latest earlier verdict did not refuse it.
pub async fn reevaluate_released(
    judging: &impl JudgeArtefact,
    reevaluations: &impl Reevaluations,
    released: &[ReleasedArtefact],
    now: OffsetDateTime,
) -> Result<Reevaluated, ReevaluationsError> {
    let mut unjudged = Vec::new();
    for artefact in released {
        let judged = judging
            .judge(
                &artefact.repository,
                artefact.authority,
                &artefact.digest,
                artefact.pushed_at,
                now,
            )
            .await;
        let Ok(verdict) = judged else {
            unjudged.push(artefact.clone());
            continue;
        };
        let Verdict::NonCompliant { key, denial } = verdict else {
            continue;
        };
        let was_non_compliant = reevaluations
            .was_non_compliant_before(
                &key.repository,
                &key.artefact_digest,
                key.advisory_set_version,
            )
            .await?;
        if was_non_compliant == Some(false) {
            reevaluations
                .became_non_compliant(&BecameNonCompliant {
                    advisory_set: key.advisory_set_version,
                    repository: key.repository,
                    artefact_digest: key.artefact_digest,
                    authority: artefact.authority,
                    denial: denial.reference,
                })
                .await?;
        }
    }
    Ok(Reevaluated { unjudged })
}

/// [`reevaluate_released`] for the released holdings of the artefacts whose findings changed.
pub struct ReleasedReevaluation<H, J, R> {
    pub holdings: H,
    pub judging: J,
    pub reevaluations: R,
}

impl<H: ArtefactHoldings, J: JudgeArtefact, R: Reevaluations> ReevaluateReleased
    for ReleasedReevaluation<H, J, R>
{
    async fn reevaluate_released_among(
        &self,
        artefacts: &[String],
        now: OffsetDateTime,
    ) -> Result<Rejudged, RejudgingError> {
        let digests = artefacts
            .iter()
            .map(|artefact| artefact.parse())
            .collect::<Result<Vec<Digest>, _>>()
            .map_err(failed)?;
        let released: Vec<ReleasedArtefact> = self
            .holdings
            .held(&digests)
            .await
            .map_err(failed)?
            .into_iter()
            .filter(|holding| holding.is_released)
            .map(|holding| ReleasedArtefact {
                repository: holding.repository,
                authority: holding.authority,
                digest: holding.digest,
                pushed_at: holding.pushed_at,
            })
            .collect();
        let reevaluated = reevaluate_released(&self.judging, &self.reevaluations, &released, now)
            .await
            .map_err(failed)?;
        Ok(Rejudged {
            judged: released.len() - reevaluated.unjudged.len(),
            unjudged: reevaluated.unjudged.len(),
        })
    }
}

fn failed(error: impl std::error::Error + Send + Sync + 'static) -> RejudgingError {
    RejudgingError(Box::new(error))
}
