use time::OffsetDateTime;
use vauban_registry::contract::{ArtefactHoldings, Holding};
use vauban_storage::contract::Digest;

use super::port::{
    BecameNonCompliant, JudgeArtefact, ReevaluateReleased, Reevaluations, ReevaluationsError,
};
use super::{HOLDINGS_AT_A_TIME, Rejudged, RejudgingError};
use crate::domain::{Verdict, VerdictKey};

/// Judges each released holding now, a page at a time, and keeps those that became non-compliant:
/// refused now, where the latest earlier verdict did not refuse it. One whose inputs could not be
/// read is counted as unjudged, and not in the set.
pub async fn reevaluate_released(
    judging: &impl JudgeArtefact,
    reevaluations: &impl Reevaluations,
    released: &[Holding],
    now: OffsetDateTime,
) -> Result<Rejudged, ReevaluationsError> {
    let mut rejudged = Rejudged {
        judged: 0,
        unjudged: 0,
    };
    for page in released.chunks(HOLDINGS_AT_A_TIME) {
        let mut refused = Vec::new();
        for (holding, judged) in page.iter().zip(judging.judge_among(page, now).await) {
            match judged {
                Ok(verdict) => {
                    rejudged.judged += 1;
                    refused.extend(refusal_of(holding, verdict));
                }
                Err(_) => rejudged.unjudged += 1,
            }
        }
        keep_newly_refused(reevaluations, refused).await?;
    }
    Ok(rejudged)
}

/// A verdict's key, and what keeping it as newly non-compliant names.
type Refused = (VerdictKey, BecameNonCompliant);

fn refusal_of(holding: &Holding, verdict: Verdict) -> Option<Refused> {
    let Verdict::NonCompliant { key, denial } = verdict else {
        return None;
    };
    let became = BecameNonCompliant {
        advisory_set: key.advisory_set_version,
        repository: key.repository.clone(),
        artefact_digest: key.artefact_digest.clone(),
        authority: holding.authority,
        denial: denial.reference,
    };
    Some((key, became))
}

async fn keep_newly_refused(
    reevaluations: &impl Reevaluations,
    refused: Vec<Refused>,
) -> Result<(), ReevaluationsError> {
    if refused.is_empty() {
        return Ok(());
    }
    let (keys, refused): (Vec<_>, Vec<_>) = refused.into_iter().unzip();
    let before = reevaluations.were_non_compliant_before(&keys).await?;
    let became: Vec<BecameNonCompliant> = refused
        .into_iter()
        .zip(before)
        .filter(|(_, was_non_compliant)| *was_non_compliant == Some(false))
        .map(|(became, _)| became)
        .collect();
    if became.is_empty() {
        return Ok(());
    }
    reevaluations.became_non_compliant(&became).await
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
        let released: Vec<Holding> = self
            .holdings
            .held(&digests)
            .await
            .map_err(failed)?
            .into_iter()
            .filter(|holding| holding.is_released)
            .collect();
        reevaluate_released(&self.judging, &self.reevaluations, &released, now)
            .await
            .map_err(failed)
    }
}

fn failed(error: impl std::error::Error + Send + Sync + 'static) -> RejudgingError {
    RejudgingError(Box::new(error))
}
