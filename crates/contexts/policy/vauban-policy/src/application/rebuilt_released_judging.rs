use time::OffsetDateTime;
use vauban_policy_contract::{JudgedUpTo, ReleasedJudging};
use vauban_registry::contract::{Holding, ReleasedHoldings};

use super::held_rejudging::cursor_at;
use super::port::{JudgeArtefact, JudgeReleased, Reevaluations, ReleasedJudgingPages};
use super::{HOLDINGS_AT_A_TIME, Rejudged, RejudgingError, ReleasedArtefact, reevaluate_released};

pub struct RebuiltReleasedJudging<H, J, R, P> {
    pub holdings: H,
    pub judging: J,
    pub reevaluations: R,
    pub pages: P,
}

impl<H, J, R, P> JudgeReleased for RebuiltReleasedJudging<H, J, R, P>
where
    H: ReleasedHoldings,
    J: JudgeArtefact,
    R: Reevaluations,
    P: ReleasedJudgingPages,
{
    async fn judge_released(
        &self,
        page: &ReleasedJudging,
        now: OffsetDateTime,
    ) -> Result<Rejudged, RejudgingError> {
        let after = page.after.as_ref().map(cursor_at);
        let held = self
            .holdings
            .released_after(after.as_ref(), HOLDINGS_AT_A_TIME)
            .await
            .map_err(|error| RejudgingError(Box::new(error)))?;
        let released: Vec<ReleasedArtefact> = held.iter().map(released_artefact).collect();
        let reevaluated = reevaluate_released(&self.judging, &self.reevaluations, &released, now)
            .await
            .map_err(|error| RejudgingError(Box::new(error)))?;
        if let (HOLDINGS_AT_A_TIME, Some(last)) = (held.len(), held.last()) {
            self.pages.continue_after(&next_after(last)).await?;
        }
        Ok(Rejudged {
            judged: released.len() - reevaluated.unjudged.len(),
            unjudged: reevaluated.unjudged.len(),
        })
    }
}

fn released_artefact(holding: &Holding) -> ReleasedArtefact {
    ReleasedArtefact {
        repository: holding.repository.clone(),
        authority: holding.authority,
        digest: holding.digest.clone(),
        pushed_at: holding.pushed_at,
    }
}

fn next_after(last: &Holding) -> ReleasedJudging {
    ReleasedJudging {
        after: Some(JudgedUpTo {
            repository: last.repository.clone(),
            digest: last.digest.to_string(),
        }),
    }
}
