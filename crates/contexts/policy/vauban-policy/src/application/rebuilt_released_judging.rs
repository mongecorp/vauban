use time::OffsetDateTime;
use vauban_policy_contract::{JudgedUpTo, ReleasedJudging};
use vauban_registry::contract::{Holding, ReleasedHoldings};

use super::held_rejudging::cursor_at;
use super::port::{
    JudgeArtefact, JudgeReleased, Reevaluations, ReleasedJudgingPages, UnjudgedArtefacts,
};
use super::{HOLDINGS_AT_A_TIME, Rejudged, RejudgingError, reevaluate_released};

pub struct RebuiltReleasedJudging<H, J, U, R, P> {
    pub holdings: H,
    pub judging: J,
    pub unjudged: U,
    pub reevaluations: R,
    pub pages: P,
}

impl<H, J, U, R, P> JudgeReleased for RebuiltReleasedJudging<H, J, U, R, P>
where
    H: ReleasedHoldings,
    J: JudgeArtefact,
    U: UnjudgedArtefacts,
    R: Reevaluations,
    P: ReleasedJudgingPages,
{
    async fn start_judging_released(
        &self,
        now: OffsetDateTime,
    ) -> Result<Rejudged, RejudgingError> {
        let first = self.pages.start().await?;
        self.judge_released(&first, now).await
    }

    async fn judge_released(
        &self,
        page: &ReleasedJudging,
        now: OffsetDateTime,
    ) -> Result<Rejudged, RejudgingError> {
        if !self.pages.is_due(page).await? {
            return Ok(Rejudged {
                judged: 0,
                unjudged: 0,
            });
        }
        let after = page.after.as_ref().map(cursor_at);
        let held = self
            .holdings
            .released_after(after.as_ref(), HOLDINGS_AT_A_TIME)
            .await
            .map_err(|error| RejudgingError(Box::new(error)))?;
        let rejudged = reevaluate_released(
            &self.judging,
            &self.reevaluations,
            &self.unjudged,
            &held,
            now,
        )
        .await?;
        if let Some(last) = held.last() {
            let is_last = held.len() < HOLDINGS_AT_A_TIME;
            self.pages
                .judged(page, &next_after(page.walk, last), is_last)
                .await?;
        }
        Ok(rejudged)
    }
}

fn next_after(walk: i64, last: &Holding) -> ReleasedJudging {
    ReleasedJudging {
        walk,
        after: Some(JudgedUpTo {
            repository: last.repository.clone(),
            digest: last.digest.to_string(),
        }),
    }
}
