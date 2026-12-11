use time::OffsetDateTime;
use vauban_policy_contract::{EnforcedRepositoryJudging, JudgedUpTo};
use vauban_registry::contract::{EnforcedHoldings, Holding};

use super::held_rejudging::{cursor_at, judge_page};
use super::port::{EnforcedRepositoryPages, JudgeArtefact, JudgeEnforcedRepository};
use super::{HOLDINGS_AT_A_TIME, Rejudged, RejudgingError};

pub struct NewlyEnforcedJudging<H, J, P> {
    pub holdings: H,
    pub judging: J,
    pub pages: P,
}

impl<H: EnforcedHoldings, J: JudgeArtefact, P: EnforcedRepositoryPages> JudgeEnforcedRepository
    for NewlyEnforcedJudging<H, J, P>
{
    async fn judge_enforced(
        &self,
        enforcing: &EnforcedRepositoryJudging,
        now: OffsetDateTime,
    ) -> Result<Rejudged, RejudgingError> {
        let after = enforcing.after.as_ref().map(cursor_at);
        let page = self
            .holdings
            .enforced_in(&enforcing.repository, after.as_ref(), HOLDINGS_AT_A_TIME)
            .await
            .map_err(|error| RejudgingError(Box::new(error)))?;
        let judged = judge_page(&self.judging, &page, now).await;
        if let (HOLDINGS_AT_A_TIME, Some(last)) = (page.len(), page.last()) {
            self.pages
                .continue_after(&next_after(enforcing, last))
                .await?;
        }
        Ok(judged)
    }
}

fn next_after(enforcing: &EnforcedRepositoryJudging, last: &Holding) -> EnforcedRepositoryJudging {
    EnforcedRepositoryJudging {
        after: Some(JudgedUpTo {
            repository: last.repository.clone(),
            digest: last.digest.to_string(),
        }),
        ..enforcing.clone()
    }
}
