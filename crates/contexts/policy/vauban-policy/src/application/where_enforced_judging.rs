use time::OffsetDateTime;
use vauban_registry::contract::EnforcedHoldings;

use super::held_rejudging::judge_page;
use super::port::{JudgeArtefact, JudgeWhereEnforced, UnjudgedArtefacts};
use super::{HOLDINGS_AT_A_TIME, Rejudged, RejudgingError};

pub struct WhereEnforcedJudging<H, J, U> {
    pub holdings: H,
    pub judging: J,
    pub unjudged: U,
}

impl<H: EnforcedHoldings, J: JudgeArtefact, U: UnjudgedArtefacts> JudgeWhereEnforced
    for WhereEnforcedJudging<H, J, U>
{
    async fn judge_where_enforced(
        &self,
        artefacts: &[String],
        now: OffsetDateTime,
    ) -> Result<Rejudged, RejudgingError> {
        let mut holdings = Vec::new();
        for artefact in artefacts {
            let holding = self.holdings.enforced_holding(artefact).await;
            holdings.extend(holding.map_err(|error| RejudgingError(Box::new(error)))?);
        }
        let mut rejudged = Rejudged {
            judged: 0,
            unjudged: 0,
        };
        for page in holdings.chunks(HOLDINGS_AT_A_TIME) {
            let judged = judge_page(&self.judging, &self.unjudged, page, now).await?;
            rejudged.judged += judged.judged;
            rejudged.unjudged += judged.unjudged;
        }
        Ok(rejudged)
    }
}
