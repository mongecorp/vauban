use time::OffsetDateTime;
use vauban_registry::contract::EnforcedHoldings;

use super::port::{JudgeArtefact, JudgeWhereEnforced};
use super::{Rejudged, RejudgingError};

pub struct WhereEnforcedJudging<H, J> {
    pub holdings: H,
    pub judging: J,
}

impl<H: EnforcedHoldings, J: JudgeArtefact> JudgeWhereEnforced for WhereEnforcedJudging<H, J> {
    async fn judge_where_enforced(
        &self,
        artefacts: &[String],
        now: OffsetDateTime,
    ) -> Result<Rejudged, RejudgingError> {
        let mut rejudged = Rejudged {
            judged: 0,
            unjudged: 0,
        };
        for artefact in artefacts {
            let holdings = self
                .holdings
                .enforced_holding(artefact)
                .await
                .map_err(|error| RejudgingError(Box::new(error)))?;
            for holding in &holdings {
                let judged = self
                    .judging
                    .judge(
                        &holding.repository,
                        holding.authority,
                        &holding.digest,
                        holding.pushed_at,
                        now,
                    )
                    .await;
                match judged {
                    Ok(_) => rejudged.judged += 1,
                    Err(_) => rejudged.unjudged += 1,
                }
            }
        }
        Ok(rejudged)
    }
}
