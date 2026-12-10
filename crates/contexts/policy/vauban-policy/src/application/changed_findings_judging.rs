use time::OffsetDateTime;
use vauban_intel::contract::FindingsChanged;
use vauban_registry::contract::EnforcedHoldings;

use super::port::{JudgeArtefact, JudgeChangedFindings};
use super::{Rejudged, RejudgingError};

pub struct ChangedFindingsJudging<H, J> {
    pub holdings: H,
    pub judging: J,
}

impl<H: EnforcedHoldings, J: JudgeArtefact> JudgeChangedFindings for ChangedFindingsJudging<H, J> {
    async fn judge_changed(
        &self,
        changed: &FindingsChanged,
        now: OffsetDateTime,
    ) -> Result<Rejudged, RejudgingError> {
        let mut rejudged = Rejudged {
            judged: 0,
            unjudged: 0,
        };
        for artefact in &changed.artefacts {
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
