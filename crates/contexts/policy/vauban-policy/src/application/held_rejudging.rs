use time::OffsetDateTime;
use vauban_policy_contract::{JudgedUpTo, VerdictInputsChanged};
use vauban_registry::contract::{EnforcedHoldings, Holding, HoldingCursor};

use super::port::{JudgeArtefact, RejudgeHeld, RejudgingPages};

/// How many holdings one page of a re-judging judges.
pub const HOLDINGS_AT_A_TIME: usize = 500;

/// What one page of a re-judging judged, and could not.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rejudged {
    pub judged: usize,
    pub unjudged: usize,
}

#[derive(Debug, thiserror::Error)]
#[error("the held artefacts could not be judged again: {0}")]
pub struct RejudgingError(#[source] pub Box<dyn std::error::Error + Send + Sync>);

pub struct HeldRejudging<H, J, P> {
    pub holdings: H,
    pub judging: J,
    pub pages: P,
}

impl<H: EnforcedHoldings, J: JudgeArtefact, P: RejudgingPages> RejudgeHeld
    for HeldRejudging<H, J, P>
{
    async fn rejudge(
        &self,
        changed: &VerdictInputsChanged,
        now: OffsetDateTime,
    ) -> Result<Rejudged, RejudgingError> {
        let after = changed.after.as_ref().map(cursor_at);
        let page = self
            .holdings
            .enforced_after(after.as_ref(), HOLDINGS_AT_A_TIME)
            .await
            .map_err(|error| RejudgingError(Box::new(error)))?;
        let rejudged = judge_page(&self.judging, &page, now).await;
        if let (HOLDINGS_AT_A_TIME, Some(last)) = (page.len(), page.last()) {
            self.pages
                .continue_after(&next_after(changed, last))
                .await?;
        }
        Ok(rejudged)
    }
}

/// Judges each holding of `page`, counting those that could not be.
pub(super) async fn judge_page(
    judging: &impl JudgeArtefact,
    page: &[Holding],
    now: OffsetDateTime,
) -> Rejudged {
    let mut rejudged = Rejudged {
        judged: 0,
        unjudged: 0,
    };
    for holding in page {
        let judged = judging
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
    rejudged
}

pub(super) fn cursor_at(judged: &JudgedUpTo) -> HoldingCursor {
    HoldingCursor {
        repository: judged.repository.clone(),
        digest: judged.digest.clone(),
    }
}

fn next_after(changed: &VerdictInputsChanged, last: &Holding) -> VerdictInputsChanged {
    VerdictInputsChanged {
        after: Some(JudgedUpTo {
            repository: last.repository.clone(),
            digest: last.digest.to_string(),
        }),
        ..changed.clone()
    }
}
