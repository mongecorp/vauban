use std::collections::BTreeSet;

use time::OffsetDateTime;
use vauban_policy_contract::{JudgedUpTo, VerdictInputsChanged};
use vauban_registry::contract::{EnforcedHoldings, Holding, HoldingCursor};

use super::JudgingError;
use super::port::{JudgeArtefact, RejudgeHeld, RejudgingPages, UnjudgedArtefacts};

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

pub struct HeldRejudging<H, J, U, P> {
    pub holdings: H,
    pub judging: J,
    pub unjudged: U,
    pub pages: P,
}

impl<H, J, U, P> RejudgeHeld for HeldRejudging<H, J, U, P>
where
    H: EnforcedHoldings,
    J: JudgeArtefact,
    U: UnjudgedArtefacts,
    P: RejudgingPages,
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
        let rejudged = judge_page(&self.judging, &self.unjudged, &page, now).await?;
        if let (HOLDINGS_AT_A_TIME, Some(last)) = (page.len(), page.last()) {
            self.pages
                .continue_after(&next_after(changed, last))
                .await?;
        }
        Ok(rejudged)
    }
}

/// Judges each holding of `page`, leaving to `unjudged` those that could not be.
pub(super) async fn judge_page(
    judging: &impl JudgeArtefact,
    unjudged: &impl UnjudgedArtefacts,
    page: &[Holding],
    now: OffsetDateTime,
) -> Result<Rejudged, RejudgingError> {
    let judged = judging.judge_among(page, now).await;
    let failed: Vec<Failed> = page
        .iter()
        .zip(judged)
        .filter_map(|(holding, judged)| Some((holding, judged.err()?)))
        .collect();
    leave_for_later(unjudged, &failed).await?;
    Ok(Rejudged {
        judged: page.len() - failed.len(),
        unjudged: failed.len(),
    })
}

/// A holding that could not be judged, and why.
pub(super) type Failed<'a> = (&'a Holding, JudgingError);

/// Leaves each artefact of `failed` to be judged later, once, and says why the first was not.
pub(super) async fn leave_for_later(
    unjudged: &impl UnjudgedArtefacts,
    failed: &[Failed<'_>],
) -> Result<(), RejudgingError> {
    let Some((first, error)) = failed.first() else {
        return Ok(());
    };
    tracing::warn!(
        artefact = %first.digest,
        repository = first.repository,
        unjudged = failed.len(),
        %error,
        "held artefacts could not be judged"
    );
    let artefacts: BTreeSet<String> = failed
        .iter()
        .map(|(holding, _)| holding.digest.to_string())
        .collect();
    let artefacts: Vec<String> = artefacts.into_iter().collect();
    unjudged.judge_later(&artefacts).await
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
