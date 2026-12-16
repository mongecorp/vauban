//! The outbox handler for policy's own `released.judging`, behind the in-port that judges a page
//! of the released artefacts.

use serde::Deserialize;
use serde_json::Value;
use time::OffsetDateTime;
use vauban_outbox::{Failure, Handler, Handling};
use vauban_policy_contract::ReleasedJudging;

use crate::application::port::JudgeReleased;

pub struct ReleasedJudgingHandler<J> {
    judging: J,
}

impl<J> ReleasedJudgingHandler<J> {
    pub fn new(judging: J) -> Self {
        Self { judging }
    }
}

impl<J: JudgeReleased> Handler for ReleasedJudgingHandler<J> {
    fn handle<'a>(&'a self, payload: &'a Value) -> Handling<'a> {
        Box::pin(async move {
            let page = ReleasedJudging::deserialize(payload)
                .map_err(|error| Failure::new(format!("not a released.judging event: {error}")))?;
            judge_released_page(&self.judging, &page).await
        })
    }
}

/// Judges one page of the released artefacts, and says so.
pub(super) async fn judge_released_page(
    judging: &impl JudgeReleased,
    page: &ReleasedJudging,
) -> Result<(), Failure> {
    let judged = judging
        .judge_released(page, OffsetDateTime::now_utc())
        .await
        .map_err(|failure| Failure::new(failure.to_string()))?;
    tracing::info!(
        judged = judged.judged,
        unjudged = judged.unjudged,
        "released artefacts judged again after the findings were rebuilt"
    );
    Ok(())
}
