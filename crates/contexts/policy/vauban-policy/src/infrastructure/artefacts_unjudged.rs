use serde::Deserialize;
use serde_json::Value;
use time::OffsetDateTime;
use vauban_outbox::{Failure, Handler, Handling};
use vauban_policy_contract::ArtefactsUnjudged;

use crate::application::RejudgingError;
use crate::application::port::{JudgeWhereEnforced, ReevaluateReleased, UnjudgedArtefacts};

/// Judges what a re-judging could not, failing until every artefact is judged: the outbox tries
/// again, then parks the delivery for an operator.
pub struct ArtefactsUnjudgedHandler<J, R> {
    judging: J,
    released: R,
}

impl<J, R> ArtefactsUnjudgedHandler<J, R> {
    pub fn new(judging: J, released: R) -> Self {
        Self { judging, released }
    }
}

impl<J: JudgeWhereEnforced, R: ReevaluateReleased> Handler for ArtefactsUnjudgedHandler<J, R> {
    fn handle<'a>(&'a self, payload: &'a Value) -> Handling<'a> {
        Box::pin(async move {
            let ArtefactsUnjudged { artefacts } =
                ArtefactsUnjudged::deserialize(payload).map_err(|error| {
                    Failure::new(format!("not an artefacts.unjudged event: {error}"))
                })?;
            let now = OffsetDateTime::now_utc();
            let failure = |failure: RejudgingError| Failure::new(failure.to_string());
            let judged = self.judging.judge_where_enforced(&artefacts, now);
            let judged = judged.await.map_err(failure)?;
            let released = self.released.reevaluate_released_among(&artefacts, now);
            let released = released.await.map_err(failure)?;
            let unjudged = judged.unjudged + released.unjudged;
            if unjudged > 0 {
                return Err(Failure::new(format!(
                    "held artefacts that still cannot be judged: {unjudged}"
                )));
            }
            tracing::info!(
                artefacts = artefacts.len(),
                "artefacts a re-judging could not judge judged"
            );
            Ok(())
        })
    }
}

/// Leaves the artefacts to the delivery that asked for them, which is tried again.
pub struct LeftToTheDelivery;

impl UnjudgedArtefacts for LeftToTheDelivery {
    async fn judge_later(&self, _: &[String]) -> Result<(), RejudgingError> {
        Ok(())
    }
}
