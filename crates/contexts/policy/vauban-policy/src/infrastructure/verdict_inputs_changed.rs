//! The outbox handler for policy's own `verdict_inputs.changed`, behind re-judging's in-port.

use serde::Deserialize;
use serde_json::Value;
use time::OffsetDateTime;
use vauban_outbox::{Failure, Handler, Handling};
use vauban_policy_contract::VerdictInputsChanged;

use crate::application::port::RejudgeHeld;

pub struct VerdictInputsChangedHandler<R> {
    rejudging: R,
}

impl<R> VerdictInputsChangedHandler<R> {
    pub fn new(rejudging: R) -> Self {
        Self { rejudging }
    }
}

impl<R: RejudgeHeld> Handler for VerdictInputsChangedHandler<R> {
    fn handle<'a>(&'a self, payload: &'a Value) -> Handling<'a> {
        Box::pin(async move {
            let changed = VerdictInputsChanged::deserialize(payload).map_err(|error| {
                Failure::new(format!("not a verdict_inputs.changed event: {error}"))
            })?;
            let rejudged = self
                .rejudging
                .rejudge(&changed, OffsetDateTime::now_utc())
                .await
                .map_err(|failure| Failure::new(failure.to_string()))?;
            tracing::info!(
                input = ?changed.input,
                version = changed.version,
                judged = rejudged.judged,
                unjudged = rejudged.unjudged,
                "held artefacts judged again"
            );
            Ok(())
        })
    }
}
