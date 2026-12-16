//! The outbox handler for intel's `findings.rebuilt`, behind the in-ports that judge again what
//! repositories enforcing policy hold and what is released.

use serde::Deserialize;
use serde_json::Value;
use time::OffsetDateTime;
use vauban_intel::contract::FindingsRebuilt;
use vauban_outbox::{Failure, Handler, Handling};
use vauban_policy_contract::{ChangedInput, VerdictInputsChanged};

use crate::application::port::{JudgeReleased, Policies, RejudgeHeld};

pub struct FindingsRebuiltHandler<R, P, L> {
    rejudging: R,
    policies: P,
    released: L,
}

impl<R, P, L> FindingsRebuiltHandler<R, P, L> {
    pub fn new(rejudging: R, policies: P, released: L) -> Self {
        Self {
            rejudging,
            policies,
            released,
        }
    }
}

impl<R: RejudgeHeld, P: Policies, L: JudgeReleased> Handler for FindingsRebuiltHandler<R, P, L> {
    fn handle<'a>(&'a self, payload: &'a Value) -> Handling<'a> {
        Box::pin(async move {
            FindingsRebuilt::deserialize(payload)
                .map_err(|error| Failure::new(format!("not a findings.rebuilt event: {error}")))?;
            let version = self
                .policies
                .current_version()
                .await
                .map_err(|failure| Failure::new(failure.to_string()))?;
            let first_page = VerdictInputsChanged {
                input: ChangedInput::Policy,
                version,
                after: None,
            };
            let rejudged = self
                .rejudging
                .rejudge(&first_page, OffsetDateTime::now_utc())
                .await
                .map_err(|failure| Failure::new(failure.to_string()))?;
            tracing::info!(
                judged = rejudged.judged,
                unjudged = rejudged.unjudged,
                "held artefacts judged again after the findings were rebuilt"
            );
            let judged = self
                .released
                .start_judging_released(OffsetDateTime::now_utc())
                .await
                .map_err(|failure| Failure::new(failure.to_string()))?;
            tracing::info!(
                judged = judged.judged,
                unjudged = judged.unjudged,
                "released artefacts judged again after the findings were rebuilt"
            );
            Ok(())
        })
    }
}
