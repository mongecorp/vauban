//! The outbox handler for intel's `findings.rebuilt`, behind re-judging's in-port.

use serde::Deserialize;
use serde_json::Value;
use time::OffsetDateTime;
use vauban_intel::contract::FindingsRebuilt;
use vauban_outbox::{Failure, Handler, Handling};
use vauban_policy_contract::{ChangedInput, VerdictInputsChanged};

use crate::application::port::{Policies, RejudgeHeld};

pub struct FindingsRebuiltHandler<R, P> {
    rejudging: R,
    policies: P,
}

impl<R, P> FindingsRebuiltHandler<R, P> {
    pub fn new(rejudging: R, policies: P) -> Self {
        Self {
            rejudging,
            policies,
        }
    }
}

impl<R: RejudgeHeld, P: Policies> Handler for FindingsRebuiltHandler<R, P> {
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
            Ok(())
        })
    }
}
