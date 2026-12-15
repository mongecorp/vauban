//! The outbox handler for intel's `findings.changed`, behind the in-port that judges again.

use serde::Deserialize;
use serde_json::Value;
use time::OffsetDateTime;
use vauban_intel::contract::FindingsChanged;
use vauban_outbox::{Failure, Handler, Handling};

use crate::application::port::JudgeChangedFindings;

pub struct FindingsChangedHandler<J> {
    judging: J,
}

impl<J> FindingsChangedHandler<J> {
    pub fn new(judging: J) -> Self {
        Self { judging }
    }
}

impl<J: JudgeChangedFindings> Handler for FindingsChangedHandler<J> {
    fn handle<'a>(&'a self, payload: &'a Value) -> Handling<'a> {
        Box::pin(async move {
            let changed = FindingsChanged::deserialize(payload)
                .map_err(|error| Failure::new(format!("not a findings.changed event: {error}")))?;
            let judged = self
                .judging
                .judge_changed(&changed, OffsetDateTime::now_utc())
                .await
                .map_err(|failure| Failure::new(failure.to_string()))?;
            tracing::info!(
                artefacts = changed.artefacts.len(),
                judged = judged.judged,
                unjudged = judged.unjudged,
                "artefacts whose findings changed judged again"
            );
            Ok(())
        })
    }
}
