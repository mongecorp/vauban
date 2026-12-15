//! The outbox handler for intel's `findings.matched`, behind the in-port that judges where policy
//! is enforced.

use serde::Deserialize;
use serde_json::Value;
use time::OffsetDateTime;
use vauban_intel::contract::FindingsMatched;
use vauban_outbox::{Failure, Handler, Handling};

use crate::application::port::JudgeWhereEnforced;

pub struct FindingsMatchedHandler<J> {
    judging: J,
}

impl<J> FindingsMatchedHandler<J> {
    pub fn new(judging: J) -> Self {
        Self { judging }
    }
}

impl<J: JudgeWhereEnforced> Handler for FindingsMatchedHandler<J> {
    fn handle<'a>(&'a self, payload: &'a Value) -> Handling<'a> {
        Box::pin(async move {
            let matched = FindingsMatched::deserialize(payload)
                .map_err(|error| Failure::new(format!("not a findings.matched event: {error}")))?;
            let judged = self
                .judging
                .judge_where_enforced(&matched.artefacts, OffsetDateTime::now_utc())
                .await
                .map_err(|failure| Failure::new(failure.to_string()))?;
            tracing::info!(
                artefacts = matched.artefacts.len(),
                judged = judged.judged,
                unjudged = judged.unjudged,
                "artefacts matched again judged where policy is enforced"
            );
            Ok(())
        })
    }
}
