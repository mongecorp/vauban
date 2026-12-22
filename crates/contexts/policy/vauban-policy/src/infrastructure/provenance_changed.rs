//! The outbox handler for provenance's `provenance.changed`, behind the in-port that judges where policy
//! is enforced.

use serde::Deserialize;
use serde_json::Value;
use time::OffsetDateTime;
use vauban_outbox::{Failure, Handler, Handling};
use vauban_provenance::contract::ProvenanceChanged;

use crate::application::port::JudgeWhereEnforced;

pub struct ProvenanceChangedHandler<J> {
    judging: J,
}

impl<J> ProvenanceChangedHandler<J> {
    pub fn new(judging: J) -> Self {
        Self { judging }
    }
}

impl<J: JudgeWhereEnforced> Handler for ProvenanceChangedHandler<J> {
    fn handle<'a>(&'a self, payload: &'a Value) -> Handling<'a> {
        Box::pin(async move {
            let changed = ProvenanceChanged::deserialize(payload).map_err(|error| {
                Failure::new(format!("not a provenance.changed event: {error}"))
            })?;
            let judged = self
                .judging
                .judge_where_enforced(&[changed.artefact], OffsetDateTime::now_utc())
                .await
                .map_err(|failure| Failure::new(failure.to_string()))?;
            tracing::info!(
                judged = judged.judged,
                unjudged = judged.unjudged,
                "artefact whose provenance changed judged where policy is enforced"
            );
            Ok(())
        })
    }
}
