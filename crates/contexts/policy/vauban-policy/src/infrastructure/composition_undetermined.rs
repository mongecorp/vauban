//! The outbox handler for composition's `composition.undetermined`, behind the in-port that judges
//! where policy is enforced.

use serde::Deserialize;
use serde_json::Value;
use time::OffsetDateTime;
use vauban_composition::contract::{CompositionQuality, CompositionUndetermined};
use vauban_outbox::{Failure, Handler, Handling};

use crate::application::port::JudgeWhereEnforced;

pub struct CompositionUndeterminedHandler<J> {
    judging: J,
}

impl<J> CompositionUndeterminedHandler<J> {
    pub fn new(judging: J) -> Self {
        Self { judging }
    }
}

impl<J: JudgeWhereEnforced> Handler for CompositionUndeterminedHandler<J> {
    fn handle<'a>(&'a self, payload: &'a Value) -> Handling<'a> {
        Box::pin(async move {
            let undetermined = CompositionUndetermined::deserialize(payload).map_err(|error| {
                Failure::new(format!("not a composition.undetermined event: {error}"))
            })?;
            if !matches!(undetermined.quality, CompositionQuality::Unknown { .. }) {
                return Ok(());
            }
            let judged = self
                .judging
                .judge_where_enforced(
                    std::slice::from_ref(&undetermined.digest),
                    OffsetDateTime::now_utc(),
                )
                .await
                .map_err(|failure| Failure::new(failure.to_string()))?;
            tracing::info!(
                artefact = undetermined.digest,
                judged = judged.judged,
                unjudged = judged.unjudged,
                "artefact of unknown composition judged where policy is enforced"
            );
            Ok(())
        })
    }
}
