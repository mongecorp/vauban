//! The outbox handler for intel's `findings.changed`, behind the in-ports that judge again where
//! policy is enforced and where the artefact is released.

use serde::Deserialize;
use serde_json::Value;
use time::OffsetDateTime;
use vauban_intel::contract::FindingsChanged;
use vauban_outbox::{Failure, Handler, Handling};

use crate::application::port::{JudgeWhereEnforced, ReevaluateReleased};

pub struct FindingsChangedHandler<J, R> {
    judging: J,
    released: R,
}

impl<J, R> FindingsChangedHandler<J, R> {
    pub fn new(judging: J, released: R) -> Self {
        Self { judging, released }
    }
}

impl<J: JudgeWhereEnforced, R: ReevaluateReleased> Handler for FindingsChangedHandler<J, R> {
    fn handle<'a>(&'a self, payload: &'a Value) -> Handling<'a> {
        Box::pin(async move {
            let changed = FindingsChanged::deserialize(payload)
                .map_err(|error| Failure::new(format!("not a findings.changed event: {error}")))?;
            let now = OffsetDateTime::now_utc();
            let judged = self
                .judging
                .judge_where_enforced(&changed.artefacts, now)
                .await
                .map_err(|failure| Failure::new(failure.to_string()))?;
            let released = self
                .released
                .reevaluate_released_among(&changed.artefacts, now)
                .await
                .map_err(|failure| Failure::new(failure.to_string()))?;
            tracing::info!(
                artefacts = changed.artefacts.len(),
                judged = judged.judged,
                unjudged = judged.unjudged,
                released_judged = released.judged,
                released_unjudged = released.unjudged,
                "artefacts whose findings changed judged again"
            );
            Ok(())
        })
    }
}
