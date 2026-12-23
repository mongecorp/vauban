//! The outbox handler for provenance's `provenance.changed`, behind the in-port that judges where policy
//! is enforced.

use serde::Deserialize;
use serde_json::Value;
use time::OffsetDateTime;
use vauban_outbox::{Failure, Handler, Handling};
use vauban_provenance::contract::ProvenanceChanged;
use vauban_registry::contract::ListingIndexes;

use crate::application::port::JudgeWhereEnforced;

/// Judges the artefact again, and the images it lists where it is an index.
pub struct ProvenanceChangedHandler<J, L> {
    judging: J,
    indexes: L,
}

impl<J, L> ProvenanceChangedHandler<J, L> {
    pub fn new(judging: J, indexes: L) -> Self {
        Self { judging, indexes }
    }
}

impl<J: JudgeWhereEnforced, L: ListingIndexes> Handler for ProvenanceChangedHandler<J, L> {
    fn handle<'a>(&'a self, payload: &'a Value) -> Handling<'a> {
        Box::pin(async move {
            let changed = ProvenanceChanged::deserialize(payload).map_err(|error| {
                Failure::new(format!("not a provenance.changed event: {error}"))
            })?;
            let digest = changed
                .artefact
                .parse()
                .map_err(|error| Failure::new(format!("not an artefact's digest: {error}")))?;
            let listed = self
                .indexes
                .listed_by(&digest)
                .await
                .map_err(|failure| Failure::new(failure.to_string()))?;
            let artefacts: Vec<String> = std::iter::once(changed.artefact)
                .chain(listed.iter().map(ToString::to_string))
                .collect();
            let judged = self
                .judging
                .judge_where_enforced(&artefacts, OffsetDateTime::now_utc())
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
