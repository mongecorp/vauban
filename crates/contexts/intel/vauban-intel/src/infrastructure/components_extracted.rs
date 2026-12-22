//! The outbox handler for composition's `components.extracted`, behind matching's in-port.

use serde::Deserialize;
use serde_json::Value;
use vauban_composition::contract::ComponentsExtracted;
use vauban_outbox::{Failure, Handler, Handling};

use crate::application::port::MatchArtefact;

/// The name matching takes its deliveries under.
pub const INTEL: &str = "intel";

pub struct ComponentsExtractedHandler<M> {
    matcher: M,
}

impl<M> ComponentsExtractedHandler<M> {
    pub fn new(matcher: M) -> Self {
        Self { matcher }
    }
}

impl<M: MatchArtefact> Handler for ComponentsExtractedHandler<M> {
    fn handle<'a>(&'a self, payload: &'a Value) -> Handling<'a> {
        Box::pin(async move {
            let extracted = ComponentsExtracted::deserialize(payload).map_err(|error| {
                Failure::new(format!("not a components.extracted event: {error}"))
            })?;
            self.matcher
                .match_artefact(&extracted.digest, extracted.facts_version)
                .await
                .map_err(|failure| Failure::new(failure.to_string()))
        })
    }
}
