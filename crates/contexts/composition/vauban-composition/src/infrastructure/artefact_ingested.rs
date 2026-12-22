//! The outbox handler for the registry's `artefact.ingested`, behind composition's in-port.

use serde::Deserialize;
use serde_json::Value;
use vauban_outbox::{Failure, Handler, Handling};
use vauban_registry::contract::ArtefactIngested;

use crate::application::port::ComposeArtefact;

/// The name composition takes its deliveries under.
pub const COMPOSITION: &str = "composition";

pub struct ArtefactIngestedHandler<C> {
    composer: C,
}

impl<C> ArtefactIngestedHandler<C> {
    pub fn new(composer: C) -> Self {
        Self { composer }
    }
}

impl<C: ComposeArtefact> Handler for ArtefactIngestedHandler<C> {
    fn handle<'a>(&'a self, payload: &'a Value) -> Handling<'a> {
        Box::pin(async move {
            let ingested = ArtefactIngested::deserialize(payload).map_err(|error| {
                Failure::new(format!("not an artefact.ingested event: {error}"))
            })?;
            self.composer.compose(&ingested).await.map_err(|failure| {
                if failure.is_permanent() {
                    Failure::permanent(failure.to_string())
                } else {
                    Failure::new(failure.to_string())
                }
            })
        })
    }
}
