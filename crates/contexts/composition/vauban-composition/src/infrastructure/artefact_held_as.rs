//! The outbox handler for the registry's `artefact.held_as`, behind composition's in-port.

use serde::Deserialize;
use serde_json::Value;
use vauban_outbox::{Failure, Handler, Handling};
use vauban_registry::contract::ArtefactHeldAs;

use crate::application::port::ComposeArtefact;

pub struct ArtefactHeldAsHandler<C> {
    composer: C,
}

impl<C> ArtefactHeldAsHandler<C> {
    pub fn new(composer: C) -> Self {
        Self { composer }
    }
}

impl<C: ComposeArtefact> Handler for ArtefactHeldAsHandler<C> {
    fn handle<'a>(&'a self, payload: &'a Value) -> Handling<'a> {
        Box::pin(async move {
            let held = ArtefactHeldAs::deserialize(payload)
                .map_err(|error| Failure::new(format!("not an artefact.held_as event: {error}")))?;
            self.composer
                .hold_as(&held)
                .await
                .map_err(|failure| Failure::new(failure.to_string()))
        })
    }
}
