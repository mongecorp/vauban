//! The outbox handler for the registry's `maven.sbom_supplied`, behind composition's in-port.

use serde::Deserialize;
use serde_json::Value;
use vauban_outbox::{Failure, Handler, Handling};
use vauban_registry::contract::MavenSbomSupplied;

use crate::application::port::ComposeArtefact;

pub struct MavenSbomSuppliedHandler<C> {
    composer: C,
}

impl<C> MavenSbomSuppliedHandler<C> {
    pub fn new(composer: C) -> Self {
        Self { composer }
    }
}

impl<C: ComposeArtefact> Handler for MavenSbomSuppliedHandler<C> {
    fn handle<'a>(&'a self, payload: &'a Value) -> Handling<'a> {
        Box::pin(async move {
            let supplied = MavenSbomSupplied::deserialize(payload).map_err(|error| {
                Failure::new(format!("not a maven.sbom_supplied event: {error}"))
            })?;
            self.composer
                .supply(&supplied)
                .await
                .map_err(|failure| Failure::new(failure.to_string()))
        })
    }
}
