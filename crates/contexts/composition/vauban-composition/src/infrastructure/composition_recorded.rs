//! The outbox handler for composition's own `composition.recorded`, behind its SBOM in-port.

use serde::Deserialize;
use serde_json::Value;
use vauban_outbox::{Failure, Handler, Handling};

use crate::application::port::AttachSbom;
use crate::contract::CompositionRecorded;

pub struct CompositionRecordedHandler<A> {
    sbom: A,
}

impl<A> CompositionRecordedHandler<A> {
    pub fn new(sbom: A) -> Self {
        Self { sbom }
    }
}

impl<A: AttachSbom> Handler for CompositionRecordedHandler<A> {
    fn handle<'a>(&'a self, payload: &'a Value) -> Handling<'a> {
        Box::pin(async move {
            let recorded = CompositionRecorded::deserialize(payload).map_err(|error| {
                Failure::new(format!("not a composition.recorded event: {error}"))
            })?;
            self.sbom
                .attach(&recorded.repository, &recorded.digest)
                .await
                .map_err(|failure| {
                    if failure.is_permanent() {
                        Failure::permanent(failure.to_string())
                    } else {
                        Failure::new(failure.to_string())
                    }
                })
        })
    }
}
