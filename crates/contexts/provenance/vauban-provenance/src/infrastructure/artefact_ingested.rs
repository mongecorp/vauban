//! The outbox handler for the registry's `artefact.ingested`, behind provenance's in-port.

use serde::Deserialize;
use serde_json::Value;
use vauban_outbox::{Failure, Handler, Handling};
use vauban_registry::contract::ArtefactIngested;

use crate::application::ProvenanceRecording;
use crate::application::port::{Attestations, ProvenanceRecords, RecordProvenance};

pub struct ArtefactIngestedHandler<A, R> {
    recording: ProvenanceRecording<A, R>,
}

impl<A, R> ArtefactIngestedHandler<A, R> {
    pub fn new(attestations: A, records: R) -> Self {
        Self {
            recording: ProvenanceRecording::new(attestations, records),
        }
    }
}

impl<A: Attestations, R: ProvenanceRecords> Handler for ArtefactIngestedHandler<A, R> {
    fn handle<'a>(&'a self, payload: &'a Value) -> Handling<'a> {
        Box::pin(async move {
            let ingested = ArtefactIngested::deserialize(payload).map_err(|error| {
                Failure::new(format!("not an artefact.ingested event: {error}"))
            })?;
            self.recording.record(&ingested).await.map_err(|failure| {
                if failure.is_permanent() {
                    Failure::permanent(failure.to_string())
                } else {
                    Failure::new(failure.to_string())
                }
            })
        })
    }
}
