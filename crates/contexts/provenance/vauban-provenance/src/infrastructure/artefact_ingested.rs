//! The outbox handler for the registry's `artefact.ingested`, behind provenance's in-port.

use serde::Deserialize;
use serde_json::Value;
use vauban_outbox::{Failure, Handler, Handling};
use vauban_registry::contract::{ArtefactIngested, HeldMediaTypes};

use crate::application::ProvenanceRecording;
use crate::application::port::{Attestations, ProvenanceRecords, RecordProvenance};

pub struct ArtefactIngestedHandler<A, R, H> {
    recording: ProvenanceRecording<A, R, H>,
}

impl<A, R, H> ArtefactIngestedHandler<A, R, H> {
    pub fn new(attestations: A, records: R, held: H) -> Self {
        Self {
            recording: ProvenanceRecording::new(attestations, records, held),
        }
    }
}

impl<A: Attestations, R: ProvenanceRecords, H: HeldMediaTypes> Handler
    for ArtefactIngestedHandler<A, R, H>
{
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
