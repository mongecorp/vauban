//! The outbox handler for the registry's `artefact.ingested`, behind provenance's in-port.

use serde::Deserialize;
use serde_json::Value;
use vauban_outbox::{Failure, Handler, Handling};
use vauban_registry::contract::ArtefactIngested;

use crate::application::ProvenanceRecording;
use crate::application::port::{
    Attestations, ProvenanceRecords, RecordProvenance, SignatureChecks, SignatureRecords,
};

pub struct ArtefactIngestedHandler<A, R, S> {
    recording: ProvenanceRecording<A, R, S>,
}

impl<A, R, S> ArtefactIngestedHandler<A, R, S> {
    pub fn new(attestations: A, records: R, signatures: S) -> Self {
        Self {
            recording: ProvenanceRecording::new(attestations, records, signatures),
        }
    }
}

impl<A, R, S> Handler for ArtefactIngestedHandler<A, R, S>
where
    A: Attestations,
    R: ProvenanceRecords + SignatureRecords,
    S: SignatureChecks,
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
