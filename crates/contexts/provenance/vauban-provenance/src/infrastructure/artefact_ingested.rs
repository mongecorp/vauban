//! The outbox handler for the registry's `artefact.ingested`, behind provenance's in-port.

use serde::Deserialize;
use serde_json::Value;
use vauban_outbox::{Failure, Handler, Handling};
use vauban_registry::contract::ArtefactIngested;
use vauban_registry::contract::HeldMediaTypes;

use crate::application::ProvenanceRecording;
use crate::application::port::{
    Attestations, KeySignatures, ProvenanceRecords, RecordProvenance, SignatureChecks,
    SignatureRecords,
};

/// The subscriber that records what is attached to an ingested artefact.
pub const PROVENANCE: &str = "provenance";

pub struct ArtefactIngestedHandler<A, R, S, H> {
    recording: ProvenanceRecording<A, R, S, H>,
}

impl<A, R, S, H> ArtefactIngestedHandler<A, R, S, H> {
    pub fn new(attestations: A, records: R, signatures: S, held: H) -> Self {
        Self {
            recording: ProvenanceRecording::new(attestations, records, signatures, held),
        }
    }
}

impl<A, R, S, H> Handler for ArtefactIngestedHandler<A, R, S, H>
where
    A: Attestations,
    R: ProvenanceRecords + SignatureRecords + KeySignatures,
    S: SignatureChecks,
    H: HeldMediaTypes,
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
