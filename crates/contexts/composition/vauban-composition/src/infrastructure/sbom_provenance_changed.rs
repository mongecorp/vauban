//! The outbox handler for provenance's `provenance.changed`, for a supplied SBOM signed.

use serde::Deserialize;
use serde_json::Value;
use vauban_outbox::{Failure, Handler, Handling};
use vauban_provenance::contract::ProvenanceChanged;
use vauban_registry::contract::ArtefactHoldings;
use vauban_storage::contract::Digest;

use crate::application::announce_signed_sbom;
use crate::application::port::CompositionRecords;

pub struct SbomProvenanceChangedHandler<H, R> {
    holdings: H,
    records: R,
}

impl<H, R> SbomProvenanceChangedHandler<H, R> {
    pub fn new(holdings: H, records: R) -> Self {
        Self { holdings, records }
    }
}

impl<H: ArtefactHoldings, R: CompositionRecords> Handler for SbomProvenanceChangedHandler<H, R> {
    fn handle<'a>(&'a self, payload: &'a Value) -> Handling<'a> {
        Box::pin(async move {
            let changed = ProvenanceChanged::deserialize(payload).map_err(|error| {
                Failure::new(format!("not a provenance.changed event: {error}"))
            })?;
            let sbom: Digest = changed
                .artefact
                .parse()
                .map_err(|error| Failure::new(format!("not an artefact's digest: {error}")))?;
            announce_signed_sbom(&self.holdings, &self.records, &sbom, changed.revision)
                .await
                .map_err(|failure| Failure::new(failure.to_string()))
        })
    }
}
