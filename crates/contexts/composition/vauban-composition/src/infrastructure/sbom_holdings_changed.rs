//! The outbox handler for the registry's `artefact.holdings_changed`, for a supplied SBOM deleted or
//! held again.

use serde::Deserialize;
use serde_json::Value;
use vauban_outbox::{Failure, Handler, Handling};
use vauban_registry::contract::{ArtefactHoldings, HoldingsChanged};
use vauban_storage::contract::Digest;

use crate::application::port::CompositionRecords;
use crate::application::settle_supplied_sbom;

pub struct SbomHoldingsChangedHandler<H, R> {
    holdings: H,
    records: R,
}

impl<H, R> SbomHoldingsChangedHandler<H, R> {
    pub fn new(holdings: H, records: R) -> Self {
        Self { holdings, records }
    }
}

impl<H: ArtefactHoldings, R: CompositionRecords> Handler for SbomHoldingsChangedHandler<H, R> {
    fn handle<'a>(&'a self, payload: &'a Value) -> Handling<'a> {
        Box::pin(async move {
            let changed = HoldingsChanged::deserialize(payload).map_err(|error| {
                Failure::new(format!("not an artefact.holdings_changed event: {error}"))
            })?;
            let digest: Digest = changed
                .digest
                .parse()
                .map_err(|error| Failure::new(format!("not an artefact's digest: {error}")))?;
            settle_supplied_sbom(&self.holdings, &self.records, &digest)
                .await
                .map_err(|failure| Failure::new(failure.to_string()))
        })
    }
}
