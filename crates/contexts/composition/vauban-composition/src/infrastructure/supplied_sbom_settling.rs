//! Settles, once an artefact is composed, whether the SBOM it may be is still supplied.

use serde::Deserialize;
use serde_json::Value;
use vauban_outbox::{Failure, Handler, Handling};
use vauban_registry::contract::{ArtefactHoldings, ArtefactIngested};
use vauban_storage::contract::Digest;

use crate::application::port::CompositionRecords;
use crate::application::settle_supplied_sbom;

/// `artefact.ingested` handled by `inner`, then the SBOM it may be settled from what is held.
pub struct SuppliedSbomSettling<I, H, R> {
    inner: I,
    holdings: H,
    records: R,
}

impl<I, H, R> SuppliedSbomSettling<I, H, R> {
    pub fn new(inner: I, holdings: H, records: R) -> Self {
        Self {
            inner,
            holdings,
            records,
        }
    }
}

impl<I: Handler, H: ArtefactHoldings, R: CompositionRecords> Handler
    for SuppliedSbomSettling<I, H, R>
{
    fn handle<'a>(&'a self, payload: &'a Value) -> Handling<'a> {
        Box::pin(async move {
            self.inner.handle(payload).await?;
            let ingested = ArtefactIngested::deserialize(payload).map_err(|error| {
                Failure::new(format!("not an artefact.ingested event: {error}"))
            })?;
            let digest: Digest = ingested
                .digest
                .parse()
                .map_err(|error| Failure::new(format!("not an artefact's digest: {error}")))?;
            settle_supplied_sbom(&self.holdings, &self.records, &digest)
                .await
                .map_err(|failure| Failure::new(failure.to_string()))
        })
    }
}
