//! The outbox handler for the registry's `artefact.holdings_changed`, after which what was refused
//! before its last push is judged afresh.

use serde::Deserialize;
use serde_json::Value;
use vauban_outbox::{Failure, Handler, Handling};
use vauban_registry::contract::{ArtefactHoldings, HoldingsChanged};

use crate::application::judge_afresh_what_was_pushed_again;
use crate::application::port::KeptRefusals;

pub struct PushedAgainHandler<H, R> {
    holdings: H,
    refusals: R,
}

impl<H, R> PushedAgainHandler<H, R> {
    pub fn new(holdings: H, refusals: R) -> Self {
        Self { holdings, refusals }
    }
}

impl<H: ArtefactHoldings, R: KeptRefusals> Handler for PushedAgainHandler<H, R> {
    fn handle<'a>(&'a self, payload: &'a Value) -> Handling<'a> {
        Box::pin(async move {
            let changed = HoldingsChanged::deserialize(payload).map_err(|error| {
                Failure::new(format!("not an artefact.holdings_changed event: {error}"))
            })?;
            judge_afresh_what_was_pushed_again(&self.holdings, &self.refusals, &changed.digest)
                .await
                .map_err(|failure| Failure::new(failure.to_string()))?;
            Ok(())
        })
    }
}
