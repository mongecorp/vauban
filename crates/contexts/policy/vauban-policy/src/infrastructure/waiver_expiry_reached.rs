//! The outbox handler for policy's own `waiver.expiry_reached`, behind the in-port that lapses
//! expired waivers.

use serde::Deserialize;
use serde_json::Value;
use time::OffsetDateTime;
use vauban_outbox::{Failure, Handler, Handling};
use vauban_policy_contract::WaiverExpiryReached;

use crate::application::port::LapseWaivers;

pub struct WaiverExpiryReachedHandler<L> {
    lapsing: L,
}

impl<L> WaiverExpiryReachedHandler<L> {
    pub fn new(lapsing: L) -> Self {
        Self { lapsing }
    }
}

impl<L: LapseWaivers> Handler for WaiverExpiryReachedHandler<L> {
    fn handle<'a>(&'a self, payload: &'a Value) -> Handling<'a> {
        Box::pin(async move {
            let reached = WaiverExpiryReached::deserialize(payload).map_err(|error| {
                Failure::new(format!("not a waiver.expiry_reached event: {error}"))
            })?;
            let is_out_of_force = self
                .lapsing
                .lapse(reached.waiver, OffsetDateTime::now_utc())
                .await
                .map_err(|failure| Failure::new(failure.to_string()))?;
            if !is_out_of_force {
                return Err(Failure::new(format!(
                    "waiver {} is still in force by this clock",
                    reached.waiver
                )));
            }
            tracing::info!(waiver = %reached.waiver, "expired waivers lapsed");
            Ok(())
        })
    }
}
