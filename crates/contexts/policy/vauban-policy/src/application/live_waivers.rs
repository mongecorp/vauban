//! Whether a waiver in force suppresses each of an advisory's held findings, by the rule judging
//! applies.

use time::OffsetDateTime;
use vauban_policy_contract::{HeldFinding, WaiversInForce, WaiversInForceUnavailable};

use super::port::Waivers;

pub struct LiveWaivers<W> {
    waivers: W,
}

impl<W> LiveWaivers<W> {
    pub fn new(waivers: W) -> Self {
        Self { waivers }
    }
}

impl<W: Waivers> WaiversInForce for LiveWaivers<W> {
    async fn covering(
        &self,
        advisory: &str,
        held: &[HeldFinding],
        now: OffsetDateTime,
    ) -> Result<Vec<bool>, WaiversInForceUnavailable> {
        let live = self
            .waivers
            .live(now)
            .await
            .map_err(|error| WaiversInForceUnavailable(Box::new(error)))?;
        Ok(held
            .iter()
            .map(|finding| {
                live.iter().any(|waiver| {
                    waiver.suppresses(
                        &finding.digest,
                        &finding.repository,
                        finding.authority,
                        advisory,
                        &finding.component,
                        now,
                    )
                })
            })
            .collect())
    }
}
