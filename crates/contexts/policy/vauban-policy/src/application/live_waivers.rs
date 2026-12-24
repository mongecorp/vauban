//! Whether a waiver in force suppresses each of an advisory's held findings, by the rule judging
//! applies.

use time::OffsetDateTime;
use vauban_intel::contract::AdvisoryRecords;
use vauban_policy_contract::{HeldFinding, WaiversInForce, WaiversInForceUnavailable};

use super::port::Waivers;
use super::reaching_waivers::reaching;

pub struct LiveWaivers<W, R> {
    waivers: W,
    advisories: R,
}

impl<W, R> LiveWaivers<W, R> {
    pub fn new(waivers: W, advisories: R) -> Self {
        Self {
            waivers,
            advisories,
        }
    }
}

impl<W: Waivers, R: AdvisoryRecords> WaiversInForce for LiveWaivers<W, R> {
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
        let live = reaching(live, &self.advisories, &[advisory.to_owned()])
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
