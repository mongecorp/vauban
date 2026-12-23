//! The outbox handler for `verdicts.wanted`, after which a page reads the verdicts it found
//! pending.

use serde::Deserialize;
use serde_json::Value;
use time::OffsetDateTime;
use vauban_outbox::{Failure, Handler, Handling};
use vauban_policy_contract::VerdictsWanted;
use vauban_registry::contract::ArtefactHoldings;

use crate::application::judge_what_is_wanted;
use crate::application::port::{JudgeArtefact, VerdictRequests};

pub struct VerdictsWantedHandler<H, J, R> {
    holdings: H,
    judging: J,
    requests: R,
}

impl<H, J, R> VerdictsWantedHandler<H, J, R> {
    pub fn new(holdings: H, judging: J, requests: R) -> Self {
        Self {
            holdings,
            judging,
            requests,
        }
    }
}

impl<H: ArtefactHoldings, J: JudgeArtefact, R: VerdictRequests> Handler
    for VerdictsWantedHandler<H, J, R>
{
    fn handle<'a>(&'a self, payload: &'a Value) -> Handling<'a> {
        Box::pin(async move {
            let VerdictsWanted { artefacts } = VerdictsWanted::deserialize(payload)
                .map_err(|error| Failure::new(format!("not a verdicts.wanted event: {error}")))?;
            judge_what_is_wanted(
                &self.holdings,
                &self.judging,
                &self.requests,
                &artefacts,
                OffsetDateTime::now_utc(),
            )
            .await
            .map_err(|failure| Failure::new(failure.to_string()))
        })
    }
}
