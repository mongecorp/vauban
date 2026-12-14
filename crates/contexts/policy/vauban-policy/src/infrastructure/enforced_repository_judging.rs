//! The outbox handler for policy's own `enforced_repository.judging`: the next page of what a
//! repository that began enforcing policy holds.

use serde::Deserialize;
use serde_json::Value;
use vauban_outbox::{Failure, Handler, Handling};
use vauban_policy_contract::EnforcedRepositoryJudging;

use super::enforcement_enabled::judge_page;
use crate::application::port::JudgeEnforcedRepository;

pub struct EnforcedRepositoryJudgingHandler<J> {
    judging: J,
}

impl<J> EnforcedRepositoryJudgingHandler<J> {
    pub fn new(judging: J) -> Self {
        Self { judging }
    }
}

impl<J: JudgeEnforcedRepository> Handler for EnforcedRepositoryJudgingHandler<J> {
    fn handle<'a>(&'a self, payload: &'a Value) -> Handling<'a> {
        Box::pin(async move {
            let page = EnforcedRepositoryJudging::deserialize(payload).map_err(|error| {
                Failure::new(format!("not an enforced_repository.judging event: {error}"))
            })?;
            judge_page(&self.judging, &page).await
        })
    }
}
